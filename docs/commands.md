# Commands

This page lists every command of `sandyard` and what each one does. [When Sandyard refuses](refusals.md) explains the codes of refusals, such as `yard-busy`. For a program that reads JSON, [Scripts](scripts.md) has every JSON command, its form, its exit codes, and what goes to standard error.

`sandyard` and all of its commands except `help` take `-h, --help` to print help, and the top level also takes `-V, --version` to print the version.

| Command | What it does |
| --- | --- |
| `run` | Run an agent, or any command, in a yard |
| `task` | Run one task in a yard for a program that waits, and stop it together with that program |
| `test` | Run one command on the agent's last commit in a closed duplicate of a stopped yard |
| `check` | Check every protection that a yard needs on this computer |
| `prove` | Try which promises of Sandyard hold on this computer today |
| `approve` | Review and approve the project settings file (`.sandyard.toml`) |
| `sync` | Send your new commits to a running yard |
| `allow` | Let a yard reach one more server, from its next start, or at once in a running live yard. Clears a deny of the same scope. `--until-stop` saves nothing |
| `deny` | Take a server away: from one yard with `--yard`, from the project without it, or from every project with `--global`. The exclusion stays |
| `admit` | Let the agent have one file that is not committed |
| `diff` | Show what the agent has committed, with the risks first |
| `result` | Say in numbers what is in a stopped yard's copy now and how its last run ended. This is no review |
| `compare` | Show what two stopped yards of this project have done, side by side. It records no review and lands nothing |
| `land` | Add all commits up to the one reviewed with `sandyard diff` to your branch |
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
| `model` | Name your own model servers, each pinned by its numeric address and TLS certificate |
| `tools` | Choose the folders with programs that every yard can read |
| `delete` | Delete a yard, with its copies, checkpoints and sign-ins. The logs stay |
| `setup` | Ubuntu only: install the small rule and the helper that build the walls. Uses `sudo` and asks for your password. Refused on WSL 2. `--remove` is let through there, and refuses as well where AppArmor is off, as it usually is on WSL 2 |
| `help` | Print this message or the help of the given subcommand(s) |

## sandyard run

Sandyard does not support Linux inside Windows (WSL 2). `check`, `prove`, `setup`, `run`, `run --dry-run`, `task` and `test` refuse there at once.

Use `sandyard run --dry-run claude` or `sandyard run --dry-run -- /usr/bin/true` to see what a start would allow. Put `--dry-run` before `--`. Words after `--` go to the command. The preview shows the yard, approved settings checksum, agent, direct servers, exclusions, key routes, push and pull request access, who checks server names, whether socket files work here (with `"Only the start can confirm this."`), limits, the disk reserve, read-only folders, a [Codex from its own installer](agents.md#codex-from-its-own-installer) and variable names. It leaves out the command arguments and variable values.

A preview refuses a project that is not on a branch, or whose branch has no commit, with the same words as a start. A preview reserves nothing, even with `--rm`. It leaves unfinished work alone. Port numbers you choose still need to be available at start. Sandyard picks automatic host ports only then. The real start reads the settings and permissions again and checks sign-in, the program, protections, capacity and services. The preview writes plain text to standard output and exits with 0 on success. A [refusal](refusals.md) goes to standard error and exits with 1.

A project can have a settings file, `.sandyard.toml`, at the root of a worktree. A start uses it only in the exact version that you have approved with [`sandyard approve`](#sandyard-approve), and refuses to start with any other version (`approval-required`). It can name the agent to start when you name none, servers, variables, limits, ports, and `live`. The start message names the version it used. See [Settings of a project](settings.md).

What you type wins over the settings: an agent or a command takes the place of theirs, `-e` replaces a variable of the same name, and `-p` replaces all their ports. For the limits, the options of the start win over the yard's own rules, then come the project's settings, then your rules for all yards, then the defaults. The servers of the settings are added to your lists, and what you have closed with `sandyard deny` stays closed. Everything else of a start, such as keys, pushing, folders and the limits for all yards together, is yours alone, and a settings file that names it is refused.

`--no-live` starts a yard whose names `nono` checks too, also when the project's settings say `live`. It cannot be used together with `--live`.

`-p [HOST_PORT:]PORT`, or `--publish [HOST_PORT:]PORT`, opens a port of the yard on the loopback address of this computer before the command runs. Without `HOST_PORT:`, Sandyard picks a free port. Give it again for another port, up to 32 ports in all. All the ports open, or none of them does. The start message names each open port on `127.0.0.1`; where this computer has `[::1]`, the same port is open there too. `sandyard ls` and the log show the ports as well. While the yard runs, `sandyard publish` opens another port and `sandyard unpublish` closes one. Words for the agent itself, such as its own `-p`, come after `--`: when a `-p` behind the agent is no port, the refusal says so with `sandyard run claude -- -p ...`. An option that Sandyard does not have, a second word, or `--model` without `--model-server` behind the agent gets the same hint, with `sandyard run claude -- ...`.

`--no-publish` opens no ports at the start, also not the ones of the project's settings. It cannot be used together with `-p`.

Run an agent, or any command, in a yard. The agent is `claude`, `codex`, `grok` or `omp`; without an agent, give a command after `--`.

When a run is attached to a terminal, press `Ctrl-\ d` (or the keys given to `--detach-keys`) to leave the terminal while the run goes on. If the first two keys differ, press the first key twice to send it once to the program inside. Come back later with `sandyard attach`. `--detach-keys` takes one to eight keys, separated by commas. For example, `sandyard run --detach-keys ctrl-p,ctrl-q claude` leaves with `Ctrl-P` and then `Ctrl-Q`, and `sandyard attach --detach-keys ctrl-]` leaves with `Ctrl-]` alone. One key alone leaves at once and never reaches the program. If another terminal takes the session over while `sandyard run` is still open, `sandyard run` tells you and exits with `1` so a waiting script does not treat the takeover as the command finishing with `0`, while the run goes on.

Without a terminal, the command reads the input that you give to `sandyard run`. When that cannot be read, for example because it is a folder or its connection breaks, the command gets no end of its input from `sandyard run`. A command that still has its input open is then stopped, also with `--unattended`, because it could wait for ever. One that has closed its input works on to its end, and so does a run that another terminal has taken over. Either way the exit code is 1, never 0. Only a command that had ended before keeps its own exit code. An input that is open only for writing, as `nohup` gives, counts as an empty one.

When a run goes on alone (`--unattended`, or a [task](#sandyard-task) whose waiting program was killed) and the program that gave the input is gone or hangs before the end of the input, the command gets only the part that had come, and then an ordinary end. It cannot tell that from the whole input, and the run goes on. The log, the end in `sandyard attach` and [`sandyard result`](#sandyard-result) say then that the input was cut off.

```sh
sandyard run claude
sandyard run -- /usr/bin/true
```

With `--rm`, the run always gets a new yard, also when another one is free, so `--yard` and `--resolve` do not go with it. The yard has no sign-in, and its home goes with it. When the command has ended by itself, with any exit code, Sandyard looks into the yard once more and deletes it only if there is nothing to lose. The exit code stays that of the command, and the log stays too. The yard stays in every other case, and Sandyard says why, in the terminal and as the last line of `sandyard log`:

- The run was stopped, ended by a signal, a limit or an error, or its record is not whole.
- The copy has commits that you have not landed, changed, new or ignored files, or anything else that is not as in your commit, or the yard has a checkpoint. A commit that `sandyard sync` has delivered counts as yours while you have it on a branch or a tag, also right before the yard goes, as for a landing (see [the last look at your branches](limits.md#other-practical-limits)). Once your commit becomes the base of the copy, both `run --rm` and `prune` count it as yours even if you reset your branch behind it.
- Something in the yard cannot be read, or another run has used it since.
- You have left the run with `Ctrl-\ d`, another terminal has taken it over, or its launcher was killed. Then nobody is there to ask.
- You have ended that last look with Ctrl-C.

When the reason did not reach you, the next `sandyard run`, `diff`, `land`, `admit`, `delete`, `checkpoint` or `undo` names this yard once. A `diff` with JSON output does not name it, and leaves that to the next of these commands.

When you have taken landed commits off your branch, the next start keeps them in the agent's copy where it can, see [When you take a landing back](going-back.md#when-you-take-a-landing-back).

When you have changed to another branch or rewritten your branch since the yard's last start, and the agent has no work of its own, the next start gives the yard a new copy of your project. When the old copy still holds files that Git ignores, empty folders, or commits that no branch names any more, Sandyard keeps it outside of every yard and says so in one sentence. The exception: a commit that came with `sandyard sync` and is on no branch or tag of yours can go with a replaced copy (see [Limits](limits.md#other-practical-limits)). A file that you had admitted does not count: the start names it, and you admit it again. To get it back, switch to the branch of the old copy and use the numbered `sandyard undo` command that Sandyard printed. What the agent's copy holds by then is kept in the same way. An old copy with commits stays until you bring it back or delete it, and so does one that `sandyard undo` has kept with uncommitted files. The next start says once how much room it takes. Such copies can pile up: when the agent amends or rebases a commit, its old version remains without a branch, and that alone keeps an old copy, also when the new version has landed. For ignored files and empty folders a yard keeps two old copies per worktree. A start names the oldest with its undo command before it goes. If its landing is missing, Sandyard keeps that extra copy until the next start and prints a `git branch` command to save the commits. Run it before starting again. Sandyard says which copy it deleted. A copy that holds none of these is replaced, and nothing is kept. See [Old copies after a change of branch](going-back.md#old-copies-after-a-change-of-branch). Or start the other branch in another yard, with a new name (for example `sandyard run --yard NAME claude`), and the old yard stays as it is.

| Option | What it does |
| --- | --- |
| `AGENT` | The agent. Without it, give a command after `--` (possible values: `claude`, `codex`, `grok`, `omp`) |
| `COMMAND...` | The command to run in the yard, or more words for the agent |
| `--dry-run` | Show what this run would allow, without starting it or reserving anything |
| `--rm` | Take a new yard, and delete it when the command ends by itself and leaves no work. Not with `--yard` or `--resolve`. Detaching keeps the yard |
| `--unattended` | Let the run go on when the terminal or the connection closes. By default your last logout still stops it, unless [linger](install.md#after-the-installation) is on. An input that [cannot be read](#sandyard-run) is no such end |
| `--memory <MEMORY>` | The most memory for this run, at least 256MiB, for example `6G` or `512MiB`. The [shared limit](settings.md#how-yards-share-the-memory) also applies |
| `--guarantee-memory` | Guarantee this yard all the memory that it may use. Fewer yards fit beside it |
| `--max-processes <MAX_PROCESSES>` | The most processes and threads for this run, from 64 to 4,194,304 |
| `--cpus <CPUS>` | The most processors for this run, from 0.1 to 1024, for example `1.5` |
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
| `--model-server <NAME>` | Reach this named model server (from `sandyard model ls`) for this one run only |
| `--model <ID>` | Choose one model ID from `--model-server`. Needed for an agent when the server names more than one |

The largest `--time-limit` is `18446744073679s`, including room for the later stop by systemd. Without `--time-limit`, a run ends after `time_limit` of the [settings](settings.md), which is 12 hours unless you change it. This holds for every run, also one with `--unattended`. The time of `--time-limit` counts from the moment that the service of the run starts, so the preparation of the yard before the command counts too. When the time is over, Sandyard ends the run and says that the time of the run was over: `time-limit-exceeded` in the log once the command has started, or the refusal `time-limit` (and `start-refused` with detail `time-limit` in the log, if the log has opened) when the time ran out before the command started. The time goes on while the computer sleeps: a run of one hour is over one hour after its start, also when the computer slept in between, and when it wakes after that, the run ends within a second. systemd also limits the service, 30 seconds later, so that a run whose supervisor hangs still ends. systemd's own clock stands still while the computer sleeps, so this limit comes later by the time of each sleep.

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
- Sandyard reserves all names starting with `OP_` for 1Password, regardless of case. It refuses both `OP_COUNT` and `op_count`. Leave them out of `-e` and the project's `[env]` settings so your sign-in stays outside the yard. This includes `OP_VAULT`, `OP_CONNECT_HOST`, `OP_CONNECT_TOKEN`, `OP_SERVICE_ACCOUNT_TOKEN` and `OP_SESSION_*`. Names such as `OPX_A` and `OPTIONS` are allowed.
- The ones whose name says that they hold a key, a token or a password (`API_KEY`, `DEPLOY_TOKEN`, `DB_PASSWORD`), and the ones whose value looks like one.

A list like this is never complete, so give only a variable whose effect you know. A name can look like a secret without being one, and then the refusal is a mistake that costs nothing: use a name that does not say it. Keep a real key outside the yard with `sandyard key add`, which hands it only to the one server it is bound to.

### Start with a model server

After [adding the server `local`](#sandyard-model), choose an unused yard name (here `local-test`) and start Claude in your project.

```sh
sandyard run --yard local-test --model-server local claude
```

## sandyard task

Run one task in a yard for another program, which waits until it has ended.

A task has no terminal, even when you start it in one. Claude Code needs `-p` after `--`, or it waits for a person. If Claude needs a sign-in, first run `sandyard run claude` in a terminal and sign in once per yard. If you choose a yard with `--yard NAME`, give it to both commands.

```sh
sandyard task --time-limit 2h claude -- -p "Repair the failing test"
```

The task passes its input straight to the command and never answers an agent's question automatically. When the input cannot be read, for example because it is a folder or its connection breaks, the command gets no end of its input, and one fixed sentence on standard error says so. A command that still has its input open is stopped, and the report says `stopped`. One that has closed its input works on to its end: the report then says `not-known` in the place of `with-commits` or `without-commits`, and never that it went well, while `command-failed` and `limit` stay as they are. When the command had ended before, the report is the usual one. The same rules apply if the waiting program takes no output for two minutes while output waits and the supervisor has not received the end of the input. With complete input, losing output alone leaves the result unchanged. An input that is open only for writing, as `nohup` gives, counts as an empty one. At the end, standard output has exactly one JSON line beginning with `schema_version` (see [docs/schema/task.json](schema/task.json)), holding only facts observed outside the yard and never any commit message, path, branch, server name or output file path:

- `end` is one of seven words: `with-commits` (only when the command exited 0 and added at least one new commit in this task), `without-commits`, `command-failed`, `not-started`, `stopped`, `limit` (with `limit` naming `time`, `memory`, `disk` or `log`, and `memory_cause` for memory), or `not-known`. The exit code of each word is in [Scripts](scripts.md).
- `commits` and `files_changed` count new commits that `HEAD` (the first worktree of the copy; a commit on a detached `HEAD` of a further worktree is not counted) or a local branch reaches at the end, that no ref, worktree `HEAD`, or stash entry of the copy reached at the start, and that Sandyard does not already know from you inside the copy (the base, offers, given commits, and your branch's tip verified in this look when that commit exists in the copy); what could not be checked, or when more than one independent tip has new commits, is `null`, never `0`. What your branch already holds is left out only where the copy knows that commit—after a `sandyard sync`, or when your branch is still at that exact commit—so a commit this task made still counts if you took it without `sandyard sync` and built or merged further commits on top of it. Old commits rewritten with `git rebase -f`, and commits taken back from another reflog after no ref, worktree `HEAD`, or stash entry pointed to them at the start, count as new.
- `not_committed`, `blocked_connections`, `started_at`, `ended_at`, `duration_ms`, and `other_yards` (`yards`, `files`, `not_known`, with no yard or file names) carry the remaining facts, with `files_more` and `blocked_connections_more` marking any incomplete count. As in [result](#sandyard-result), another worktree of this yard can count in `other_yards`.

Both output streams of the command are written to `RUN.output` (`0600`) beside the run's log in the private logs folder, with control and invisible characters made visible and capped at 64 MiB (first value; further output is discarded so the command does not hang). If Sandyard cannot create the file, for example because the disk has no free inode, it keeps the older outputs and warns that this task has no output file. When a task opens its output file, Sandyard removes under one lock the oldest stopped `<RunId>.output` files whose generated run ID has its matching run log beside it toward a total target of 20 `<RunId>.output` files (first value; active runs, and the last run of each copy, whose output the list of waiting work names, count toward the 20 but are never removed, so more than 20 can remain while more than 20 of them exist or when pruning is skipped because another task holds the log folder lock or because a yard or the note of a copy cannot be read or a copy is without its note, when the warning says "Sandyard could not check all yards, so it kept old outputs. Check `sandyard ls` for details."; the others go by the time of each file, so after the clock of the computer has gone back a newer one can go first), never removing an active run's file, an unrelated file, or any non-regular entry. Tasks and [tests that report to a program](#for-programs) share this one target of 20 output files over all your projects, and either can remove the oldest stopped ones, also those of another project: save what you need first. A task or test whose command prints nothing makes no file. Standard error receives only fixed sentences of ours, and at the start the [warning about an agent's program in another project](#sandyard-tools) where it applies. For `not-started`, the refusal code can be followed by one sentence about signing in or seeing the reason with a preview or a real start. What a syntax error, `--rm`, and an early refusal write, and the exit code, are in [Scripts](scripts.md).

Unless linger is on, the yard of a task also ends when your last login session ends, as every running yard does. `sandyard task` prints no warning about that: its standard error has only fixed sentences, and the program that waits reads the report.

The run stops together with the program that waits. When `sandyard task` is asked to end, by Ctrl-C, `SIGQUIT`, `SIGTERM` or `SIGHUP`, it orders the yard to stop at once, and that order stands also when it is killed right after. After the end of the run, `sandyard task` looks at the work in the yard in an offline service. When other offline commands hold the queue, it waits for them, and says so on standard error in one fixed sentence after one second; a service that is still at work says so after ten. The requests to end that came until the run ended belong to the run. You can cancel the check from the time the run returns until Sandyard gets the inspection result, including while it finishes writing the output. Sandyard asks the offline service to stop if it has started. Sandyard can take several seconds to return and may return before the service ends. Another request does not shorten this wait. The report omits the work counts. A run that would have ended `with-commits` or `without-commits` ends `not-known`. Other results and the command's exit status stay as they were. When it is killed without being asked before, nobody has ordered a stop. The run then goes on until its time limit, and `sandyard ls` says `running, but nobody waits for it`. You can also end it with `sandyard stop`. This is why a task needs `--time-limit`.

While a program waits, `sandyard attach` is refused (`waited-for`), because it would take the end of the run away from that program. When that program is dead, you can attach.

The files stay in the yard, so that you can look at them with `sandyard diff`. On a disk that keeps no time of birth for folders, a task whose command exited 0 always ends `not-known`, with `commits`, `files_changed`, `not_committed` and `other_yards` at `null`, because Sandyard cannot tell there whether the copy is still the same.

| Option | What it does |
| --- | --- |
| `AGENT` | The agent. Without it, give a command after `--` (possible values: `claude`, `codex`, `grok`, `omp`) |
| `COMMAND...` | The command to run in the yard, or more words for the agent |
| `--time-limit <TIME_LIMIT>` | Needed. The run ends after this time, for example `2h`, `30m` or `45s`, also when nobody waits for it any more. The start of the yard counts too |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Selects that yard, or makes it if it is missing, also when the project has none or one |
| `--resolve` | Start the agent also when your new commits do not fit its work. It gets them as a branch `yours/BRANCH`, so that it can merge them |
| `--memory <MEMORY>` | The most memory for this run, at least 256MiB, for example `6G` or `512MiB`. The [shared limit](settings.md#how-yards-share-the-memory) also applies |
| `--guarantee-memory` | Guarantee this yard all the memory that it may use. Fewer yards fit beside it |
| `--max-processes <MAX_PROCESSES>` | The most processes and threads for this run, from 64 to 4,194,304 |
| `--cpus <CPUS>` | The most processors for this run, from 0.1 to 1024, for example `1.5` |
| `--live` | Let `sandyard allow` open a server while this yard runs. Only Sandyard's filter then decides about names |
| `--no-live` | Keep nono's own check of every name, also when the project's settings ask for live |
| `--read-only <FOLDER>` | Show this folder in the yard, and let nothing in it change. Can be given again |
| `-e <NAME=VALUE>` | Give the agent one more variable, with its value written out. Can be given again |
| `--skip-key <NAME>` | Start this one run without the key `NAME`, as if it were not stored. Can be given again |
| `--model-server <NAME>` | Use the named model server `NAME` for this run only (never read from project settings or remembered for later starts). The preset's cloud and sign-in servers close. A plain command keeps its allowed servers |
| `--model <NAME>` | Model name to use on `--model-server` (required when the server lists more than one model for a preset) |
| `-p [HOST_PORT:]PORT`, `--publish [HOST_PORT:]PORT` | Open a port of the yard on this computer's loopback address at the start. Can be given again |
| `--no-publish` | Open no ports at the start |
| `--rm` | Refused, because the files of a task stay |

## sandyard test

Run your tests on the agent's work before you land it. `sandyard test` takes the last commit of a stopped yard, puts it into a closed duplicate, runs one command there, and reports how it ended. Then it deletes the duplicate. Your project and the yard's copy stay as they were.

### Your first test

1. Let the agent commit its work, and wait until its run has ended.
2. In the folder of your project, put your own test command after `--`. In this example the yard is named `hello` and the command is `make test`:

   ```sh
   sandyard test --yard hello -- make test
   ```

   With only one yard you can leave out `--yard hello`. You need no `sandyard diff` first. The `--` is needed.

   It prints something like this (one line about how to stop the test is left out):

   ```text
   Test started: yard hello, commit 1992c19c2dff, run 20261230T071248-752-75f639d1, limit 30 min.
   | sh tests/check.sh
   | hello is there

   Test finished (yard hello, commit 1992c19c2dff, run 20261230T071248-752-75f639d1): the command ended with exit code 0.
   Not in the test (in no commit): 0 changed, 1 new.
   This is no proof that the work is right. The agent wrote this code and can have changed the tests.
   Among the changed files, no name looks like a test.
   Files included in the test but in no commit (0)
   ```

- Lines that begin with `| ` come from your command. The others come from Sandyard.
- When your command ends with exit code 0, `sandyard test` exits `0`. When your command fails, it exits `11`. The other numbers are [below](#output-exit-codes-and-time).
- `Not in the test` counts what the agent changed or added and did not commit. Ask the agent to commit what the test needs.
- **The test has no network.** Packages have to be there already: in a folder that a `.gitignore` of the commit names, such as `node_modules`, in `~/env` of the yard, or in one of the [five package folders](#what-a-test-can-reach).
- **The agent can have changed the tests.** To use your own test files, name each file or folder that your tests need. Here they are `tests` and `Makefile`, as your base commit has them:

```sh
sandyard test --yard hello --from-base tests --from-base Makefile -- make test
```

Then review and land as always, here with `sandyard diff --yard hello` and `sandyard land --yard hello`. Both show how the last test ended. A test that passed is no review.

### Which yard

`sandyard test` never makes a yard and never brings in your new commits; it selects an existing yard in the same way as `sandyard diff` and refuses a missing name, a running yard, a missing copy for this worktree, or several yards without `--yard`. Project settings (`.sandyard.toml`) require the same approval as `sandyard run`, and only their resource limits apply. Starting a test requires enough free disk space above your disk reserve for a second copy of the yard's project folder and its copied package folders.

### What a test can reach

The test is always closed: no server, sign-in, stored key, push route, model server, published port, extra variable, or extra read-only folder is open, and nothing can open one or join in while it runs. It runs in a temporary folder of its own with a fresh home, the agent's `~/env` mounted read-only, your `tool_dirs` read-only, and throwaway copies of up to five package folders (`~/.cargo/registry`, `~/go/pkg/mod`, `~/.cache/uv`, `~/.local/share/pnpm`, `~/.m2/repository`, never `~/.cargo` or `~/.m2` as a whole and never through a link). A project that builds with Maven through a mirror in `settings.xml` cannot build in a test, because `settings.xml` does not come along. A sign-in that somebody writes into the address of a package server can stand in the package folders, so keep it in the place that the tool has for it. The test can also read a sign-in or other file that the agent itself copied or hard-linked into the project copy, a copied package folder or `~/env`. While the test runs, the agent's yard stays locked and untouched; its copy, home, review, last run, and comparison with other yards stay as they were, and the duplicate is deleted when the test ends.

### Output, exit codes and time

A test has no terminal and no standard input, and does not read yours. For a person, test standard output stays on standard output and test standard error stays on standard error, with control and invisible characters escaped. Lines that begin with `| ` come from the test; Sandyard's own lines have no bar (two lines once the test starts, any notices, and the final report). Sandyard ends an unfinished line after 4,096 bytes of escaped text, after 500 ms even in silence, or when the other stream writes. Each new piece starts with its own bar. Long lines wrapped by a narrow terminal continue without repeating `| `; Sandyard's report appears only after the test ends. When you read slowly, for example in `sandyard test --yard hello -- make test 2>&1 | less`, the yard is free as soon as the command has ended and its end is written down, so `sandyard diff` works in a second terminal while the pager still has output to show. While the command runs, up to about 4 MiB of its output wait for you. After that the command waits too, but not longer than its time limit. The report always includes the warning that this is no proof that the work is right, lists any changed files whose names look like tests, build files, or `.gitignore` files, counts uncommitted files included in the test (naming self-hiding folders such as `.venv`), notes if no commits or commits on other branches exist, and names any servers the test tried to reach (with the note that a test has no network access).

`end` is one of six fixed words: `exited-zero`, `command-failed`, `not-started`, `stopped`, `limit` (with `limit` naming `time`, `memory`, `disk`, or `log`, and `memory_cause` for memory), or `not-known`. The exit codes, and what a bad `--time-limit` writes, are in [Scripts](scripts.md).

The clock starts with the test service and includes its startup. Waiting for an offline slot and making the duplicate happen first and take extra time. Without `--time-limit`, the service gets the shorter of 30 minutes and the time limit for a run of this yard. With `--time-limit`, the same rule applies as in `sandyard run`. The start line prints the active limit and the run ID so you can stop the test at any time. Pressing Ctrl-C or ending the caller stops the test within 30 seconds.

### Files from your own commit

With `--from-base`, which may be repeated, Sandyard restores the named files or folders from your base commit (read from your own repository, never from the agent's copy) into the duplicate after cleaning. Relative paths start in your current folder or in `FOLDER` with `--project FOLDER`, and Sandyard treats an absolute path through a symbolic link to the project as outside it. Each named folder becomes identical to your base commit: new files of the agent and uncommitted or package files inside it are removed and counted. Before anything starts, Sandyard refuses any path that is not in your base commit, the whole project (`.`), a path outside the project, or a path with a link, submodule, or Git LFS file on the way or below. For a person, the report names what came back, what of the agent was replaced, and what was taken away, counts unchanged files and removed uncommitted files, and changes the warning's second sentence to: "These files came from your commit; the code, all other files and the installed packages can still be the agent's."

### For programs

```sh
sandyard test --yard hello --json -- make test
```

With `--json`, standard output receives exactly one versioned JSON line (see [docs/schema/test.json](schema/test.json)) holding only facts observed outside the yard and never any file path, folder name, server name, or output path (when `--from-base` is used, `from_base` holds only the counts). Both output streams of the test command go to `RUN.output` (`0600`) beside the run's log, escaped and capped at 64 MiB as for `sandyard task`. Tasks and such tests share one target of 20 output files over all your projects, and either can remove the oldest stopped ones, also the saved answer of a task in another project: save what you need first. A test whose command prints nothing makes no file. [How Sandyard chooses the files](#sandyard-task). Standard error receives only fixed sentences of Sandyard.

### The review shows the last test

**The review shows the last test again.** [`sandyard diff`](#sandyard-diff), [`sandyard land`](#sandyard-land) and [`sandyard result`](#sandyard-result) name its command and how it ended, with the same warning, so that `sandyard test -- true` does not look like a real test. With `--from-base` they also name the files that came from your commit. In `sandyard diff --json` and `sandyard result --json`, `last_test` also carries the counts from the test (`left_out`, `from_base_counts`, and `worth`, without any file or folder names; `null` for an older test record without counts, and `from_base_counts` is `null` without `--from-base`). The test counts for exactly the commit and base that it had, and only until the yard runs again, lands or is changed, for example by `sandyard admit` or `sandyard undo`. After that they say `Not tested` and why. If your branch has moved and the agent has merged it, run `diff` first and the test after it, because `diff` notes the new base. A test from before that `diff` was made on another base, so it no longer counts, and the message asks you to test again. When no test of this copy is recorded, they say nothing about tests. The record is never a review: after a good test `land` still refuses without `sandyard diff`, and after a bad one you can land. Each worktree of a yard has a record of its own. While a test runs, and when nobody saw its end, for example after a kill, the record says that the outcome is not known. A record whose parts do not fit together, for example after a fault of the disk, counts as one that cannot be read. On a disk that keeps no time of birth for folders, they always say `Not tested`, because Sandyard cannot tell there whether the copy is still the same. The test itself runs and reports as usual. If Sandyard cannot start the test service after preparing the record, it removes the pending record. The previous test stays cleared. If Sandyard cannot confirm that it saved the end or cleared a pending record, it warns you.

### Options

| Option | What it does |
| --- | --- |
| `COMMAND...` | The command to run in the test |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--time-limit <TIME_LIMIT>` | Limit the test service to this time, for example `30m` or `45s` (at most 30m when left out). The clock starts with the test service. Waiting for a slot and making the duplicate take extra time |
| `--from-base <PATH>` | Put this file or folder of your base commit into the duplicate (may be repeated) |
| `--json` | Give one facts-only [JSON report](schema/test.json) on standard output; test output goes into `RUN.output` |

## sandyard check

See the [inspection guide](schema/inspection.md) for the JSON result and refusal fields.

Check every protection that a yard needs on this computer. Apart from the required checks, it also reports whether socket files work in yards here (`Socket files work in yards here` or `They are blocked here`, with the reason—noting that OMP yards always keep the strict filter—and tool-setting help when blocked); blocked sockets never fail `check`. It also opens the folder of the logs as a run does, and refuses with `unsafe-folder` when no run could use it. When `HOME` or an `XDG_*` variable puts your home or one of [Sandyard's own folders](design.md#4-folders-and-rules) where a yard can write, it refuses at once, before any check. Sandyard does not support Linux inside Windows (WSL 2).

With `--agent`, `check` also looks for the program of one agent, just as `sandyard run` does: in your `tool_dirs`, in `/usr/local/bin`, `/usr/bin` and `/bin`, and for Codex in the folder of its own installer. At the end it gives the path that a new yard starts, or the reason and the advice that `sandyard run` would give. If a yard cannot start the agent, `check` fails. It does not start the agent, and it does not look at its sign-in or version. In the folder of a project, a program or a tool folder in that project is refused, as `sandyard run` does. Anywhere else `check` cannot compare them with your project, and says so. When the program leads into another Git project that currently has a yard (including its linked worktrees and submodules), or leads into either project through a second to fifth chained script or a full path in a `#!` first line, `check --agent` prints the same warning as `sandyard run` (in `note` with `--json`) and still passes. A yard with `tool_dirs` in [its own `rules.toml`](settings.md#your-rules) can find another program, and `check` does not read that file.

```sh
sandyard check
sandyard check --agent claude
```

| Option | What it does |
| --- | --- |
| `--json` | Give one [report](schema/check.json) with every check and its advice |
| `--agent <NAME>` | Say too whether a new yard can start this agent, and from where (possible values: `claude`, `codex`, `grok`, `omp`) |

## sandyard prove

Try which promises of Sandyard hold on this computer today. Each attempt has a control, where it must work, and then runs in or on small yards of its own, where it must fail. It touches nothing of yours, and without `--server` no connection leaves this computer. See [Trying the promises on your computer](prove.md).

```sh
sandyard prove
```

| Option | What it does |
| --- | --- |
| `--json` | Give one [report](schema/prove.json) with every promise, its result and the reason |
| `--server <NAME>` | Connect to this one server too, on port 443 and port 80, and try the promises that need one |
| `--ten` | Then try [ten yards at once](prove.md#ten-yards-at-once) too, with pretend agents that hold real memory. It says how much it takes and how long, and asks first. With `--json`, give `--yes`. There is no question then |
| `--yes` | With `--ten`, start without the question |

The exit code is 0 only when every attempt held. A promise that this version cannot try says `not tested`, and does not change the exit code.

## sandyard approve

Review and approve the root `.sandyard.toml` file of a project, or manage existing approvals.
Use `--project FOLDER` to select a worktree (or a removed project folder with `--revoke-all`). The default is the current folder.
With no action, `sandyard approve` reads `.sandyard.toml` once, shows the escaped contents, any diff against the latest approval, and its effects in plain words, discards any input typed before the question, and asks you to type `yes` in a terminal. For a version that you have approved already, it says `Already approved` and does not ask, unless absence is currently approved (`--absent`), in which case it still asks in a terminal because confirming withdraws approval of absence across all worktrees.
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

A sync ends in one of three ways:

- **Reported** (exit code `0` when the report can be written). The yard says that the commits have arrived. If standard output fails, Sandyard repeats the report on standard error and exits with `1` (`output-failed`). Nobody outside has checked the delivery, and it does not count as a review. Once the run has ended, `sandyard diff` looks for your commits in the agent's real history.
- **Failed.** Nothing was delivered, and the message has the reason and the next step, for example `sync-busy`, `disk-reserve-low` or `yard-stopped`. The ref in the copy is what it was before.
- **Unknown** (`sync-failed`, and the message says "unknown"). The yard had the go-ahead, and its answer is missing, for example because the run was stopped in that moment. The ref holds either the new commits or the old ones, never half of them. Run `sandyard sync` again: the same commits twice do no harm.

A yard takes one delivery at a time. `sandyard stop` does not wait for one. Ctrl-C cancels a delivery that the yard has not yet been told to publish. `sandyard log` has a line for every delivery that the supervisor took, also when you did not see its end.

## sandyard allow

Let a yard reach one more server, from its next start, and clear a persistent exclusion of the same scope. In a running live yard (started with the live option of `sandyard run`), the server opens at once, within two seconds, and stays on the list for later starts. A live yard that is just starting takes it in too, and says so when it starts. `allow` cannot see the live option of such a yard yet. It says that the yard is in use and what follows if the yard is just starting. A running yard without the live option keeps its current access until it starts again, because nono there checks the list that it read at the start. `sandyard allow SERVER` without `--yard` or `--global` adds the server for the project's one yard, and clears the exclusions of the project and of that yard. So it needs a yard (start one first, for example with `sandyard run claude`), and with several yards it needs `--yard`. One case needs neither a yard nor `--yard`: when the project has excluded the server, this command takes the exclusion back also before the project has a yard, or when it has several, and then writes the list of no yard. `sandyard allow --yard NAME SERVER` clears only that yard's exclusion and refuses (`invalid-rules`) if a project or `--global` exclusion still stands. `sandyard allow SERVER` without `--global` likewise refuses if a `--global` exclusion stands, while `sandyard allow --global SERVER` clears only the `--global` exclusion and notes in one line if project exclusions remain. For those projects, clear the project exclusion first. Sandyard then names any yard commands still needed. When it takes back a project exclusion, `allow` answers for the worktree where you ask, or the one you name with `--project`. A running live yard answers for the settings it started with. If only those settings open the server, the answer says “until this run ends”. For each yard where the server stays closed because of its own exclusion or because no list names the server, the answer gives the command that opens it there, `sandyard allow --yard NAME SERVER`. With `--global`, the count of open runs can include a yard whose own list leaves out the server. Even when this change adds nothing to a live yard, a preset or a temporary allowance may already let it reach the server. The answer names the command that adds it there for later starts. When the file of exclusions of a project cannot be read, `sandyard allow --global SERVER` works for the other projects and says in one line which file to move away. Allowing `conda.anaconda.org` prints a note that the server holds every channel stored there, not only `conda-forge`, and that the rule cannot tell channels apart (see [Tools](tools.md)). A server that a key route or pushing serves stays closed for direct connections, and `allow` does not change that. In a running live yard the same holds for a server that a stored key of the project, or a key of no project yet, is bound to: it stays closed while the yard runs. The next start uses a key of the project through its route, and with a key of no project the next start refuses until `sandyard key grant` or `sandyard key rm`. When the key bindings cannot be read, it stays closed too, and `allow` says why. A server that the yard reaches already, also one opened with `allow --until-stop`, stays open until the yard stops.

Refuses port `80`, wildcards, IP addresses, names below `sandyard.internal`, and wider standing exclusions (`invalid-rules`). `metadata.google.internal`, `metadata.azure.internal` and names below `localhost` go on the list, but no yard reaches them, and `allow` says so: nono refuses the first two, and the others mean this computer. Combining `--global` with `--project` or `--yard` is `invalid-command`. If the rules are saved on disk but a running live yard does not confirm, it refuses with `yard-not-confirmed`. One `allow` or `deny` changes the rules at a time; `allow` waits up to 10 seconds for another one and then refuses with `yard-busy`. `deny` waits at most 3 seconds and then goes on, see below.

```sh
sandyard allow example.com
```

| Option | What it does |
| --- | --- |
| `SERVER` | The server as `NAME` or `NAME:PORT`. Without a port it is `443`, and `80` is always refused |
| `--global` | For all yards that have no list of their own. A yard gets one with its first `sandyard allow NAME`, and with a `sandyard deny NAME` of its project or of it while NAME is on the global list. Not with `--project` or `--yard` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--until-stop` | Open the server, with its port written out, only until the run named by `--run` stops. Asks you first |
| `--run <NAME>` | The whole name of the run that `--until-stop` opens the server for |

### Open a server only until a run stops

```sh
sandyard allow --until-stop --run NAME example.com:443
```

`sandyard allow --until-stop --run NAME SERVER` opens one server for one running yard and only until that run stops. Write the port out, also for `443`. The run must have been started with the live option of `sandyard run`, its command must be running, and its filter must have refused exactly this server and port earlier in this run. Sandyard first warns you that everything on that server and port is then open to the yard, every path and also uploads, so anything in the yard can send data there. Only the answer `yes` sends the request. Enter alone, any other answer or no answer at all sends nothing. If the server was opened but the confirmation cannot be written to standard output, a warning on standard error says which server was opened and for which run.

Nothing is saved: the rules files stay exactly as they were, and the next start of the yard, also under the same name, has the server closed again. The run's log marks the opening with `until this run stops`, and the agent's guide always names it in `/run/sandyard/yard.json` as closing when the run stops, and also names it in `/run/sandyard/yard.txt` when the list fits within its size limit (otherwise `yard.txt` gives the count and points to `until_stop_servers` in `yard.json`). `sandyard deny` closes it at once, as does stopping the run, and Sandyard closes it itself when it cannot read your exclusions; the log then says `closed`, with the reason `exclusions-unread`, and not `deny`. Every other rule still holds: an exclusion of the yard, the project or every yard, a key route, the push route, a private address and port `80` stay closed, port `443` must open with TLS, and on other ports the usual plain HTTP requests are refused at the start. A run that cannot write the opening to its log or its guide ends at once, and the command refuses with `allow-failed`. When the run does not answer within 1.5 seconds, the command says that the outcome is unknown and is not tried again; look at `sandyard log --run NAME`, or stop that run with `sandyard stop --run NAME`.

## sandyard deny

Persist an exclusion for a server and take it away from the rules and from every matching running yard, whether or not that yard was started in live mode. Without `--yard` or `--global`, Sandyard records a project exclusion in Sandyard's private data folder (even before the project has a yard, and covering yards made later), updates existing yards' rules first (a yard without a list of its own gets one, the global list without the server, so a later `sandyard allow --global SERVER` adds nothing to it, and taking back the exclusion of a project with several yards does not put the server back on it; both `allow` commands name such a yard with the command that opens it there), and then tells every running yard of the project in parallel to remove the server from its filter and cut open connections to it (with a 1.5-second wait per yard); if the server remains on the global list for other projects, Sandyard prints a note naming `sandyard deny --global SERVER`. With `--yard`, Sandyard excludes the server for that one yard only. With `--global`, Sandyard records a global exclusion across all projects, removes the server from `config.toml` and from every yard's own rules, and notifies every running yard on this computer. `deny` waits at most ten seconds for another command of Sandyard that uses the exclusions, and then refuses (`yard-busy`) with nothing saved; when another `allow` or `deny` held the rules before, the running yards may have closed the server already (see below). When the exclusion is stored and the list of a yard could not be changed, the error says both: that the exclusion is stored and holds from the next start, and what failed. When the file of exclusions of one project cannot be read, only that project stops: no yard of it starts, and `allow` and `deny` refuse in that project. Keep that file as the list of what you denied and move it out of its folder, for example to your home folder (under another name in the same folder it stops every project); from then on nothing is denied for that project, so deny each server again before you start a yard. `sandyard deny --global SERVER` and `sandyard allow --global SERVER` still work and say in one note which file it is. A start prints `Excluded by owner denial:` with each listed server that an exclusion took off its list, and the record of the run holds a `deny` line for it.

Every entry in a preset's built-in default list is required when starting with that preset (unless an active key route of that start serves the server, or for `claude` and `codex`, a supported model-server run via the model server option of `sandyard run` closes its cloud servers). Denying a preset default server removes it from running yards at once and warns that the next start with that preset will refuse (`invalid-rules`) until the matching `sandyard allow` command clears the exclusion, unless one of those exceptions applies or you start a raw command without the preset. `sandyard deny` does not close a key route or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). When the project has a grant for a key bound to that server, Sandyard names it after `Denied:`. A yard using its route can still reach the server. Use `sandyard key revoke NAME --project FOLDER` to end access through that key for this project. With `--global`, check which projects have grants with `sandyard key ls`. When the server is `github.com` or `api.github.com` and pushing is on for the project (or for any project with `--global`), Sandyard prints a note that yards keep pushing until `sandyard push off`.

Refuses port `80`, wildcards, IP addresses, names below `sandyard.internal`, and invalid server names (`invalid-rules`). Combining `--global` with `--project` or `--yard` is `invalid-command`. If the rules are saved on disk but a running yard does not answer or cannot be checked, it refuses with `yard-not-confirmed` and names the yard or run; run `sandyard deny` again or stop the yard with `sandyard stop`. It refuses in the same way when a run has closed the server but its log could not take the line, for example because the log is full; that run then ends. When another `allow` or `deny` still changes the rules, `deny` first closes the server in the running yards, and then waits at most 3 seconds for that command. What a run answers then counts also when it has ended before `deny` tells it again, so a run whose log could not take the line is named with `yard-not-confirmed`. Then it closes the server all the same and warns that it cannot make sure that the other command does not open the server again; run the same `deny` once more when that one has ended.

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

Refuses folders, symbolic links, hard links, files inside submodules or nested Git repositories, files already in `HEAD`, files the agent already created or changed in its copy, paths that Sandyard protects in this yard (with Oh My Pi also `AGENTS.md` and `CLAUDE.md` of the project), and running yards.

```sh
sandyard admit data/sample.csv
```

| Option | What it does |
| --- | --- |
| `FILE` | The file in your project |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard diff

Show what the agent has committed, with the risks first, and record the reviewed commit for `sandyard land`. The yard must not be running: while it runs, `diff` refuses with `yard-busy`. Stop it first with `sandyard stop`, or wait until the run has ended. In the patch, a backslash is shown twice, and control characters, invisible characters and bytes that are not UTF-8 are shown as escapes such as `\x1b`; tabs and everything else are as they were committed. When the patch shows a backslash from the work, a line just above the first `====` line tells you to read `\\` as one `\`. Nothing of the work can stand there. The same escapes go through a pipe. `git apply` can fail to match the original lines or put two backslashes where the agent wrote one. It writes an escape such as `\x1b` as these plain letters. Use `sandyard land` to bring the reviewed commits into your project. To get a file with its exact bytes, use `git show COMMIT:FILE` in your project after `land`. With `--json`, emit one versioned JSON object on one line built from the same report as plain `sandyard diff`; the JSON shape is given in [docs/schema/diff.json](schema/diff.json), and the Orca worktree flow is described in [Using Sandyard with Orca](orca.md). `files_changed` is how many paths a landing of the tip would change, from the base to the end. `files_touched` is how many unique paths the commits on the way touched. The second count can be larger, for example when a later commit takes a file back; plain `sandyard diff` then adds `; the commits touched N files`. The lines `Left in the yard` say what is in the agent's copy and in no commit, as `sandyard delete` counts it: also changes that Git was told not to show, repositories that Git does not list, and files that Git ignores, with the folders that hold most of them. In JSON these are the fields with `_in_yard`, `ignored_folders` and, when nobody can tell, the reason in `left_unknown`. `sandyard diff --json` counts as the review for `sandyard land` only when it exits with status `0` (because `reviewed: true` is written before the review record is saved to disk), and it omits file contents while capping the commit and risk lists: run plain `sandyard diff` whenever `commits_more` or any `more_*` count is above `0`, or whenever you want to read the full patch before landing.

`sandyard diff` also compares the reviewed files with your branch and with other copies of the same project. The same yard can appear under `Other yards` if it has a copy for another worktree. The comparison keeps files that changed on your branch since this yard began apart from proven work in other copies that this branch does not have yet (marking uncommitted files and commits landed, missing from this branch), groups copies of each yard so it stands once (showing any proven overlap with any unknown copy noted beside it, and placing purely unknown yards under `Other yards not known`), puts lock files and files marked generated by your own `.gitattributes` on a line of their own while keeping them in the counts, names any yard that could not be checked with its reason and what helps (carrying that yard's project folder when known or naming no path when its folder is not known yet, grouping several yards with the same reason and project folder onto one line, capping files per displayed list at 20 but not yards), marks counts from a cut-short list as "at least N", prints `No other yard changed these files.` only when every other copy was checked completely after its yard's last run and that look still fits the branch in your project, and prints no comparison sentence when the yard has no files of its own. When `diff` refuses because your branch moved, it still prints that comparison in its message unless the yard has no files of its own (or says "not known" if the yard or its note changed after the refused look). In `diff --json`, the same comparison appears in the additive `other_yards` field, and the [last test](#sandyard-test) in `last_test`. You can move a branch without any yard taking part, for example with `git reset` or by merging a part of an agent's commits yourself. Then the last look at another yard may no longer name everything that it would bring, and that yard is `not known` until `sandyard diff` or [the list of waiting yards](#sandyard-ls) looks at it again. Sometimes a look alone is not enough, and the text beside the yard says what else it needs. If an agent has merged your branch and you have then merged only some of its commits yourself, the agent has to merge your branch once more: the [start that resolves](#sandyard-run) gives it your commits. If the branch that you compare with has a part of the work of a yard that belongs to another branch, that other branch needs these commits too. And if your project has only a part of the history, for example after a fetch with a depth, fetch all of it.

If a landing has disappeared from the project or the comparison lacks the
history of earlier landings, it gives a [deletion preview](#sandyard-delete)
for each affected yard. The comparison can include earlier copies that the
yard no longer holds. If no branch or tag still has a landed commit, the
preview tells you whether Sandyard would refuse to delete the yard.
The preview names the project
folder and yard instance when known. If the linked worktree has gone,
the preview uses the worktree where you ran the comparison. It checks
every copy of the yard. If there is no instance number, check which
yard the preview shows.

```sh
sandyard diff
sandyard diff --json
```

| Option | What it does |
| --- | --- |
| `--json` | Give the report as data, one JSON object, with shortened lists and without the patch. It counts as the review too, also for commits that the list leaves out |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

Ctrl-C ends the command after Sandyard has deleted the unfinished review, usually a moment later. A second Ctrl-C ends it at once. The next command that reads the commits then deletes what is left.

## sandyard result

Say in numbers what is in a stopped yard's copy now and how its last run ended: how many commits and changed files are in the copy, whether the agent's work has your present commit, what is in its copy and in no commit, how many yards and files overlap or are not known (`other_yards`: `yards`, `files`, `not_known`, with no yard or file names), and how the last run ended, with its exit code and the number of blocked connections. It names no file, branch, message or server, because the yard chooses those. With `--json`, it gives one [result](schema/result.json), including any refusal. `other_yards` groups the other copies by yard. It can count this yard if it has another worktree.

In a project with several worktrees, ask in the worktree where the last run started. If Sandyard cannot match the run to this copy, for example with an older record and several copies, it refuses with `unsupported-project`.

If you have tested the yard, `result` also shows the [last test](#sandyard-test) of this commit. In JSON, `last_test` has the facts and counts (`left_out`, `from_base_counts`, and `worth`, never file or folder names; `null` for an older test record without counts) without the command. It is `null` when the last test does not count any more, and left out when none is recorded.

In JSON, `result` also says what became of exactly these commits. `shown_by_diff` is `true` when `sandyard diff` has shown all of them, from `base_commit` to `head_commit`, and that review still counts for `land`. It does not say that somebody has read them, because a program can run `diff` too, and `land` can still refuse, for example because your branch has moved. It is `false` again after a new commit, after `undo`, `sync` or `land`, after a `diff` in another worktree of the same yard that has shown other commits, and when a merge by hand has made `base_commit` a newer commit. A squash, a rebase or a merge commit of your own leaves it `true`. `on_your_branch` says whether your branch on this computer has `head_commit` now, whoever has brought it there. After a squash or a rebase it stays `false`, because those make other commits. It is `null` when Sandyard cannot tell, for example because Git cannot read the history or your project has only a part of it. `worktree_id` is the number of your worktree, the same as in `sandyard log --json`, and no path.

In JSON, `last_landing` says what the last `sandyard land` of this copy knew when it landed, and not what your branch has now. It stays the same when you take the commits back, until the next `land`. With the `state` `recorded`, `facts` has the yard, the `worktree_id`, the two commits (`base_commit` and `head_commit`), `shown_by_diff`, which is always `true`, and `last_test`, the last test of the commits that landed: left out when none was recorded, and `null` when it did not count for them, for example because it was about a newer commit. If `land` is interrupted after Git has begun to change your branch, the `state` is `not-known` and `facts` is `null`, also after the next `land` has finished it. Until then, the disk may not have the commits, even when `on_your_branch` is `true`. If `land` is interrupted earlier, while it fetches the commits or waits for the disk, nothing has landed, and `last_landing` still says what it said before. When the next `land` then lands them, the `state` is `not-known` too, because only a landing that was done in one go has facts. It is also `not-known` when the record is damaged, and always on a disk that keeps no time of birth for folders, even when nothing has landed, because Sandyard cannot tell there whether the copy is still the same. Otherwise, when no landing is recorded, the field is left out. That does not mean that nothing has landed: commits that you merge by hand make no record, and a Sandyard before this version drops the record when it writes its note about the copy.

`result` reads the state of the yard and of your branch before its look and once more after it, and gives all facts only when both are the same. A change that is taken back within the look is not seen: when you move your branch away and back in that time, or a second `diff` in another worktree puts the first review back, a fact can be about the time in between. After a change, `result` looks again, at most three times in all. The first look can wait a few seconds for another command that only reads the yard. The later ones wait for no command that holds the yard, and all of them together have the time of one. If no look ends without a change, or another command holds the yard after one, nobody knows some facts: `last_test` is `null` (or left out when none is recorded), `shown_by_diff` is `false`, `on_your_branch` and `other_yards` are `null`, and the `state` of `last_landing` is `not-known`. The commits, the files, `up_to_date`, `not_committed` and the last run are then those of the last look that came to its end, and may not be so now. Ask again when the changes have ended. What changes after the answer is not in it.

This is no review. `sandyard land` still takes only what `sandyard diff` has shown, and a review that you have made stays as it is.

When the log of the run is not complete, for example because it was full or Sandyard was killed, the blocked connections are "at least" that many (`blocked_connections_more` in JSON). When the command got only [a part of its input](#sandyard-run), `result` says so (`input_cut` in JSON, left out otherwise). What is not known is `null` in JSON. When a run could not be recorded, for example because the disk was full, `result` says that the last run is not known, and `ls` shows `-` for its blocked connections, until the next run.

The file counts in `not_committed` match the `Left in the yard` lines of `sandyard diff`. Folder names are left out. `not_committed` does not count further worktrees or commits on other branches, which `diff` names. When Sandyard cannot count the files, `not_committed` is `null`.

Both `result` and `task` also set `unfinished` to `true` when Git still has commits to apply or has put changes aside for a merge. `diff` does not show these two states on their own.

`result` refuses with `yard-busy` when the yard is in use at the first look.

```sh
sandyard result
sandyard result --json
```

| Option | What it does |
| --- | --- |
| `--json` | Give the result as data, one JSON object, with the same content and the fields above |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard compare

Show what two stopped yards of this project have done, side by side, for example when two agents got the same task. It records no review and lands nothing, and it never says which one is better. `sandyard land` still takes only what `sandyard diff` has shown, and a review that you have made stays as it is.

```sh
sandyard compare claude-1 codex-1
```

For each yard it shows the agent that the yard was made for, its commits, how many files they change, what is in its copy and in no commit, and the [last test](#sandyard-test) with its own command, the files that came from your commit, and its own warning. `none is recorded` means that Sandyard has no record of a test. `does not count now` means that there was a test, and that it says nothing about the present commits. Two tests with the same command need not be the same test. At the end stand the commands to review the work and to take one of them.

- **Both yards must have run last from this project folder.** Two worktrees cannot be compared yet, also not two worktrees of Orca. [The guide](guide.md#8-run-a-second-yard) shows how to start the two yards.
- **Both must continue the same commit of yours.** The first line names it. After one of them has landed or has got newer commits of yours, `compare` refuses, and `sandyard result` shows each alone. It need not be the commit with which the yard began, because a merge of your branch moves it.
- **`Changed by both` counts the files that the commits of both yards change,** by their exact paths, and names the first five. Files in no commit do not count, and a renamed file has two names. It is no check for conflicts: two agents can change the same file without one, and can break each other's work in different files. When Sandyard has noted only a part of the names (2,000 for each yard), it says `at least`, or `not known`.
- **Sandyard does not know whether both got the same task,** because it stores no task.
- **If you still want the work of the other yard after landing one,** start the other one again. That brings your new commits in. Only if that start refuses because the commits do not fit together, let the agent [resolve the conflict](#sandyard-run).
- **When you have reviewed a yard and its agent has committed since,** `sandyard land` would still land what you reviewed, and not the commits that `compare` shows. Then `compare` names the last commit of that review, and says that the next `sandyard diff` ends it.
- **When your branch has got new commits** since the yards began, `compare` names the command that starts each yard again, in the place of `sandyard diff`, which would refuse. When you are on another branch, it first names the way back.

A yard that runs, or that another command uses, refuses with `yard-busy`. `compare` looks at one yard after the other. If one of them or your branch has changed by the end, it refuses and shows nothing. It refuses too when it cannot read the state of a yard, and always on a disk that keeps no time of birth for folders. Work on other branches or tags of the copy, in a stash or in a further worktree is not counted: then a line says so, and also when Sandyard cannot tell. `sandyard diff` says more.

| Option | What it does |
| --- | --- |
| `<YARD>` `<OTHER_YARD>` | The names of the two yards. `sandyard ls` lists them |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |

## sandyard land

Add exactly the commits that `sandyard diff` has shown to your branch. For a [review in JSON](#sandyard-diff), that means all commits through `head_commit`, even those left out of the list. To read the patch, use plain `sandyard diff` before landing. The yard must be stopped. Sandyard checks that your branch has not moved, that nothing is staged, and that no uncommitted or ignored file would be overwritten, then fast-forwards your branch with Git hooks and filters disabled. It ends when the commits are on the disk, so you can delete the yard right after it. Beside programs that write a lot, this can take minutes. After a second Sandyard says that it waits. If you end it then, or if the disk reports an error, run `sandyard land` again: until it has finished, nothing from this landing counts as landed, and the yard stays.

If you stop `land` before Git begins to merge and the agent drops the commits, the next `diff` can show no new commits. Run `land` once more. If you merged the fetched commit by hand or kept it on a branch or tag, `land` finishes writing it to disk and succeeds. If it confirms that no branch or tag has the commit, it finishes the disk wait and closes the interrupted landing, but still refuses with `unreviewed-commit` because there is nothing to land.

If Git has pruned the fetched commit, the landing stays open. Keep the yard. If you have a backup, restore the commit named by `land` to your project and run `sandyard land` again.

After landing, **Files an agent can use at startup** names files the landing added or changed that an agent can read as instructions or run on its own. Sandyard checks three files at the project root (`AGENTS.md`, `CLAUDE.md` and `CLAUDE.local.md`) and `.venv/bin/python`, which OMP can start. It also names a new or changed link in place of `.venv` or `.venv/bin`, wherever it leads.

Both `sandyard diff` and `sandyard land` trace relative links on the way to that program inside the reviewed commit. For example, if `.venv` already points to `tools`, a change to `tools/bin/python` gets a warning too. Sandyard does not follow links on your disk or outside the project for this check. Read `sandyard diff` before landing for the other risks Sandyard found.

If `land` finishes an interrupted landing already on your branch, it checks the startup files of those same commits again or says when it cannot. The comparison with other yards from before that landing is no longer available.

Refuses with `unreviewed-commit` when there is no matching review for this copy (a `diff` in another worktree of the same yard can replace it), `branch-moved` when your branch changed, `uncommitted-work` when uncommitted or ignored files are in the way, or `yard-busy` when the yard is in use. After landing, `land` prints the [comparison with other copies](#sandyard-diff) made before landing (`Before landing, ...`) for the reviewed commit (never newer unreviewed work in the yard), with a cooperative 5-second budget for the comparison (`Before landing, other yards were not checked in time.` if exceeded); that warning never stops a landing and never asks. Another worktree of this yard counts too. At the end `land` shows the [last test](#sandyard-test) of the commit that it lands, never one of a newer commit in the yard. It stops no landing.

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

The log counts different server names separately even when their first 100 characters are the same. If the log shortens a name, check the full name before allowing the server. Sandyard gives no `allow` command for a shortened name. It also gives none when it cannot prove the project of the run's yard: it gives one only when the log has a readable start line of this very run and the yard of that name records this run as its running or last one, so the log of an older run of a yard has none, and neither has the log of a yard that is gone or whose project is no longer in the folder that the yard records. `--follow` asks both again just before each command, so a yard that is just being made gets it, and a project that is replaced while the run goes on does not. The log says so once, and stays readable. With `--project` of another project than the yard's, `log` refuses and names the folder of the yard's project.

Show what a run was allowed to do, and what was blocked. Before starting the command, Sandyard writes an `access` line with the planned live mode, the names of its variables (never a value), its routes and ports, and the approved version of the project's settings. A later check can still refuse the start. In that case the log keeps the `access` line even though the command never ran. With `--follow`, new events appear while the run goes on, until it ends. When Sandyard can confirm that the run ended without its last line, for example after a power cut, `--follow` says so and stops, even after the yard was deleted. If only the log remains and the systemd of your user repeatedly gives no answer, `--follow` needs a readable start line for this run. With it, Sandyard reports that it cannot tell whether the run ended and exits with code 1. With `--json`, the last line is then a `notice`. If the first line is missing or damaged, `--follow` can keep waiting. A live run has no such time limit. It stops at the end of the run, so the reason why a throwaway yard stays is only in the plain `sandyard log`. Each connection is shown once, when it is first written to the log, so its byte counts are not final. Equal decisions within one minute share one line of the log, so `--follow` shows such a repeat only once. Plain `sandyard log` shows how many there were, and the final numbers. With `--follow --json`, emit one versioned JSON object per line whose shape (events and `--follow` `notice` records) is given in [docs/schema/log.json](schema/log.json).

A line `ended` is about a route of the run, for example the one to your model server: the route was there, but the connection ended before the whole request or answer was through. Often the program in the yard has hung up. Nothing was refused, so `sandyard result` and `ls` do not count it. With `--json`, such a line still has the decision `blocked`, the only word that nono's record has for it, and the rule `route-connection-ended`.

Without `--run`, `log --follow` prefers the active run when Sandyard can identify it. Otherwise it chooses the same run as plain `log`. Both use the last run named in the record of the yard, even if the clock went back between runs. If the chosen log is missing, Sandyard reports `no-log`. Only when the record is missing, unreadable or possibly incomplete does Sandyard fall back to the log with the latest readable start time.

The last line says why the run ended. A stop (`stopped-by-owner` with `--json`) means only that something asked the run to end, and is not always your own `sandyard stop`. For example, another program can ask in the same way, and so does systemd when you log out everywhere and your services do not go on after that, or when the computer shuts down. Sandyard cannot tell these apart. When the part of Sandyard that watches the run was killed, it could not write this line. Then the command that finds the run ended writes it: the `run` or `attach` that was showing it, `sandyard stop --run NAME`, or the next start. The reason is an error in Sandyard, unless systemd knows a better one. An error in Sandyard together with an exit code (`supervisor-error, exit code 0`) means that the command had ended by itself, and that Sandyard failed after that, for example because the disk was full when it wrote the last lines.

When a run ends because memory ran out (`memory-limit-exceeded` with `--json`), the end also records `memory_cause` (`for-other-yards`, `for-computer`, `before-memory-guard`, `own-limit`, `shared-limit`, `memory-guard`, `computer`, or `unknown`), and `sandyard run`, `sandyard attach`, `sandyard log` and `sandyard result` say which limit was reached or that it cannot be known. When Linux ended the yard at its own limit, and Sandyard saw shortly before that more than half of that limit was file data not yet written to the disk, the `end` line of the log can also have `memory_unwritten`: the number of these bytes at that look, not at the end itself. Then `run`, `attach` and `log` say so. Without it nobody knows whether it was so, and a log from before 0.8 never has it.

```sh
sandyard log
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--run <NAME>` | The name of the run. Without it, the last run of the yard |
| `--follow` | Go on showing each event as it happens, until the run ends. A repeat within a minute is shown once |
| `--json` | Give one summary, or one object per event with `--follow` |

## sandyard ls

Use `sandyard ls --waiting` to pick a stopped yard to return to. Each
group is ordered by the end of the last run, oldest first. A yard can
have one line per worktree. The command does not start an agent, review
commits or put them on your branch.

* **With commits** gives the number of commits, uncommitted files, and
  the next command. Read the changes with `sandyard diff` before landing.
  The number counts commits that your branch does not have now. Some can be
  commits that your branch had before. This happens after an amend,
  `git rebase` or `git reset`. A yard where the agent made no commit can then
  be in this group.
* **Uncommitted work only** means the changes still need a commit in the
  yard. Start the agent again or use the shell shown.
* **Not checked** gives a reason and a command to try. Sandyard does not
  give a count when it cannot tell. A copy whose end time is unknown
  comes last. If the copy names an earlier run than the yard, Sandyard
  checks the logs. It keeps the earlier run's end time and output path
  only if it can verify the end and confirm that every later start that
  could have used this copy was refused. Otherwise the end is unknown
  and the older output is omitted. "Later" goes by the clock: after the
  clock of the computer has gone back, a start after the earlier run can
  have an earlier time and is then not seen, so that run's end time and
  output path can be shown for work of a later run.
  After an interruption, `sandyard result` describes the last
  run in its own worktree. If the whole project moved, run `sandyard diff`
  in its new folder for advice. If a linked worktree is gone, use the
  [deletion preview](#sandyard-delete) shown to check for work in its copy.

If you switched branches, the suggested restart first switches that worktree
back to the yard's branch. Save your own changes before switching. The restart
runs only if the switch succeeds. Listing alone leaves the checkout untouched.

The suggested switch asks Git to stop before replacing an ignored file.
Git has supported [this option](going-back.md#old-copies-after-a-change-of-branch) for `switch` since
2.23.0 and for `checkout` and `merge` since 1.7.9. If the agent has to merge
two branches that have both moved on, ask it to save any ignored files it
needs first. Git can replace them even with this option in a merge that
is not a fast-forward.

If the target branch moved, use the suggested [run command](#sandyard-run) and ask the
agent to bring in your changes. To keep using your own model server on
any restart, repeat the server and model options you used before. Put
them before the agent's name or before `-- /bin/sh`.

The list names files that another copy of this project
also changed. If `also in` names this yard, it means another worktree of it.
A comparison can fail for one yard, which the list then names, or for the whole row. For a copy
it could not check, only files from a landing known to be missing from your branch
can still appear under `also in`. Names are made visible even in the
[JSON form](schema/waiting.json) (`sandyard ls --waiting --json`). Check `shared[].reason` for each yard.
If `comparison_error` is not `null`, an empty `shared` list says nothing about overlap.
Only the text view points to saved output beside the run log.

The list can reuse a recent look while the copy is unchanged and the look
still fits your branch as it is now. If Git could not read all the files,
the next list tries again even if the yard has stayed unchanged. It checks
up to two yards at once and allows four seconds for each offline look
and twenty seconds in all. A start can wait briefly for a look to end.
If comparison runs out of time, a count stays only when Sandyard can
still confirm the target branch. Run the command again if time ran out.
If the disk fills while saving a
note, the list still shows the result it has. If there is too little
space even to look, the yard appears under **Not checked** with
“the offline look failed”. Free space and try again.

List every yard on this computer, with what it does and what it holds, without starting any yard, holding up another command, or running Git inside a yard's copy.

When the systemd of your user gives no answer, a note beside the table (not with `--json`) says why and what to do.

`UNLANDED` (`unlanded_commits` in JSON) counts the commits of the agent that your branch does not have, as both branches are when you run `ls`. A positive number requires a completed `sandyard diff` of this tip. It can include earlier landings from the same copy that you took back. If your branch has also lost the owner commit they were built on, `ls` shows `-` to avoid counting your own work. When your branch has all the commits, the count is `0`. If a new `diff` refuses before replacing that review, for example because your branch moved, the count can stay. In every other case it shows `-` (`null` in JSON): before the first `diff`, after a failed `diff` that left no matching review or a `diff` from an older Sandyard, when the agent has made or merged commits since the last `diff`, when the agent is not on its branch, while a landing is not sure or another command is changing the yard, when your project, your branch, the copy or a note cannot be read, and in a yard with several worktrees also when another one of them has commits that wait. A new `diff` gives a number again, except while another worktree of the yard still has commits that wait. `sandyard land` finishes a landing that is not sure. For each running or stale yard, `MEMORY` shows the memory held by the yard without the reclaimable file cache (`memory_bytes` in JSON, the same count the memory watch uses), together with its guaranteed part and limit as `HELD/GUARANTEED/LIMIT` (for example `120.0 MiB/256M/512M`, and `memory_guaranteed_bytes` / `memory_limit_bytes` in JSON). `BLOCKED` (`blocked_connections` in JSON) counts blocked connections from the current run's log (or the last recorded run for a stopped yard), each once, prefixed with `>=` (`blocked_connections_more: true`) when the log is incomplete; the column is hidden only when every listed yard is known to have zero blocked connections from a complete log, and `WORKTREE` is hidden when every yard's worktree matches its project. One line below the table estimates how many more yards with default limits fit right now (`more_yards_fit` in JSON), counting guaranteed parts of living yards and the computer's available memory without waiting for a yard that is just starting. The order of yards is unchanged. A yard whose service is still active without holding the lock shows as `stale`; a yard whose folder or metadata cannot be read safely (or whose leftover `.lock` cannot be checked because user systemd is unreachable) shows as `broken` with a reason, while every other yard is still listed. A yard whose first start was cut off, for example by a crash before its command started, has only a temporary name in Sandyard's folder. `ls` shows it as `interrupted` under the name of the yard, which `sandyard delete` takes for it, and the reason says whether its command may have run. A deletion that stopped after the yard lost its name leaves the same folder, so the reason of a first start cut off before its command ran names that too. The next `sandyard run` gives such a yard its name when its command may have run, and deletes it otherwise. A first start that is still going on shows as `starting`, and the reason says when it began. When a program that waited for its [`sandyard task`](#sandyard-task) was killed, the reason says `running, but nobody waits for it` until that run has ended (`nobody_waits` is `true` in JSON, and a yard that is `starting` then shows its `run` too). If the overall listing time limit is reached before every yard has been inspected, the remaining yards show as `unknown` with a short reason. When the disk walk hits its limit or cannot count an entry, it rounds the shown size down and prefixes it with `>=` (`disk_bytes_more: true` in JSON). The JSON shape is given in [docs/schema/ls.json](schema/ls.json).

A running yard's open published ports show as `HOST_PORT:YARD_PORT` pairs in the `PORTS` column (`ports` in JSON, an array of `host_port` and `yard_port` objects), with `-` (an empty array) when it has none, and `?` (`null`) when the list was not known for that yard. The column is there when a port is open, or when the list of a yard with a run was not known.

```sh
sandyard ls --json
```

| Option | What it does |
| --- | --- |
| `--waiting` | Show stopped yards with work or an unknown result, oldest end first in each group |
| `--json` | Give the list as data, one JSON object |

## sandyard prune

`sandyard prune` lists every yard that could go, and every yard that stays with each reason to keep it. `sandyard prune --dry-run` gives the same list. Neither changes anything. With `--json` the list is one [JSON object](schema/prune.json).

`prune` and `delete` count commits since each copy's saved base. After `sandyard undo`, some may already be on your branch. Start the yard again in that worktree to bring in your branch, then check again. For work on another branch, under a tag, in a stash or in another worktree inside the yard, ask the agent to bring what you need onto its branch before review.

If the copy still has a commit that you delivered with `sandyard sync` and it is on no branch or tag of yours now, both `prune` and automatic removal at the end of a run keep the yard. For example, you may have amended the commit and delivered its replacement. The message gives the short commit number and, when your Git still has the commit, a command such as `git branch delivered-123456789abc FULL_COMMIT_NUMBER`. Run the command shown in your project to keep the commit, then list the yards again. Once your commit becomes the base of the copy, the [base rule](#sandyard-run) applies.

Both commands check again after comparing the files. If your branches and tags have lost a delivery or a landing during the comparison, or Git cannot confirm that they still hold it, the yard stays. List the yards again to see what changed.

`sandyard delete`, `sandyard undo` and a start that replaces the copy after a branch change also name these commits, except for the copy's saved base, even if you later amended it. A start and `undo` show up to 20, with the newest `sync` deliveries first. If your Git cannot find a commit, the message names the copy as its last known location. For a start and `undo`, a delivery alone does not keep the old copy. Run the suggested `git branch` command promptly if you want to keep that version. `sandyard delete` goes on while your project still has the commit, and keeps the yard when it can hold the last copy (see [`sandyard delete`](#sandyard-delete)).

Current admissions keep the yard. After a change of branch gives the yard a fresh copy, the old checksums still help spot admitted content in reports. Those records alone do not keep the yard.

A yard with an [old copy](going-back.md#old-copies-after-a-change-of-branch) stays and gets no token. When the copy holds only ignored files, empty folders or both, the list gives its number, branch, entries, size and the command to delete that copy. When a commit was delivered to that copy with `sync`, the copy can hold its last copy, so the list gives no such command for it, here and for the first old copy with work, and says why. A whole ignored folder such as `target/` counts as one entry. The sizes of these copies share a limit of 100,000 entries and three seconds per yard. A partial count says “at least”. An unreadable size is marked unknown.

**An ignored file may be your only copy.** Check what you need before using the command. It permanently deletes the whole old copy. In JSON each such copy has its own `checkpoint` reason in `keep`, with `count` set to 1 and the same text in `detail`.

After deleting the last old copy, use the [deletion preview](#sandyard-delete) for the same yard to clear the empty folder under the yard lock. Then list the yards again.

A yard could go only when it is stopped, its last stop is recorded, no copy has work to check, it has no checkpoint, and no program has one of its files open for writing. Each such yard gets a review token. The token stays the same as long as nothing in the yard, its home or its review storage changes. The last line of the list is the whole command that removes the yards that could go:

```sh
sandyard prune --yes TOKEN...
```

This removes exactly the yards of these tokens, one after the other in the order given. Each yard is checked again under its lock in its own offline service, in the same way as for the list, and once more, with a short look, right before it loses its name. Other yards can start while a large yard is checked. A yard that was replaced, started again, changed, given a new checkpoint, is in use, is still written to, cannot be read or ran out of time stays as it is, and the command says why. A yard that lost its name but could not be deleted completely is reported apart, with what is left and how to inspect it. When Sandyard can verify the remaining yard, it also gives the command that finishes the removal. The logs of its runs stay, as with `sandyard delete`. The exit code is 0 only when every chosen yard was removed by this command. The other exit codes, and what `--json` writes, are in [Scripts](scripts.md).

Forcing a removal is refused in every form, and so are `--dry-run` with `--yes`, `--yes` without a token, a token without `--yes`, and an empty, cut, malformed or repeated token. One wrong token refuses the whole command, before any yard is looked at. The exit codes of that refusal, of `unsafe-folder`, and of an unset `HOME` are in [Scripts](scripts.md).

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

The words start as they are, with no shell in between, and the exit code of the command comes back. When `sandyard exec` ends first, for example by Ctrl-C or a closed window, the command ends in the yard too, and nothing else does. An input that has not ended by then does not look ended to the command either, so it cannot take a part of it for the whole. When its input cannot be read, for example because it is a folder, `exec` ends with that error in the same way, and the command does not get an end of input; what it had read before stays read. An input that is open only for writing, as `nohup` gives, counts as an empty one. After the command ends, `exec` keeps sending the rest of its output while you keep reading it; if nothing takes output for ten seconds and nothing waits in a pipe, it closes the pipes without a word. If output still waits in a pipe at that time, it takes up to 1 MiB on each output before closing them, drops any further output if an output has not reached its end (with a word about it on standard error), and returns the exit code once you read on. A yard that does not run refuses with `yard-stopped`, and a project without a yard with `invalid-command`. See [Looking into a running yard](looking-in.md).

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

Attaching replays up to 256 KiB of recent output through the terminal output filter, starting at a clean place so a cut terminal string or escape sequence never shows as output (which can make the replay shorter when older output was dropped), updates the yard terminal's size to match yours, and returns the command's exit code (with the end report) when the run finishes while you are attached. If you attach from another worktree, Sandyard says so in place of the report on changes. Press `Ctrl-\ d` (or the keys given to `--detach-keys`) to detach again and leave the run going. If the first two keys differ, press the first key twice to send it once to the program inside. Only one terminal is attached at a time: a second `sandyard attach` takes the session over, tells the first terminal that another terminal took it over, and leaves the displaced terminal with exit code `1` while the run keeps going. Only you, outside every yard, can attach; a yard that does not run refuses with `yard-stopped`, and one with a [`sandyard task`](#sandyard-task) whose program still waits refuses with `waited-for`.

If another terminal takes over, the first terminal reports how many unread bytes it discarded, if any. Bytes flushed at the two-second limit are not counted.

Without a terminal, an input that cannot be read does not stop the run, because the run does not belong to this program. The command gets no end of its input as long as `sandyard attach` stays, and the exit code is not 0 then. When the command had ended before, its own exit code comes back.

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

If `publish` or `unpublish` cannot write its confirmation to standard output, the change still stands. Sandyard repeats the confirmation on standard error and exits with `1` (`output-failed`).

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

If `publish` or `unpublish` stops waiting while its request is still in the queue, the yard skips that request. If the yard already took it, the ports may have changed even if the reply never arrived. Check the `PORTS` column of `sandyard ls` before trying again. The change can still be under way at that moment, so look once more after a few seconds when the list does not show it. A port that the yard has not opened yet stays closed once `publish` has stopped waiting.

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

Ctrl-C, or closing the terminal, ends the command after Sandyard has stopped the offline yard and deleted the unfinished checkpoint, usually a moment later. When the offline yard has saved the checkpoint and answered by then, the command still says so. Otherwise it says that it could not confirm whether the checkpoint was saved. For a missing reply it also says: "Cleanup may be incomplete. The next checkpoint or undo will retry cleanup when it can lock the yard." A second Ctrl-C ends it at once.

```sh
sandyard checkpoint
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard undo

Bring the newest checkpoint of a stopped yard back, exactly, or the one that you name. An old copy from a change of branch counts too, while you are on its branch. Sandyard duplicates the newest saved checkpoint for the current worktree into a fresh staging folder inside an offline yard, swaps it into place with one atomic rename, and marks any earlier `sandyard diff` review out of date. The checkpoint itself stays saved.

When the copy that was there holds the agent's work, ignored files or empty folders, Sandyard keeps it and prints the command that brings it back, `sandyard undo --checkpoint <ID>`. `sandyard undo` alone never takes that one, so it gives you the same checkpoint again. When the copy holds nothing of that kind, it is deleted without following symbolic links. A delivery with `sandyard sync` alone does not keep the copy. When Sandyard [suggests a `git branch` command](#sandyard-prune), run it at once to keep that commit. A copy with the agent's commits or other work stays until you bring it back or delete it. Copies with only ignored files or empty folders count towards the same two per worktree as those from a branch change. A start names the copy and its undo command before it goes. A [missing landing](going-back.md#old-copies-after-a-change-of-branch) gives the oldest one extra start. Use the printed `git branch` command before then.

An [old copy that was kept after a change of branch](going-back.md#old-copies-after-a-change-of-branch) counts too, but only while you are on its branch. Use `sandyard undo --checkpoint <ID>` with the number printed when the copy was kept. This selects that copy even after you save another checkpoint. When a later checkpoint comes first, `sandyard undo` names the command for the old copy. When `sandyard undo` has brought one back, it is no longer kept beside the copy.

Refuses with `yard-busy` while a run is active, `disk-reserve-low` if duplicating would cross the disk reserve, or `unsafe-folder` if the checkpoint is nested deeper than 512 levels or unreadable, if this worktree has no checkpoint that fits your present branch, or if the one that you name does not exist or is an old copy for another branch. Only the project copy is restored; the yard's home folder and packages installed outside the copy stay as they are. See [Going back](going-back.md).

Ctrl-C, or closing the terminal, ends the command after Sandyard has stopped the offline yard and cleaned up, usually a moment later. When the offline yard has restored the copy and answered by then, the command still says so. Otherwise it says: "Stopped. Sandyard could not confirm whether it restored the copy of yard NAME." It offers `sandyard diff` if the copy is available and `sandyard prune` to look for kept copies. For a missing reply it also says: "Cleanup may be incomplete. The next checkpoint or undo will retry cleanup when it can lock the yard." A second Ctrl-C ends it at once.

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

`sandyard push on` reads the repository's GitHub remote, warns if a file in `.github/workflows/` can run on `agent/*` pushes or pull requests, and checks with a short-lived `administration: read` token that every active ruleset restricting updates on the default branch refuses to let the GitHub App bypass it. Only when that check passes does it store the App's private key by App ID outside every yard in `~/.local/share/sandyard/secrets/` (refusing to overwrite a different key unless `--replace-key` is given alongside `--app-id` and `--key-file`), grant this project access when `--key-file` was supplied, and turn pushing on for the project (or for one yard with `--yard`). Switching Apps with `--yard` leaves pushing off for all other yards of the project. A name containing `..` or ending in `.lock` cannot be used in a Git branch. For such a yard, `push on --yard NAME` refuses. With pushing on for the project, the preview and the start warn that the yard cannot push or open pull requests. Without `--app-id` or `--key-file`, Sandyard asks for them in your terminal (reusing a stored key only when the project holds a grant for that App). The branch rule check runs again at every yard start for the planned App. A running yard started without pushing, after `push off` or `push revoke` for its App, or for another repository or App, needs a new start.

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

At start, Sandyard gives a yard a route (`NAME.key.sandyard.internal`) and a fresh per-run placeholder (`SANDYARD_KEY_NAME` and `SANDYARD_KEY_NAME_URL`) only for stored keys granted to that project whose server is on that run's server list, plus the matching key route for a preset's model API host on a cloud run. [Grok Build](agents.md#grok-build) refuses to start with both a saved sign-in and a key for `api.x.ai` (`sign-in-and-key`). With [a model server of your own](agents.md#model-servers-of-your-own), Claude Code and Codex leave the cloud key unused. Linked worktrees share one project grant, whereas separate clones, copies, moved folders, and new repositories created at an old path do not. Revoking a key's last project leaves it `assigned to none` (`grant-required`). Direct connections to a bound server stay closed. On every request, the route reads the current key and binding, checks the placeholder, project grant, and binding, swaps the real key in only for that HTTPS request, refuses redirects and compressed answers, and masks the key (and its base64 and base64url forms) in the response. An answer with one of them in the name of a header is not passed on (`key-answer`). Revoking a grant or removing a key stops the next request in a running yard.

Refuses wildcards, single-label names, IP addresses, port `0` and port `80`, reserved or local domains, subscription sign-in hosts, framing or proxy headers, `CONNECT` and `TRACE`, and path `/` alone (`invalid-rules`). Removing a key unlinks its files; on hosts using `0600` private files rather than `systemd-creds`, unlinked bytes may remain on disk or in snapshots, so also rotate or revoke the key at the provider. Key-route requests are capped at 1 MiB; see Limits, [sections 3](limits.md#3-the-agents-sign-in-lives-inside-the-yard) and [5](limits.md#5-a-key-or-login-can-do-all-that-it-allows) and [Service-bound API keys](keys.md).

```sh
sandyard key add model --project . --host api.example.com --header x-api-key --path /v1/
sandyard key grant model --project ~/work/other
sandyard key revoke model --project ~/work/other
sandyard key ls
```

| Option | What it does |
| --- | --- |
| `NAME` | The name of the key. With `add`, up to 63 letters, digits, `.`, `_` and `-`, with a letter or digit at both ends. A new name is refused if another key already gives its variable ([why](keys.md#what-a-binding-restricts)) |
| `--project <FOLDER>` | With `add` (can be given again): a project that gets access. With `grant` or `revoke`: the project folder (without it, the current folder) |
| `--host <HOST>` | With `add`: the server that the key is for |
| `--port <PORT>` | With `add`: the port of that server (default `443`). Port `0` and port `80` are refused |
| `--header <HEADER>` | With `add`: the header that carries the key. Framing and proxy headers are refused |
| `--method <METHOD>` | With `add`: an HTTP method that the key may be used for. Can be given again. Without it, any |
| `--path <PREFIX>` | With `add`: the beginning of a path that the key may be used for. Can be given again. `/` alone is refused |
| `--json` | With `ls`: give the list as data, one JSON object |

## sandyard model

`sandyard model ls --json` gives one [list of named model servers](schema/model.json).

Name your own model servers outside every yard, each pinned to one numeric address and one TLS certificate. Pass the model server option on `sandyard run` or `sandyard task` (with `--model ID` when the server lists more than one model for an agent) to open that server for that single run only; `.sandyard.toml` and rules files can never enable a model server, a new start without that option stays closed, and all cloud and sign-in servers of the preset stay closed. A plain command keeps its allowed servers, including any cloud servers you allowed. Only the combinations of agent, server program and place that [have passed our trial](agents.md#model-servers-of-your-own) can start. For an untried combination, `sandyard run` and its preview name what was refused. `sandyard task` gives the code and points to the preview. The server program is the one that you named with `--server`: Sandyard does not ask the server which program or version it is. The place follows from the address. `sandyard model off` switches the model server off in a running yard, cutting open answers within two seconds and refusing new requests for the rest of the run (there is no `on` for the same run). The log of the run says when. `sandyard model add` accepts only a numeric `IP:PORT` (or `[IPv6]:PORT`) on this computer (`127.0.0.0/8`, `::1`), in a private network (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), or in Tailscale (`100.64/10`), and refuses hostnames, port `0`, IPv6 zone identifiers, broadcast addresses, link-local or cloud metadata addresses, IPv4-mapped IPv6 addresses, and public internet addresses (`invalid-rules`). The PEM file must hold exactly one X.509 v3 certificate with an RSA (2048 to 8192 bits), ECDSA (P-256 or P-384), or Ed25519 key; every connection requires TLS 1.3 with no session resumption and verifies both the exact certificate bytes and its signature before any request byte leaves. An expired certificate is still pinned and its end date is shown. Running `sandyard model add` with a name that already exists replaces the server; if `--key` is omitted on replacement, any previously stored key for that name is deleted. With `--key`, Sandyard reads a visible-ASCII key for the server from standard input and stores it outside every yard bound to that server's address and certificate; `sandyard model rm` removes the server, any leftover staging file, and any stored key, and `sandyard model ls` lists the servers without ever reading a key. Once the secret store holds an encrypted entry, any earlier unencrypted model key is marked `not-encrypted` and refused until you run `sandyard model add` with `--key` again (see [Where keys are stored on the host](keys.md#where-keys-are-stored-on-the-host)).

```sh
sandyard model add local --server llama-server --address 127.0.0.1:8443 --certificate ~/certs/llama.pem --model qwen2.5-coder
sandyard model ls
```

[Start Claude with this server](#start-with-a-model-server). While the yard runs, you can switch off its access from another terminal in the same project.

```sh
sandyard model off --yard local-test
```

This removes the server from your list.

```sh
sandyard model rm local
```

| Option | What it does |
| --- | --- |
| `NAME` | The name of the model server |
| `--server <PROGRAM>` | With `add`: the program that serves the model, `llama-server` or `vllm`. Sandyard takes your word for it and does not check it |
| `--address <IP:PORT>` | With `add`: numeric `IP:PORT` (or `[IPv6]:PORT`) on this computer, a private network, or Tailscale |
| `--certificate <FILE>` | With `add`: PEM file holding the server's own TLS certificate |
| `--model <ID>` | With `add`: a model ID that yards may request from this server. Can be given again |
| `--key` | With `add`: read a key for this server from standard input and keep it outside every yard |
| `--json` | With `ls`: give the list as data, one JSON object |
| `--project <FOLDER>` | With `off`: the folder of your project. Without it, the current folder |
| `--yard <NAME>` | With `off`: the name of the yard. Needed when the project has several |
| `--run <NAME>` | With `off`: the name of the run, as its first message says it |

## sandyard tools

Choose the folders with programs that every yard can read. These are the folders in `tool_dirs` in [`~/.config/sandyard/config.toml`](settings.md#your-rules). A yard needs them for an agent that is installed only for you, such as one in `~/.local/bin`. When `sandyard run` cannot start an agent for that reason, it prints this command with the right folders. For a folder in another Git project or with a version in its path, and for a yard with a list of its own, it prints a `tool_dirs` line instead. For a folder in the project itself it prints neither, because no yard would start there with it: install the program outside the project.

```sh
sandyard tools add -- ~/.local/bin ~/.local/share/claude/versions
```

| Argument | What it does |
| --- | --- |
| `FOLDER...` | With `add`: the folders with programs. Each one is shown read-only, with everything below it |

`sandyard tools add` shows how much each folder holds, up to ten of its names, and which agents a yard starts from there. It warns when an agent starts from another place today, and when a folder lies in a Git project, because no yard of that project starts as long as the folder is listed. It also warns when only the program of an agent leads into a Git project, for example through a link, because work that you land there could replace it. Then it asks, and only `yes` adds the folders, all of them or none. The question needs a terminal for its input, its output and its error output, and what was typed before the question does not count.

- **Every yard of every project** can read the folders from its next start, and `sandyard test` too. That is everything below them, and also what comes into them later. No yard can write there. A yard with a `tool_dirs` list in its own `rules.toml` keeps that one. Only a project in which one of the folders lies can start no yard and no test any more.
- The command refuses a folder that no yard may show (`unsafe-folder`): one that is missing, lies behind a link, is or holds a mount, or can be changed by others, your home, a place where keys and sign-ins can lie, and Sandyard's own folders. It also refuses a name with letters that nobody can see. It looks again after your `yes`, and adds nothing if there is another folder in that place by then or if `tool_dirs` has changed.
- New folders come last in the list. All other lines of the file stay as they are.
- To take a folder out again, delete it from `tool_dirs` in `config.toml`. Yards that already run keep it until they stop.

A start refuses a tool folder that is or lies in its own project, also in another worktree of it. An agent could commit a program there, and after `sandyard land` the next yard would start it. For the same reason `sandyard run` and `sandyard task` start no agent whose program lies in the project, or is reached through a link or by a first script interpreter there. When an agent's program leads into another Git project that currently has a yard (including its linked worktrees and submodules), or leads into the start's own project (also before its first yard) or another project with a yard through a second to fifth chained script or a full path in a `#!` first line, `sandyard run` and `sandyard task` warn on standard error at every start without refusing (`sandyard task` keeps its JSON on standard output unchanged). `sandyard tools add` inspects the same chained scripts and `#!` paths. A tool folder that only holds a project is allowed, and another Git project without yards (such as `~/.nvm` or Homebrew) stays silent. A Git folder that Sandyard cannot use as a project, such as one that root cloned, warns only if a yard was made for it before. If not all yards can be read, a program in another Git project warns too, and the warning says that agents may work there. A name after `env` in such a line is looked for in `/usr/local/bin`, `/usr/bin` and `/bin`. Sandyard does not know which files a program runs inside a script body or opens later, so do not list a program that loads parts of itself from a project where agents work.

## sandyard delete

`sandyard delete --dry-run --json` gives one [preview](schema/preview.json), including any refusal. If Sandyard cannot read the project's push settings, the yard keeps its name. The preview checks those settings without changing them.

An explicit deletion can remove a copy that holds an earlier delivery you no longer have on a branch or tag, as long as your project still has the commit; when the yard can hold its last copy, `delete` refuses (see below). Once the worktree of an old copy and its Git folder are both gone from their recorded places, even because the whole project moved or its disk is not mounted, a landing or a delivery in that old copy alone does not stop a deletion, and the preview does not name it: keep such a commit on a branch or tag first, and bring the project back before you rely on the preview. Check `sandyard delete --dry-run` first. [`sandyard prune`](#sandyard-prune) can warn that an old copy holds the last copy of a delivery. An old copy can still hold one even if there is no warning.

Delete a yard, with its copies, checkpoints, and sign-ins. The logs stay.

A deletion command that Sandyard prints includes `--project FOLDER --yard NAME --instance ID` so you can paste it from another folder. It deletes only that instance under the usual rules or finishes removing its remains, and refuses if it cannot verify the project and instance.

Refuses while a yard is running (`yard-busy`); `--force` does not delete a running yard. Also refuses when a copy has commits since its saved base or commits that no branch names (`unlanded-commits`) or uncommitted files (`uncommitted-work`), unless `--force` is given. Even a commit already on your branch can count after `sandyard undo`. Commits that landed from the yard keep it too when no branch and no tag of your project has them any more, for example after a reset, an amend, a squash or a rebase. When Sandyard cannot tell, it refuses as well (`work-unknown`). Right before the yard goes, a branch or tag of yours must still hold each commit that the look has counted as yours because a branch or tag had it, see [the last look at your branches](limits.md#other-practical-limits). When landed commits have gone from them meanwhile, `delete` refuses with `unlanded-commits`, and the next `delete` counts them. A delivery that has gone does not stop it while your project still has the commit: the answer names it with the `git branch` command that keeps it. When your project does not have it any more, or Sandyard cannot tell, the yard can hold the last copy, and `delete` refuses with `unlanded-commits` (see [a delivery that only the yard has](limits.md#other-practical-limits)); when Git in your project does not answer, it refuses with `git-failed`. Two checks need your project: whether what has landed from the yard is still on a branch or tag of yours, and whether a commit that you delivered is still there. When the project is not at its recorded place, for example on a disk that is not mounted or with its `.git` moved away, they cannot be done. A yard with a landing or a delivery then stays, with `work-unknown`, `unlanded-commits` or `git-failed`; a yard with neither goes. Another refusal, such as `uncommitted-work`, can come first. Bring the project back and run the command again without `--force`. If it is gone for good, look with `sandyard ls`, check the yard that has this name now, because a name can be used again, and give `--force` and `--yard=NAME` yourself. When the folder of the project is there but cannot be opened, `delete` refuses with `unsafe-folder`, also with `--force`: make it readable again and run the command there. Old copies are the exception: when neither the worktree of one nor its Git folder is at its recorded place, its landings and deliveries alone do not stop the deletion. This is only about the yard from which the commits landed: for another yard on the same branch they are commits of yours, and taking them back does not keep that yard. Files that Git ignores do not stop it, and go with the yard. `sandyard prune` is stricter: it also keeps a yard with ignored files. `--dry-run` says how many ignored files there are and which folders have the most, without the file names. It cannot be combined with `--force`. For OMP, both `sandyard delete` and its preview say "maybe a sign-in", because its database is there with and without one.

Without `--force` it also refuses (`unsafe-folder`) when `HOME` or an `XDG_*` variable puts your home or one of Sandyard's folders [where a yard can write](design.md#4-folders-and-rules): an agent could then change what `delete` reads there before it decides. Set the variable that the message names, and try again. `--force` goes on with such a setting, and also deletes work that is nowhere else.

A yard can be the only other place of what has just landed. `sandyard land` waits until the disk of your project has it. After a landing by hand, `delete` waits before anything goes, and beside programs that write a lot this can take minutes. After a second it says so, and Ctrl-C ends it with nothing deleted. If the disk reports an error, nothing is deleted unless `--force` is given. The same holds for `prune`, for a throwaway yard after its run, for `undo`, and for a start that gives the yard a new copy.

When the first run of a throwaway yard ended suddenly, for example because the computer lost its power, the yard may not have its name yet. Then `sandyard delete --yard NAME` gives it its name first, also with `--dry-run`, and treats it as any other yard. In the same way, `delete` first finishes what a command has left that was killed in the middle, for example an old copy that is half deleted. The preview then says so, and that nothing else was changed.

Ordinary `sandyard delete` and its preview report work in the copies first and mention any checkpoints. Even with clean copies, they refuse if you have saved a checkpoint (`uncommitted-work`) or if checkpoints cannot be counted (`work-unknown`). An [old copy that was kept after a change of branch](going-back.md#old-copies-after-a-change-of-branch) stops them if it has commits that no branch names, other work that `sandyard undo` has kept, or a missing landing while the project is still there. For old copies only, the landing also counts as saved if a commit on one of your branches since the landing's base has exactly the same files as the landing. Otherwise the report names what goes with the yard. `sandyard undo` replaces this worktree’s copy with its newest saved state, and keeps a checkpoint that you have saved and any work that the replaced copy holds. Only `sandyard delete --force --yard NAME` deletes the yard with its checkpoints.

```sh
sandyard delete --dry-run
```

| Option | What it does |
| --- | --- |
| `--force` | Delete it also with work that is nowhere else. A running yard is still refused |
| `--instance <ID>` | With `--yard`, delete only this instance of the yard or finish removing it |
| `--json` | With `--dry-run`, give the preview as one JSON object |
| `--dry-run` | Only say what would go, and whether this would refuse. Deletes nothing |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard setup

Ubuntu only: install the small rule and the helper that build the walls. Uses `sudo` and asks for your password. Refused on WSL 2. `--remove` is let through there, and refuses as well where AppArmor is off, as it usually is on WSL 2.

```sh
sandyard setup
```

| Option | What it does |
| --- | --- |
| `--remove` | Take the rule and the helper away again |

`--remove` refuses before the password question where it cannot see the rules of AppArmor: where AppArmor is off, as it usually is on WSL 2 or after a start with `apparmor=0`, and where securityfs is not mounted. It cannot tell then whether the rule is still loaded, or whether a yard still uses the helper. Start the computer with AppArmor on, and run it again; where only securityfs is not mounted, mount it as the message says (`sudo mount -t securityfs securityfs /sys/kernel/security`), and run it again.

When the rule or the folder that is there differs from the one of this version, for example because it is older or you have changed it, setup says so before it asks for your password, and when it cannot read one of them before that, it says so too. It replaces it and keeps the old one beside it, under a name with the date: `/etc/apparmor.d/.sandyard.old-DATE` and `/usr/lib/.sandyard.old-DATE`, with a number after it for a second one of the same day. Setup writes and checks the dated copy of a changed rule before it replaces the rule. You can read the copy without `sudo`. If setup fails and restores the rule, it removes the copy it just made. When setup cannot read the old rule at the end, it leaves it where it is, at `/etc/apparmor.d/.sandyard.setup`, and says so; the next `sandyard setup` keeps it beside in the same way. AppArmor does not load a file whose name starts with a dot. `sandyard setup --remove` does not put the old one back, but names it before the password question; delete it when you do not need it. When an update was interrupted after it had replaced one of them, `sandyard setup --remove` keeps the old one beside it in the same way and names it at the end.

## sandyard help

Print this message or the help of the given subcommand(s).

```sh
sandyard help run
```

| Option | What it does |
| --- | --- |
| `COMMAND...` | Print help for the subcommand(s) |
