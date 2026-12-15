# Commands

This page lists every command of `sandyard` and what each one does.

`sandyard` and all of its commands except `help` take `-h, --help` to print help, and the top level also takes `-V, --version` to print the version.

| Command | What it does |
| --- | --- |
| `run` | Run an agent, or any command, in a yard |
| `check` | Check every protection that a yard needs on this computer |
| `allow` | Let a yard reach one more server, from its next start |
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

Run an agent, or any command, in a yard. The agent is `claude` or `codex`; without an agent, give a command after `--`. The agents `grok` and `omp` are named already, and refuse with `not-built` until their presets are built. The options `--live`, `--read-only`, `-e` and `--detach-keys` are not built yet either: a run that gives one refuses with `not-built` and exit code 69 before anything starts.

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

## sandyard check

Check every protection that a yard needs on this computer.

```sh
sandyard check
```

This command has no options of its own.

## sandyard allow

Let a yard reach one more server, from its next start.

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

Take a server away from every running yard of the project, and from its rules.

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

```sh
sandyard deny example.com
```

| Option | What it does |
| --- | --- |
| `SERVER` | The server as `NAME` or `NAME:PORT`. Without a port it is `443` |
| `--global` | For all yards, and not only for this project |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard admit

Let the agent have one file that is not committed.

```sh
sandyard admit data/sample.csv
```

| Option | What it does |
| --- | --- |
| `FILE` | The file in your project |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard diff

Show what the agent has committed, with the risks first. The option `--json` is not built yet: it refuses with `not-built` and exit code 69, and does nothing.

```sh
sandyard diff
```

| Option | What it does |
| --- | --- |
| `--json` | Give the report as data, one JSON object, with the same content |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard land

Add exactly the commits that `sandyard diff` has shown to your branch.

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

Show what a run was allowed to do, and what was blocked. The option `--follow` is not built yet: it refuses with `not-built` and exit code 69, and does nothing.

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

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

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

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

```sh
sandyard shell
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard attach

Come back to the terminal of a run that goes on without you.

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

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

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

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

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

```sh
sandyard unpublish 3000
```

| Option | What it does |
| --- | --- |
| `[HOST_PORT:]PORT` | The port in the yard, or `HOST_PORT:PORT` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard checkpoint

Save the copy of a stopped yard, so that `sandyard undo` can bring it back.

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

```sh
sandyard checkpoint
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard undo

Bring the newest checkpoint of a stopped yard back, exactly.

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

```sh
sandyard undo
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard push

Let the agent push its own branches to GitHub, or not. `sandyard push on` and `sandyard push off` are the two forms.

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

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

Keep keys outside every yard, each bound to one service. `sandyard key add` stores a key that it reads from the standard input, `sandyard key rm` takes it away, and `sandyard key ls` lists the names and bindings, never a key.

This command is not built yet. It refuses with `not-built` and exit code 69, and does nothing.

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

Delete a yard, with its copies and its sign-ins. The logs stay.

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
