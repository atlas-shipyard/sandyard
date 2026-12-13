# Commands

This page lists every command of `sandyard` and what each one does.

`sandyard` and all of its commands except `help` take `-h, --help` to print help, and the top level also takes `-V, --version` to print the version.

| Command | What it does |
| --- | --- |
| `run` | Run an agent, or any command, in a yard |
| `check` | Check every protection that a yard needs on this computer |
| `allow` | Let a yard reach one more server, from its next start |
| `admit` | Let the agent have one file that is not committed |
| `diff` | Show what the agent has committed, with the risks first |
| `land` | Add exactly the commits that `sandyard diff` has shown to your branch |
| `stop` | End a run, with everything that it has started |
| `log` | Show what a run was allowed to do, and what was blocked |
| `delete` | Delete a yard, with its copies and its sign-ins. The logs stay |
| `setup` | Ubuntu only: install the small rule and the helper that build the walls. Asks for your password |
| `help` | Print this message or the help of the given subcommand(s) |

## sandyard run

Run an agent, or any command, in a yard. The agent is `claude` or `codex`; without an agent, give a command after `--`.

```sh
sandyard run claude
sandyard run -- npm test
```

| Option | What it does |
| --- | --- |
| `AGENT` | The agent. Without it, give a command after `--` (possible values: `claude`, `codex`) |
| `COMMAND...` | The command to run in the yard, or more words for the agent |
| `--unattended` | Let the run go on when the terminal or the connection closes |
| `--memory <MEMORY>` | The most memory for this run, for example `3G` or `512MiB` |
| `--max-processes <MAX_PROCESSES>` | The most processes and threads for this run |
| `--cpus <CPUS>` | The most processors for this run, for example `1.5` |
| `--time-limit <TIME_LIMIT>` | The run ends after this time, for example `12h`, `30m` or `45s` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--resolve` | Start the agent also when your new commits do not fit its work. It gets them as a branch `yours/BRANCH`, so that you can ask it to merge them |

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

Show what the agent has committed, with the risks first.

```sh
sandyard diff
```

| Option | What it does |
| --- | --- |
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

Show what a run was allowed to do, and what was blocked.

```sh
sandyard log
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--run <NAME>` | The name of the run. Without it, the newest run of the yard |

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
