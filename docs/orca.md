# Using Sandyard with Orca

Orca manages Git worktrees and terminals on your computer, while Sandyard runs an agent inside an isolated yard with its own copy of that worktree's branch. Your worktree stays untouched until you review what the agent committed and land it.

For the full list of commands and options, see [Commands](commands.md). For first-time setup, see the [Guide](guide.md). For what a yard does not protect against, see [Limits](limits.md).

## Start a yard from an Orca worktree

Open a terminal in your Orca worktree and start an agent or a command with one command:

```sh
sandyard run claude
```

You can also run Codex (`sandyard run codex`), Grok Build (`sandyard run grok`), OMP (`sandyard run omp`), or any plain command after `--` (`sandyard run -- /usr/bin/true`), or point to the worktree from another folder with `--project`:

```sh
sandyard run --project /path/to/worktree claude
```

On the first start, Sandyard clones only what is committed on that worktree's branch, with its [whole history](limits.md#4-data-can-leave-through-an-allowed-server), into a private copy. Uncommitted files in the worktree stay outside unless you explicitly admit one with `sandyard admit FILE`. Several worktrees of the same project share an idle yard, each with its own isolated copy; if a yard is already running, starting a second run creates another yard (`yard-2`, `claude-2`, and so on), and later commands select it with `--yard NAME`.

## Watch yards with `ls --json`

To list every yard on this computer as machine-readable data without starting a yard, holding up another command, or running Git inside any copy, run:

```sh
sandyard ls --json
```

`sandyard ls --json` writes one JSON object on one line, beginning with `schema_version`, with `more_yards_fit` (an estimated count of how many more default yards fit right now, or `null` when unknown) and `yards`. Each entry in `yards` identifies the `yard` name, `project` root, active `worktree` path (plus all `worktrees` recorded in that yard), `kind`, `agent`, `state` (`running`, `stopped`, `stale`, `broken`, `starting`, `interrupted`, or `unknown`), `reason`, `run` name, `started_at` timestamp, live held `memory_bytes` (without reclaimable file cache), `memory_guaranteed_bytes`, `memory_limit_bytes`, `unlanded_commits` counted from the receiving repository, `blocked_connections` and `blocked_connections_more` from the run's log, allocated `disk_bytes`, and `disk_bytes_more`. `reason` is null for a `running` or `stopped` yard, and otherwise says why the yard is in that state. `disk_bytes_more` is true when `disk_bytes` is only a lower bound. `ports` lists the open published ports of a yard that runs, as objects with `host_port` and `yard_port`. It is empty when no port is open, and always for a `stopped` yard; `null` means that the list is not known, as for a yard that is `stale`, `starting`, `interrupted` or `unknown`, or `broken` and not running. `starting` is a yard whose first start goes on; it has no `run` yet. `interrupted` is a yard whose first start was cut off; its `reason` says whether its command may have run. `state` says whether the yard runs, not `ports`. The full schema is committed in [docs/schema/ls.json](schema/ls.json). When `sandyard ls --json` refuses before it writes the list, the refusal goes to standard error and standard output has no JSON object. That includes a yards folder that is not private, and a failure to find the folders of Sandyard.

## Follow live connections with `log --follow --json`

To watch a running yard's network activity and run lifecycle as events arrive, run:

```sh
sandyard log --follow --json
```

Pass `--project FOLDER`, `--yard NAME`, or `--run NAME` when you run it outside the worktree or when several yards exist. `sandyard log --follow --json` reads the run's log from a held open file, emits one versioned JSON object per line, escapes control and unseen characters so output from a yard cannot steer a terminal or break line framing, and exits once the run's end record arrives. The full schema is committed in [docs/schema/log.json](schema/log.json).

## Review with `diff --json` and land from the worktree

Once the run finishes, inspect what the agent committed before anything touches your worktree:

```sh
sandyard diff --json
```

`sandyard diff --json` builds the same security-first report as `sandyard diff` from the verified receiving repository, without running any agent code, Git hook, filter, or editor task. It writes one JSON object on one line beginning with `schema_version`, identifying `yard`, `project`, `worktree`, `branch`, `base_commit`, `head_commit`, `reviewed`, `files_changed`, `files_touched`, `commits_total`, `commits_more`, `commits`, `risks_total`, grouped `risks` (with `runs_itself` and hidden-item counts), `admitted_total`, `admitted_more`, `admitted` matches, `taken_back` warnings (`is_any`, `commits_total`, `commits_more`, `commits`, `files_total`, `files_more`, `files`, `deleted`), `uncommitted_in_yard`, `more_uncommitted`, `left_behind`, `other_branch_count`, `left_behind_worktrees`, `hidden_in_yard`, `nested_in_yard`, `unfinished_in_yard`, `ignored_in_yard`, `ignored_folders`, and `left_unknown`. When `left_unknown` is not null, it says why Sandyard cannot tell what is not committed; the numbers about it are then 0 and mean nothing. The full schema is committed in [docs/schema/diff.json](schema/diff.json).

Three important notes when driving `sandyard diff --json` from a program:

- **Exit code 0 is required.** `reviewed: true` is written in the JSON line before the review record is persisted to disk. If writing to stdout breaks, if stdout leads to `/dev/null`, or if saving the review record fails, the command exits non-zero and nothing counts as reviewed. Callers must treat a JSON line as a recorded review only when `sandyard diff --json` exits with status `0`.
- **A refusal before the report.** When `sandyard diff --json` refuses before it writes the JSON line, the refusal goes to standard error and standard output has no JSON object. That includes a failure to find the folders of Sandyard.
- **Summary caps and file contents.** `sandyard diff --json` counts as the review for `sandyard land`, even though it omits file contents and full file lists, names at most the newest 100 commits (`commits_more` counts hidden older commits), and caps risk items per category (`more_runs_itself` and `more_other`). `sandyard land` still lands all commits up to `head_commit`. Run plain `sandyard diff` without `--json` whenever `commits_more`, `admitted_more`, `taken_back.commits_more`, `taken_back.files_more`, `more_runs_itself`, or `more_other` is above `0`, or whenever you want to read the line-by-line file contents before landing.

After reviewing, land those exact commits onto the worktree's branch:

```sh
sandyard land
```

Your worktree remains unchanged until `sandyard land` runs, and `sandyard land` refuses if the worktree moved or if commits have not been reviewed yet. See [When Sandyard refuses](refusals.md) for refusal codes and recovery steps.

## Versioned JSON contract

All three JSON commands (`ls --json`, `log --follow --json`, and `diff --json`) share one writer and emit `schema_version` as their first field. `schema_version` increases whenever a field is removed, renamed, or changes type; adding a new field keeps the same version. So does a new value of `state` in `ls --json`, such as `starting` or `interrupted`: treat a state that you do not know as `unknown`. The schema files allow no field that they do not name, so check an output with the schema files of the version that wrote it. Untrusted text from inside a yard is always serialized inside string values with control and invisible characters escaped, and never becomes a JSON key.

In `sandyard diff --json`, `project` and `worktree` are raw host paths matching `sandyard ls --json`. Strings that originate from inside a yard's commits (`branch`, `commits[].subject`, `risks[].items[].path`, `risks[].items[].details`, `admitted[].path`, `admitted[].same_as`, `taken_back.files[].path`, `left_behind[].name`, `left_behind_worktrees`, `ignored_folders[].name`, and `left_unknown`) are escaped text rather than raw filesystem paths: control characters, invisible characters, invalid UTF-8 bytes, quotes, and backslashes appear as visible escape sequences, while consecutive spaces are preserved so distinct paths such as `x  y.sh` and `x y.sh` never collapse into the same JSON value.

## What stays out of a yard

Sandyard gives Orca no special access inside a yard, and nothing of Orca's host state reaches a yard that Orca starts:

- **Environment variables.** Every `ORCA_*` variable from Orca's terminal is dropped before the yard starts; the starter verifies the exact allowed variable list and refuses anything else.
- **Files, settings, and home commands.** Your home folder, Orca's configuration and state directories, your host Git configuration, uncommitted files in the worktree, and Orca CLI shims installed under your home folder are invisible inside the yard. (If an `orca` binary were installed system-wide under `/usr`, `/usr` is mounted read-only inside ordinary yards, though it still could not reach Orca's environment, files, or sockets.)
- **Local sockets and loopback services.** The yard runs in a private mount namespace and a private network namespace with pathname Unix sockets blocked, so probes inside a yard cannot reach Orca's Unix sockets or host loopback listeners.

What an agent writes to standard output or standard error still appears in Orca's terminal, where Orca and anything reading that terminal can observe it. Inside the yard itself, however, the agent cannot read Orca's settings or environment, run Orca shims from your home folder, or connect to Orca's sockets or local API listeners.
