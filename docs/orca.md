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

`sandyard ls --json` writes one JSON object on one line, beginning with `schema_version`, with `more_yards_fit` (an estimated count of how many more default yards fit right now, or `null` when unknown) and `yards`. Each entry in `yards` identifies the `yard` name, `project` root, `worktree` path of the current or last run, all `worktrees` with a copy in that yard, `kind`, `agent`, `state` (`running`, `stopped`, `stale`, `broken`, `starting`, `interrupted`, or `unknown`), `reason`, `run` name, `started_at` timestamp, `nobody_waits`, live held `memory_bytes` (without reclaimable file cache), `memory_guaranteed_bytes`, `memory_limit_bytes`, `unlanded_commits`, `blocked_connections` and `blocked_connections_more` from the run's log, allocated `disk_bytes`, and `disk_bytes_more`. `worktree` is `null` when Sandyard cannot tell which path the run used. Even if `worktrees` has only one entry, a start in another worktree may have stopped before it made a copy. In an older yard with several copies, the run may have left no record of its choice. `unlanded_commits` is `null` unless `ls` can match the current review to a finished `diff` and verify the branch tips and notes for every copy. It is `0` when the corresponding owner branches contain all current tips and every reviewed tip still recorded. A positive number counts the commits missing from the target branch when only the copy shown by that `diff` has commits left and its current and recorded tips all match the one shown on that branch. Otherwise it is `null`. `reason` is null for a `running` or `stopped` yard, and otherwise says why the yard is in that state. `disk_bytes_more` is true when `disk_bytes` is only a lower bound. `ports` lists the open published ports of a yard that runs, as objects with `host_port` and `yard_port`. It is empty when no port is open, and always for a `stopped` yard; `null` means that the list is not known, as for a yard that is `stale`, `starting`, `interrupted` or `unknown`, or `broken` and not running. `starting` is a yard whose first start goes on; it has no `run` yet, except when `nobody_waits` is true. `nobody_waits` is true while a run goes on whose `sandyard task` was killed: its time limit ends it, or `sandyard stop --run NAME` with its `run`. `interrupted` is a yard whose first start was cut off, or whose deletion stopped half-way, which leaves the same folder; its `reason` says whether its command may have run. `state` says whether the yard runs, not `ports`. The full schema is committed in [docs/schema/ls.json](schema/ls.json). When `sandyard ls --json` refuses before it writes the list, the refusal goes to standard error and standard output has no JSON object. That includes a yards folder that is not private, and a failure to find the folders of Sandyard. In the [list from `sandyard ls --waiting --json`](schema/waiting.json), check `comparison_error` on each row with a count. If it is not `null`, an empty `shared` list says nothing about overlap. `shared[].reason` says why a particular yard could not be checked.

## Follow live connections with `log --follow --json`

To watch a running yard's network activity and run lifecycle as events arrive, run:

```sh
sandyard log --follow --json
```

Outside the worktree, add `--project FOLDER`. When the project has several yards, name one with `--yard NAME`, or a run with `--run NAME`: `--project` alone is refused then. `sandyard log --follow --json` reads the run's log from a held open file, emits one versioned JSON object per line, escapes control and unseen characters so output from a yard cannot steer a terminal or break line framing, and exits once the run's end record arrives. If only an incomplete log remains and user systemd repeatedly gives no answer, the follower needs a readable start line for this run. With it, the follower emits a final `notice` that the run's end is unknown and exits with code 1. If the first line is missing or damaged, the follower can keep waiting. The full schema is committed in [docs/schema/log.json](schema/log.json).

## Review with `diff --json` and land from the worktree

Once the run finishes, inspect what the agent committed before anything touches your worktree:

```sh
sandyard diff --json
```

`sandyard diff --json` builds the same security-first report as `sandyard diff` from the verified receiving repository, without running any agent code, Git hook, filter, or editor task. It writes one JSON object on one line beginning with `schema_version`, identifying `yard`, `project`, `worktree`, `branch`, `base_commit`, `head_commit`, `reviewed`, `files_changed`, `files_touched`, `commits_total`, `commits_more`, `commits`, `risks_total`, grouped `risks` (with `runs_itself` and hidden-item counts), `admitted_total`, `admitted_more`, `admitted` matches, `taken_back` warnings (`is_any`, `commits_total`, `commits_more`, `commits`, `files_total`, `files_more`, `files`, `deleted`), `uncommitted_in_yard`, `more_uncommitted`, `left_behind`, `other_branch_count`, `left_behind_worktrees`, `hidden_in_yard`, `nested_in_yard`, `unfinished_in_yard`, `ignored_in_yard`, `ignored_folders`, and `left_unknown`. When `left_unknown` is not null, it says why Sandyard cannot tell what is not committed; the numbers about it are then 0 and mean nothing. The optional `other_yards` compares the reviewed files with your branch and other yards. `no_other` is true when the check found no overlap. If the check was incomplete, `mine_unknown`, `on_branch_unknown`, `others_unknown` or `others[].unknown` says why. The full schema is committed in [docs/schema/diff.json](schema/diff.json).

Three important notes when driving `sandyard diff --json` from a program:

- **Exit code 0 is required.** `reviewed: true` is written in the JSON line before the review record is persisted to disk. If writing to stdout breaks, if stdout leads to `/dev/null`, or if saving the review record fails, the command exits non-zero and nothing counts as reviewed. Callers must treat a JSON line as a recorded review only when `sandyard diff --json` exits with status `0`.
- **A refusal before the report.** When `sandyard diff --json` refuses before it writes the JSON line, the refusal goes to standard error and standard output has no JSON object. That includes a failure to find the folders of Sandyard.
- **Summary caps and file contents.** `sandyard diff --json` counts as the review for `sandyard land`, even though it omits file contents and full file lists, names at most the newest 100 commits (`commits_more` counts hidden older commits), and caps risk items per category (`more_runs_itself` and `more_other`). `sandyard land` still lands all commits up to `head_commit`. Run plain `sandyard diff` without `--json` whenever `commits_more`, `admitted_more`, `taken_back.commits_more`, `taken_back.files_more`, `more_runs_itself`, or `more_other` is above `0`, or whenever you want to read the line-by-line file contents before landing.

After reviewing, land those exact commits onto the worktree's branch:

```sh
sandyard land
```

Your worktree remains unchanged until `sandyard land` runs, and `sandyard land` refuses if the worktree moved or if commits have not been reviewed yet. See [When Sandyard refuses](refusals.md) for refusal codes and recovery steps.

## Give a yard a task from Orca

Another agent in Orca, the coordinator, can hand out tasks that run in yards. A small script does this, `tools/orca/yard-task` in the source of Sandyard. It is an example for this one program, and no part of Sandyard: `sandyard` itself knows nothing of Orca. It was written for Orca 1.4.316 and needs Python 3.11 or newer.

```sh
install -m 755 tools/orca/yard-task ~/.local/bin/yard-task
```

**First sign the agent in.** A task has no terminal, so nobody can sign in there. In a new project, the first task with Claude Code otherwise ends at once as `not-started`, with `sign-in-required`. Run this once in a terminal, in the folder of the project, sign in, and end it again:

```sh
sandyard run claude
```

This is needed once per yard, because [each yard has a sign-in of its own](agents.md#several-yards-and-their-sign-ins). A task that starts while this yard runs gets another yard, which needs its own. With an [API key outside the yards](keys.md), no sign-in is needed.

The coordinator runs the script in the folder of the project and gets an answer at once:

```sh
yard-task "Repair the failing test"
```

The script makes a task in Orca, opens a terminal for it and hands it over. In that terminal it starts [`sandyard task`](commands.md#sandyard-task), asks Orca every 2 seconds if the task still stands, and stops the yard when it does not. So `worker-stop` in Orca ends the yard too, which Orca alone does not do. The terminal shows fixed sentences only, and nothing that the agent says. The answer at once only means that Orca has the task and that a yard is starting. If the start fails, for example because the agent is not installed, [your report](#who-hears-how-it-ended) says `not-started`.

A coordinator that is a language model is not told by itself how a task ended, because in our trial it ran the agent's unreviewed code outside a yard.

If the answer to the handover is lost, the script checks who has the task. If that is still unclear, it gives the task ID. Check with `orca-ide orchestration dispatch-show --task TASK_ID` before handing out the same work again. The first yard may already be working.

### Settings

The default file is `~/.config/yard-task/settings.toml`. If `XDG_CONFIG_HOME` is an absolute path, the script reads `$XDG_CONFIG_HOME/yard-task/settings.toml` instead. Only you may be able to write the file. Without it, this holds:

```toml
task = ["--time-limit", "2h", "claude", "--", "-p", "{TASK}"]
```

`task` is the only setting. It has the words after `sandyard task`. `{TASK}` stands for the text of the task. A time limit is a must.

A task keeps the settings that it was made with, so change them only for the next one. A task that has not started yet does not start with a file that is not surely right.

An unknown name, a wrong value or a file that others can write is refused before Orca gets the task. So is a `task` that is no list of texts with one `{TASK}`, or that has no time limit such as `2h`, `30m` or `45s` before the first `--`. The script checks no more than that, and runs no command of Sandyard for it.

Everything else is found only by the start, after the task was handed over, for example a memory limit that is too small, or an agent that is not installed or not signed in. The report then says `not-started`, with the code of the [refusal](refusals.md). Correct what it names, and hand the task out anew with `yard-task "TASK"`. The old command with `--serve` starts nothing any more, and only repeats the old report.

### Who hears how it ended

- **You, always.** Only you can read the report. Its default place is `~/.local/state/yard-task/DISPATCH/report.txt`. If `XDG_STATE_HOME` is an absolute path, look in `$XDG_STATE_HOME/yard-task/DISPATCH/report.txt` instead. It has the facts of `sandyard task` with the end that was seen, a stop that the script asked for and why, and the next command. A task that did not start has no next command for reviewing or testing: your report has the code of the [refusal](refusals.md) and any hint from `sandyard task` (for example to sign in). When a run has ended and only its result could not be established, it says that. When not even the end is known, it says so, and that the yard may still run. If the report has no run ID, look in `sandyard ls --json` and use `sandyard stop --run=ID` only if you are sure you have found the original run. The terminal names the file.
- **The coordinator: nothing,** also not that the task has ended. The script waits in its terminal, because Orca itself tells the coordinator about a worker whose terminal is gone. Read the report and end the task with the command that the terminal shows. Decide yourself who reviews and lands the work.

### Test the work inside its yard

A coordinator that wants to test the work may take the patch, apply it in a scratch folder and run the agent's code there, with all your rights. No yard protects anything then. So your report has this sentence, unless the task did not start:

```text
Do not run the agent's code outside the yard before somebody has reviewed it, also not in a scratch folder.
```

These are words, and they stop nobody. Whether a model follows them has not been tried.

**After a task with an agent (`claude`, `codex`, `grok` or `omp`, so also after the default task), no command of Sandyard runs tests in the stopped yard.** Such a yard starts only with its agent, and `sandyard run --yard=NAME -- TEST COMMAND` is refused. Review the work with `sandyard diff` before you run anything of it outside.

**After a task with a command of its own,** such as `task = ["--time-limit", "30m", "--", "my-agent", "{TASK}"]`, the yard takes other commands too. After an undo or another run, the yard can have the same name and different work. If all four work fields (`commits`, `files_changed`, `not_committed` and `other_yards`) are `null`, the script leaves out the test command because it cannot confirm the copy. Otherwise, when the task has ended, `commits` is not 0 (`null` means that Sandyard could not count them) and `sandyard ls` names its yard clearly, the report says, with the folder and the name of the task:

```text
To test the work, run the tests inside its yard: sandyard run --project=FOLDER --yard=NAME -- TEST COMMAND. At its end, Sandyard lists the commits above the base, if there are any: compare them with sandyard diff --project=FOLDER --yard=NAME. An empty or missing list does not tell which commit was tested. Do not run the agent's code outside the yard before somebody has reviewed it, also not in a scratch folder.
```

- **It tests the copy of the task only with the right folder and the right name.** A yard has a copy for each worktree of a project. Without `--project`, `run` takes the worktree that you are in, and the same tests can pass there without the agent's work. With a name that no yard has, `run` makes a new yard.
- **Look at the end of the run.** There Sandyard itself lists the commits of the copy above the base, if there are any. Compare them with `sandyard diff`, with the same folder and name. An empty or missing list does not tell which commit was tested: after a landing it is empty, too. The tests also see files that are in no commit.
- **It changes no review.** The reviewed commit, the patch and what `sandyard land` brings stay the same. If the tests make commits themselves, a new `diff` shows these too, and until then `land` brings only what the last `diff` has shown. A new commit on your own branch is different: this start brings it into the yard, as every start does, and then `land` asks for a new `diff`.
- **The tests can leave files in the copy.** The next tests see them, and the agent can commit them in its next task. `sandyard delete` refuses because of new and changed files, but **not because of files that Git ignores or that lie in the home of the yard: these go with the yard, without a question.** `sandyard delete --dry-run` counts the ignored files first. Copy what you need, for example `build/results.db`.
- **Temporary files go earlier:** `/tmp` with the end of the run, and `$TMPDIR` before the next start. Let the same command save results from there in the copy.
- **To test only what is committed,** test a clone: `-- sh -c 'git clone -q . /tmp/t && cd /tmp/t && TEST COMMAND'`. The clone is gone after the run. The tests still use the home of the yard. `/tmp` has room for about 90 MiB, and the clone has no ignored files, such as installed packages.
- **Set a limit for tests that may hang,** such as `--time-limit 10m` before the `--`. Without a terminal, the run goes on when the command that started it is killed, and `diff` says `yard-busy` until `sandyard stop --yard=NAME`.
- **Tests that pass are no review.** The agent can have changed the tests, and everything in its yard that they use.

### When Orca does not answer

| What happens | What the script does |
| --- | --- |
| Orca says that the task has ended, or that somebody else has it | It stops the yard at once. |
| Orca says that it does not know the task | It stops the yard when Orca has said so three times in a row, after about 6 seconds. One such answer can come from an Orca that has only just started. Any other answer in between, or none, begins the count anew. |
| Orca is away, refuses, says something unclear (also an empty or unknown status of the task), or does not answer within 10 seconds (up to 60 when it hangs again) | The yard goes on, however long this takes. An Orca that starts anew must not end the work. After a minute the terminal says so. |
| The task is ended while nobody answers | The yard goes on until Orca answers again, and is stopped then. |
| Orca never comes back | The time limit ends the yard. `sandyard stop` and closing the terminal do it earlier. |

This means that nobody can stop the yard through Orca while Orca is silent. Choose the time limit with this in mind.

If the script cannot save its notes, it warns you once and keeps watching the task. The report may then lack details about what the script did. If it cannot save the report itself, make room and give the same command again in the same terminal.

### When the script itself ends

Closing its terminal or pressing Ctrl-C stops the yard. When the script is killed, the kernel asks `sandyard task` to end, and the yard stops as well. The report can then be missing. Use the same state folder as before. Give the same command again in the same terminal (`yard-task --serve TASK_ID --project FOLDER`). It only finishes the report and never starts a second yard. When it says "Its settings were not saved", it starts nothing. The task can have run already, so look at [its report](#who-hears-how-it-ended) or its run (`sandyard log`) first, and end it in Orca with `orca-ide orchestration worker-stop --dispatch DISPATCH`.

If Sandyard is still preparing the report after 45 seconds, the script tells you to give the same command again later. It leaves the report open until Sandyard finishes writing.

If `sandyard task` itself is killed, the yard goes on to its time limit. The report then says that it is not known if the task has ended.

### What it does not protect against

- **Any program with your rights can report in the name of the terminal,** because Orca believes the name that it is given. A program in a yard [cannot reach Orca](#what-stays-out-of-a-yard).
- **The coordinator can run the agent's code outside the yard,** with your rights. Nothing stops it, and the sentence in your report does not reach it.
- **The coordinator can read your files,** also the report, the work in the yard and these settings. The script only sends it nothing about the end.

## Versioned JSON contract

All three JSON commands (`ls --json`, `log --follow --json`, and `diff --json`) share one writer and emit `schema_version` as their first field. `schema_version` increases whenever a field is removed, renamed, or changes type; adding a new field keeps the same version. So does a new value of `state` in `ls --json`, such as `starting` or `interrupted`: treat a state that you do not know as `unknown`. The schema files allow no field that they do not name, so check an output with the schema files of the version that wrote it. Untrusted text from inside a yard is always serialized inside string values with control and invisible characters escaped, and never becomes a JSON key.

In `sandyard diff --json`, the top-level `project` and `worktree` are raw host paths when they are valid UTF-8, as in `sandyard ls --json`. The file names in `other_yards` and the paths in `other_yards.others[].worktree` are escaped for display, even after JSON decoding. Strings that originate from inside a yard's commits (`branch`, `commits[].subject`, `risks[].items[].path`, `risks[].items[].details`, `admitted[].path`, `admitted[].same_as`, `taken_back.files[].path`, `left_behind[].name`, `left_behind_worktrees`, `ignored_folders[].name`, and `left_unknown`) are escaped text rather than raw filesystem paths: control characters, invisible characters, invalid UTF-8 bytes, quotes, and backslashes appear as visible escape sequences, while consecutive spaces are preserved so distinct paths such as `x  y.sh` and `x y.sh` never collapse into the same JSON value. A backslash in a name is therefore still two after the JSON is decoded: `a\b` arrives as `a\\b`, and in the JSON line itself it is written with four. Read `\\` as one `\`. The JSON has no patch, so this is only about names and subjects.

## What stays out of a yard

Sandyard gives Orca no special access inside a yard, and nothing of Orca's host state reaches a yard that Orca starts:

- **Environment variables.** Every `ORCA_*` variable from Orca's terminal is dropped before the yard starts; the starter verifies the exact allowed variable list and refuses anything else.
- **Files, settings, and home commands.** Your home folder, Orca's configuration and state directories, your host Git configuration, uncommitted files in the worktree, and Orca CLI shims installed under your home folder are invisible inside the yard. (If an `orca` binary were installed system-wide under `/usr`, `/usr` is mounted read-only inside ordinary yards, though it still could not reach Orca's environment, files, or sockets.)
- **Local sockets and loopback services.** A program in a yard reaches no Unix socket of a program outside, and the yard has a network namespace of its own. So it cannot reach Orca's Unix sockets or its loopback listeners. This also holds on Arch, where the programs of a yard [can use Unix sockets among themselves](limits.md#sockets-on-arch).

When you start `sandyard run` yourself in Orca's terminal, what the agent writes to standard output or standard error appears there, and Orca and anything reading that terminal can observe it. With `sandyard task`, so also with [`yard-task`](#give-a-yard-a-task-from-orca), it goes to [a file](commands.md#sandyard-task) and not to the terminal. Either way, inside the yard the agent cannot read Orca's settings or environment, run Orca shims from your home folder, or connect to Orca's sockets or local API listeners.
