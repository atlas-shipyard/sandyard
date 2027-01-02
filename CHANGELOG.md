# Changelog

## 0.10.0

- **A fast release:** complete tests on Ubuntu 24.04 and 26.04, none overnight. The last full round of checks is 0.6.0.
- **`sandyard compare A B`** shows what two stopped yards of one folder have done: commits, files that both changed,
  work in no commit and the last test. It lands nothing. See [Commands](docs/commands.md), [Scripts](docs/scripts.md).
- **A key route refuses a method named in the query** and `206 Partial Content`. **`key add` refuses the headers
  `Accept-Encoding`, `Range`, `If-Range` and `_http_method`.** A stored key with one is not sent, shows as
  `header-not-taken`, and a start names the repair. A printed `key add` has every limit of the stored binding.
- In a live yard, `allow` keeps a server closed while a key of this project or of none is bound to it. A start's
  preview also refuses a cut off or unencrypted GitHub App key. Ctrl-D at the key prompt stores nothing.
- A pull request with an unclear answer, such as `408`, is logged as `result unknown`. After a run, Sandyard says when
  Git cannot read the stash or output was lost. Limits can be written as `"6 GiB"`. A start stopped only by the disk
  reserve has the code `disk-reserve-low`. A linked worktree works below a linked folder.
- When your branch is gone, `land` and `sync` name the yard's saved base and print no command that makes or renames a
  branch. `land` says when a file without a Git filter stops it only for its line ends, and how to go on.
- `key revoke` and `push revoke` end every grant whose main folder was the path, and name the others that stay. Both
  take `..` only at the start of a relative path. A bad file of another key stops neither `key revoke` nor `key rm`.
- In an Oh My Pi yard, a new `AGENTS.md` of yours stops no start, and a key in a header other than `Authorization` is
  refused before the start, with what to do. `admit` refuses a file that the yard's preset protects.
- Ctrl-C in `checkpoint` and `undo` waits for the cleanup and says what is known, and it ends the look after `task`.
  `sandyard test` takes a clean commit with Windows line ends from before a later `.gitattributes`. A connection to a
  published port that no server takes is reset. Output bytes that are no letter show as `�`.
- `prune` offers no command to delete an old copy that can hold the last copy of a delivery, and its JSON names the
  copy of an unclear claim. A copy that stops a deletion has `"safe": false` in `delete --dry-run --json`.
  `diff --json` leaves the lost-yard notice to you. `blocked_connections_more` is `true` if a started run has no log.

## 0.9.0

- **A fast release:** complete tests on Ubuntu 24.04 (Linux 7.0, not 6.8) and 26.04, checks of the installed program
  also on Arch and Debian 13. No overnight tests, no Omarchy. The last release with the full round of checks is 0.6.0.
- **Pasting a key at `sandyard push on` no longer leaks to your shell.** After a paste of more lines, Ctrl-C or a stop
  signal, the rest is discarded, and no refusal repeats it. Ctrl-C and Ctrl-D cancel with Sandyard's refusal exit code.
- **A warning when an agent's program leads into a Git project where agents work**: at each start, in `check --agent`
  and in [`tools add`](docs/commands.md#sandyard-tools). Nothing that started in 0.8 is refused for it.
- **The end of an answer on a published port** is passed on for up to 2 seconds when the command of a yard ends by
  itself. [Limits](docs/limits.md) says when it can still be lost.
- **A start says when no request can use a stored key**, and how to store it again. With `--model-server` it refuses.
- A key file with a second link, as from a [backup that links files](docs/problems.md), is named with its repair.
- `sandyard push on --yard` says when it leaves pushing off for other yards because the GitHub remote has changed. When
  GitHub gives no token for a pull request, the advice names the right permissions of the App.
- **`delete` looks at your branches again before a yard goes**; `prune --yes` and `run --rm` now ask about every commit
  counted as yours. A start or `undo` replacing a copy can lose a synced commit: [keep it on a branch](docs/limits.md).
- `sandyard run` names an output that cannot be written, such as a file on a full disk, and then never exits with 0.
- The log names the cause when Linux ends a yard for memory, also when the folder of the runs is full.
- Names that an agent chose stand in quotes, without long runs of spaces, in `ls --waiting`, `log` and more messages.
- `sandyard check --agent` says why it could not read a damaged project or a current folder that is gone.
- `sandyard allow` no longer promises "from the next start" for a yard that is starting, and printed commands
  work for a branch that begins with a dash. `prove --ten` ignores what was typed before its question.
- **`sandyard prove` on a slow computer** no longer says `not held` only because `sandyard run` took long to end after its
  yard, or because the second yard reached its own time limit. It says [`invalid`](docs/prove.md) and to try again. A
  yard that works on without its network filter is now always `not held`; before, this could read as `invalid`.

## 0.8.0

- **A first start with less typing.** When a yard cannot show your agent, `sandyard run` prints a `sandyard tools add`
  command, or a `tool_dirs` line where no command fits. `tools add` shows what lies in the folders, and after your
  `yes` every yard can read them.
- **`sandyard check --agent claude`** says which program a new yard would start, or why it cannot.
- **Stricter.** A start refuses a `tool_dirs` folder that is or lies in its own project (a `.venv` there, too), and an
  agent whose program lies there: work that you land could bring in another program. Take such a folder out of
  `tool_dirs` and install the program outside the project; the agent can install in the yard what the project needs.
- **Faster and lighter.** More checks before a start run at the same time, and every one is still made at each start.
  The checksum of `pixi` is computed while the yard is built; a start that has waited 30 seconds in all for it is
  refused. A yard no longer keeps a copy of `nono` in its `/tmp`, so it uses less memory.
- `sandyard test` no longer reads its caller's standard input, and no longer refuses a yard whose `.git` holds a
  read-only folder.
- `sandyard result` and `sandyard task` now agree when Git has more commits to apply or has put changes aside for a
  merge, and report no work as finished when that cannot be checked. `result` ignores review information from a failed
  Git command, and reports the last landing as unknown if its saved test has impossible file counts.
- **Clearer words.** The yard guide points to the other tools in `yard.json` again, and `ls --waiting` says that a
  counted commit can be one that your branch had before. [Common problems](docs/problems.md) has what to do when your
  branch moved during `land`, or `npm install` ends with `E407`, as with `apt` `npm` 9.2. More pages now say that a
  `sandyard test` can read a sign-in that the agent copied into a package folder or `~/env`; so it was in 0.7 too.
- When Linux ends a yard at its own memory limit, and Sandyard saw shortly before that most of it was file data not
  yet written to the disk, the end says so. [Limits](docs/limits.md) has the reason and what helps.
- README shows a first piece of work in three commands, the install pages have commands per system, and
  [When Sandyard refuses](docs/refusals.md) starts with the refusals of a first day.

## 0.7.0

For this fast release we ran the complete tests on Ubuntu 24.04 and 26.04. We tried a first installation and run on
both, on Arch and on Debian 13 desktop and server. We did not try Omarchy or run overnight tests. The last release
with the full round of checks was 0.6.0.

- **Test the work before you land it.** `sandyard test -- make test` runs your command on the agent's last
  commit in a closed, throwaway copy, without network. It gets no sign-in or stored key, but it can read one that the
  agent copied into the project. `--from-base` puts your own test files into the copy. `diff`, `land` and `result`
  show how the last test ended. A test that passed is no review.
  [How to use it](docs/commands.md#sandyard-test).
- **More in `result --json`.** `shown_by_diff` says whether `diff` has shown the commits, `on_your_branch` whether
  your branch has them, `last_test` how their test ended, and `last_landing` what the last `land` knew.
- **Orca.** `tools/orca/yard-task` now names a `sandyard test` command for a yard with commits, also an agent's.
- **Repaired.** A key pasted over two lines is refused, and nothing is stored. `key ls` shows a key file without a
  Sandyard header, or with nothing after it, as `missing-secret`. After `undo`, `delete` and `prune` no longer count a
  landed commit that you still have as not landed. For runs that 0.7 logs, `ls --waiting` keeps a worktree's end time
  after runs in another one. `allow` no longer says both that a server stays closed and that this could not be
  confirmed. `prove` says when its folder stays.
- **Before updating.** You keep your yards. For a preset, Sandyard now looks for the agent in each of your `tool_dirs`
  and its `bin` folder before the next one, so another program can start. `sandyard --version` now
  [names the source](docs/install.md#build-the-archive-yourself) and no longer a commit.
- **[Going back to 0.6](docs/install.md#going-back-to-06).** 0.6 does not show tests, and it can lose the record
  of the last landing. Its `prune` keeps a yard that has been tested.

## 0.6.0

A yard gives an agent an isolated Git copy of your branch. Landing brings reviewed commits back to your branch.

- **Model servers of your own.** Use `sandyard model add` and `--model-server` for a local or private `llama-server`
  with Claude Code, Codex or a plain command. All but Codex can use local vLLM. Only [tried combinations](docs/agents.md#model-servers-of-your-own) start.
  In such a run, Claude Code and Codex each lose access to their own cloud and sign-in servers. A plain command keeps its allowed servers.
- **Tasks and waiting work.** `sandyard task` runs one agent or command with a time limit and prints one line of JSON.
  The example script `tools/orca/yard-task` lets [Orca start tasks](docs/orca.md#give-a-yard-a-task-from-orca).
  `sandyard ls --waiting` lists stopped yards with work. `diff` and `land` warn when yards change the same files.
- **Sockets on Arch.** On Arch `x86_64` with a standard kernel 7.1, 7.2 or 7.3, yards can use their own named Unix
  sockets. Host sockets stay closed. OMP yards and other systems [keep the strict filter](docs/limits.md#sockets-on-arch). `sandyard check` says which applies.
- **Also new.** `sandyard deny` closes a server in running yards even during another `allow` or `deny`. After a review with no commits, `land` no longer asks for that review again.
  `sandyard allow` tells you when a yard may be starting. On a system that is not supported, the installer says so and `check` asks for no report. Git over HTTPS now works even if a program clears
  Git's variables. If your branches have lost landed commits, Sandyard warns at startup before deleting the [old copy](docs/going-back.md#old-copies-after-a-change-of-branch). On Debian, install `dbus-user-session` too: some cloud images lack it, no yard starts without it, and `check` and `prove` now [name it](docs/install.md#what-you-need).
- **Before updating.** You keep your yards. `ls` shows `-` for unlanded work from 0.5 until the next `diff`. Remove
  `OP_*` variables even from approved settings. Use at least 0.1 for `cpus`. `sandyard key add` now refuses
  a new name that gives the same variable as another key. A start needs a sixteenth of total RAM available
  (at least 512 MiB, at most 1 GiB), or the [yard's guarantee](docs/settings.md#how-yards-share-the-memory) if higher.
  If piped input breaks, `run` and `exec` usually stop. A `run` that continues says its input was cut off.
  `sandyard run --rm` and `sandyard prune --yes TOKEN` can now remove a clean yard whose only changes came
  from `sandyard sync` if [you still have the commits](docs/commands.md#sandyard-run). The commit that the copy stands on counts even if you reset your branch behind it.
  Checkpoint numbers now span all yards. Use the printed number. JSON has [new schemas](docs/schema).
- **[Going back to 0.5](docs/install.md#going-back-to-05).** Read 0.6 logs with 0.6, and first save lost landed commits with the `git branch` command that Sandyard prints.
  In 0.5 never reuse a deleted yard's name. An old `undo` command could restore a different copy.

## 0.5.0

Sandyard runs Claude Code, Codex, Grok Build, OMP or a command of your choice in a yard.
Each yard gets its own Git copy of your branch, including its history.

- Preview access with `sandyard run --dry-run claude`. Start with `sandyard run claude`,
  review commits with `sandyard diff` and bring them onto your branch with `sandyard land`.
- Git over HTTPS works in a yard, with the servers that you allow.
- The yard hides your home and other projects. You choose which servers, key routes,
  files and tool folders the agent can use. A missing required protection stops the start.
- Yards share a memory limit. Each yard has its own CPU limit. On Linux 6.18 and later,
  yards also share a CPU limit. On older kernels your programs get priority under load.
  On a typical 16 GB computer ten yards can start together. The usual per-yard limit
  is 6 GiB when Linux reports at least 15 GiB, capped by the shared limit. A yard can
  end when memory runs short.
- `sandyard check` checks the protections. `sandyard prove` tries them with local examples.
  `sandyard prove --ten` also runs ten pretend agents together.
- Yards share your kernel and user account. The agent can read its yard's subscription
  sign-in and send data to allowed servers. Landed code runs outside the yard.
  Read [Limits of a yard](docs/limits.md) before trusting a project.
- Supported on x86_64 Linux with `systemd --user` on Arch, Omarchy, Debian 13 desktop
  and server, Ubuntu 24.04 and Ubuntu 26.04. Ubuntu needs `sandyard setup` after
  installation and every update.

## 0.4.0 (source only, never released)

- `run --dry-run`, `prune` and `allow --until-stop`; `delete`, `prune` and the next start keep
  landed work that you took back. Debian 13.

## 0.3.0 (source only, never released)

- Project settings in `.sandyard.toml` after `approve`; keys and GitHub Apps only for the projects
  that you name. `sync`, `run --rm`, `run -p` and a lasting `deny`. Ubuntu 26.04.

## 0.2.0 (source only, never released)

- `ls`, `log --follow`, `deny`, `run --live`, `exec`, `shell`, `attach`, `publish`, `checkpoint`
  and `undo`. API keys outside every yard (`key add`), pushing through a GitHub App (`push on`),
  presets for Grok Build and OMP, and `install.sh` with pinned `nono` and `pixi`.

## 0.1.0 (source only, never released)

- Yards with their own Git copy, presets for Claude Code and Codex, the list of servers, limits,
  `diff`, `land`, `check` and, on Ubuntu, `setup`.
