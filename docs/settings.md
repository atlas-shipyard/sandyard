# Settings of a project (`.sandyard.toml`)

A project can keep the settings of its yards in one file, `.sandyard.toml`, so that everybody who works on it starts the same way: `sandyard run`, without a list of options. A project does not need one.

Such a file can open servers and ports, and it can come from somebody else, or from an agent. So it does nothing until you have approved it. Sandyard uses only the exact version that you have seen.

For your own rules, outside every project, see [Your rules](#your-rules).

## A first file

Put the file at the root of your worktree. Every line is optional.

```toml
preset = "claude"
allowed_servers = ["registry.npmjs.org", "db.example.com:5433"]
live = true
publish = ["8080:3000", "5173"]

[env]
NODE_ENV = "development"

[limits]
memory = "6GiB"
max_processes = 512
cpus = 2
time_limit = "4h"
tmp_size = "1GiB"
```

| Setting | What it does |
| --- | --- |
| `preset` | The agent that `sandyard run` starts when you name neither an agent nor a command |
| `allowed_servers` | Servers that a yard may reach, as `NAME` or `NAME:PORT`. They are added to your own lists |
| `live` | `true` starts each yard as with [`--live`](commands.md#sandyard-run) |
| `publish` | Ports to open on this computer's loopback address at the start, as `HOST_PORT:PORT`, or as `PORT` to let Sandyard choose the other one |
| `[env]` | Plain variables for the agent, with their values. Never a secret: the file lies in your project, and the same names are refused as with [`-e`](commands.md#sandyard-run) |
| `[limits]` | `memory`, `max_processes`, `cpus`, `time_limit` and `tmp_size` of one yard. `max_processes` and `cpus` are numbers without quotes; the others have quotes and a unit, with or without a space before it, such as `"6GiB"` or `"6 GiB"` |

Nothing else is accepted. A file that names a key, pushing, a folder of yours, the disk reserve or the limits for all yards together is refused, and so is a name that Sandyard does not know.

Sandyard checks `[env]` again at every start. If an earlier version approved a 1Password variable such as `OP_VAULT`, the preview and start now refuse it. Remove every name beginning with `OP_` from `[env]`, regardless of case, then review the changed file with `sandyard approve`. Keep your sign-in outside the yard.

## Approve it

```sh
sandyard approve
```

Sandyard shows the whole file, what it would do, and, when you have approved an earlier version, what is different. If you have not approved this version yet (or if running without `.sandyard.toml` is currently approved via `sandyard approve --absent`, which confirming withdraws across all worktrees), it then asks:

```text
Effects of approving these settings:
  Default preset: claude
  Preset servers (claude): api.anthropic.com:443, platform.claude.com:443
  Servers added: db.example.com:5433, registry.npmjs.org:443
  ...
Approve these settings? Type "yes" to confirm:
```

Sandyard takes the answer only from a terminal outside every yard, so an agent in a yard cannot give it. Read `Keys that can be switched on (if granted to this project)` when it appears. A server on the list can make a [stored key](keys.md) of yours usable in this project, if the key is granted to it.

The approval holds for this project and all its linked worktrees, and for this exact content. Several versions can be approved at the same time, for example one for each branch. So an earlier version that allows more also starts without a question when it comes back: when you approve narrower settings, take the earlier version back with `sandyard approve --revoke DIGEST`. Another clone of the project needs its own approval.

## When a start refuses

A start reads the file of the worktree that you are in, also when you have not committed it.

- **The file has changed.** One changed letter is enough. The refusal (`approval-required`) shows the difference to the version that you approved last. Look at it, and run `sandyard approve`.
- **The file is gone**, and the project has approved settings. Put it back, or run `sandyard approve --absent` to allow starts without it. If the disk did not confirm a change to this approval, check the disk and run `sandyard approve --list` to see whether absence is approved.
- **The file is a link**, or no ordinary file. It is never followed.

`sandyard approve --list` shows what is approved, with each digest. `sandyard approve --revoke DIGEST` takes one version back and `--revoke-all` takes all of them back, from the next start on. `--revoke-all --project FOLDER` also works after the folder is gone, for the main folder and for up to 16 remembered linked worktree paths in total; when all 16 slots are full, approving from another linked worktree can displace an older live linked worktree path (or leave the new path unrecorded when none of the 16 recorded paths can be confirmed as this repository, in which case the approval says so), and `--revoke-all --project` still works with the main folder. When the folder was a worktree of two projects, it refuses and names both main folders; then give the main folder of the one that you mean. A yard that runs already keeps the settings that it started with.

## Your rules

Your own rules lie outside every project, so no agent can change them, and they need no approval. Neither file has to exist:

- `~/.config/sandyard/config.toml` holds for all your yards.
- `~/.local/share/sandyard/yards/NAME/rules.toml` holds for the yard `NAME`.

If `XDG_CONFIG_HOME` or `XDG_DATA_HOME` holds a full path, the files lie below that folder instead (a relative path counts as not set). To create `config.toml` from scratch, make its folder (`mkdir -p ~/.config/sandyard`, or below a full `XDG_CONFIG_HOME`) and write plain `key = value` lines at the top (for example `tool_dirs = ["/home/you/.local/bin"]`, using your own home path — `~` is not expanded).

A yard belongs to the repository that it was made for. A new repository at the same path gets a yard of its own, with no `rules.toml`, also when its `.git` gets the inode number of the old one. Only a filesystem without creation time cannot tell the two apart (see [keys](keys.md#grant-and-revoke-project-access)).

Here is an example of a complete `config.toml`. Leave out `memory` under `[limits]` to let Sandyard choose the limit for one yard.

```toml
allowed_servers = ["registry.npmjs.org", "db.example.com:5433"]
own_addresses = ["203.0.113.7"]
tool_dirs = ["/home/you/.local/bin"]

[limits]
memory = "6GiB"
max_processes = 256
cpus = 1.5
time_limit = "12h"
tmp_size = "128MiB"
disk_reserve = "5GiB"

[shared]
memory = "8GiB"
cpus = 4
```

| Key | What it is | Default |
| --- | --- | --- |
| `allowed_servers` | Servers that a yard may reach, as `NAME` or `NAME:PORT` | none |
| `own_addresses` | Addresses that also lead to this computer, so that no yard connects to them (see [Common problems](problems.md)) | none |
| `tool_dirs` | Folders with programs, which a yard shows read-only. Sandyard looks for the agent in each listed folder and its `bin` subfolder in the order you list them. [`sandyard tools add`](commands.md#sandyard-tools) adds folders at the end, after a question. A start refuses a folder that is or lies in its own project, and an agent whose program lies in the project or leads into it. If you write the list yourself, use whole paths, because `~` is not filled in | none |
| `memory` in `[limits]` | The most memory that one yard may use, at least `256MiB`. Only part is guaranteed by default | `6GiB` when Linux sees at least 15 GiB of memory, otherwise `3GiB`, up to 90% of the shared limit |
| `max_processes` | Processes of one yard, from 64 to 4,194,304 | 256 |
| `cpus` in `[limits]` | Processors of one yard, from 0.1 to 1024, such as 0.5 or 2. Before Linux 6.18, on a computer with 25 processors or more, a very small number (with 64 processors, one below 0.26) can hold up everything that writes to the disk for a second or longer, and the start says so | 1.5 (capped by the shared CPU limit from Linux 6.18 on: by default half of the computer's processors, at least 0.5) |
| `time_limit` | Time of one run, at most `18446744073679s` | `12h` |
| `tmp_size` | Size of each temporary folder in a yard | `128MiB` |
| `disk_reserve` | Free disk space below which a yard stops. It also stops below 4,096 free file entries, which no key changes | `5GiB` |
| `memory` in `[shared]` | Memory of all yards together, at least `256MiB` | half of the computer's memory, up to 12 GiB |
| `cpus` in `[shared]` | Processors of all yards together, from 0.1 to 1024. Used from Linux 6.18 on ([why](limits.md#other-practical-limits)) | half of the computer's processors (at least 0.5), and before Linux 6.18 no limit |

A size is a whole number with a unit, such as `KiB`, `MiB` or `GiB`, and a time is a whole number with a unit, such as `s`, `m` or `h`.

A yard's `rules.toml` takes the same keys, but no `[shared]`. Its `allowed_servers` and `tool_dirs` take the place of the lists in `config.toml`, its `own_addresses` are added, and each of its limits wins. When `sandyard allow` adds a server for one yard, it writes this file, and so does `sandyard deny` of a project or a yard for a server that is on the global list: the yard's list is then the global list without that server. `--global` writes `config.toml` instead, `--until-stop` saves nothing, and taking back the exclusion of a project that has no yard or several changes no yard's rules file. A yard whose file `allow` has written has a list of its own, and a later `sandyard allow --global SERVER` adds no server to it. If `allow` cannot finish taking back an exclusion after it writes the list, the exclusion still holds. Correct the problem and run the same command again. If you make the file yourself, give it the mode `0600`. If `sandyard allow`, `sandyard deny` or `sandyard tools add` sees that you saved a different version of `config.toml` or a `rules.toml` while it was changing the file, it keeps your version and asks you to run the command again. `deny` can have stored the exclusion already by then. If you save more than once at that moment, or the command is ended, a version of yours can be beside the file, as `.config.toml.kept` or `.rules.toml.kept`. `allow`, `deny` and `tools add` refuse and name it until you have moved it. One case is not covered: an editor that still holds the old file open and writes into it after the change. What it writes then can be lost.

## How yards share the memory

Linux can report a little less memory than the computer came with. Sandyard uses the 6 GiB limit when `MemTotal` in `/proc/meminfo` is at least 15 GiB (15,728,640 kB). A yard gets a little less than 90% of the shared limit at most, because Sandyard ends a yard when all together need more than that. For example, if Linux sees 4 GiB, the usual shared limit is 2 GiB, and one yard may use 1842 MiB. When you ask for more, the start says what the yard gets. With `--guarantee-memory` a yard can have all of the shared limit, and a start that asks for more is refused.

Three numbers decide about memory:

- **What one yard may use** (`memory` in `[limits]`, or `--memory`). A yard that needs more ends, and only this yard.
- **What all yards together may use** (`memory` in `[shared]`). They never get more than that from your computer, and no swap.
- **What each yard is guaranteed:** a tenth of what all yards may use, at most 768 MiB, and never more than the yard may use. Sandyard works it out, and no setting changes it.

A new yard starts when its guaranteed part is still free, and when the computer has at least a sixteenth of its memory available (at least 512 MiB, at most 1 GiB). With less, Sandyard may soon have to end a yard, as said below. So ten yards fit, and up to 16 on a computer with more memory:

| Memory that Linux sees | All yards together | Guaranteed for each | Yards that fit |
| --- | --- | --- | --- |
| 7.75 GiB | 3968 MiB | 396 MiB | 10 |
| 15 GiB | 7680 MiB | 768 MiB | 10 |
| 24 GiB or more | 12288 MiB | 768 MiB | 16 |

Above its guaranteed part, a yard gets what the others leave. File cache is taken back first, and last from yards within their guaranteed part. The files that an ended yard has left in memory count for nobody. If the yards still need more than 90% of what they may use together, or the computer has less than 512 MiB available, one yard ends. The same happens already below a sixteenth of the computer's memory (at least 512 MiB, at most 1 GiB) when the programs of your session, the yards among them, have waited for memory in at least a fifth of the time for about two seconds. Files that a disk still has to write do not count as available then, and also not at a start:

- Only a yard above its guaranteed part can be chosen. The one exception comes below.
- It is the largest of those that grew by at least 64 MiB in the last two seconds. If none did, it is the largest.
- The next one ends only if memory is still short after that.

The exception concerns the memory guard of the system (`systemd-oomd`), which runs on Ubuntu. When the programs of your session wait too long for memory because of the yards, that guard could end your whole desktop with all yards. So before it would act, Sandyard ends one yard. As a rule it is the one whose programs wait for memory and in which Linux has searched most for free memory. It can be within its guaranteed part or have `--guarantee-memory`, and rarely it is one that did little. [Limits](limits.md#other-practical-limits) says more.

The copy with the agent's work stays, with its commits and all files. The end of the run, `sandyard attach`, `sandyard log` and `sandyard result` say why memory ran out (the yard's own limit, stopped for other yards, for the computer or before the system memory guard acts, the shared limit, the system memory guard, or the whole computer — or openly that it cannot be known). If this comes too late, Linux ends a yard by its own rule, and then it can be one within its part. [Limits](limits.md#other-practical-limits) says when.

A start is refused when this memory is not free, also when programs outside the yards have it. The message says how much is there and how much a start needs. The memory is not kept free for later: a program of yours that takes a lot of memory after the start takes it from everybody.

**One yard can be guaranteed all the memory that it may use.** If you count on that, add `--guarantee-memory` to your `sandyard run`. When Linux sees 15 GiB, this guarantees 6 GiB by default and leaves room for just two ordinary yards unless you choose less with `--memory`. Only the command line can ask for this, so no project can.

## What wins

What you type always wins, for this one start:

- An agent or a command takes the place of `preset`.
- `-e NAME=VALUE` replaces a variable of the same name, without regard to case.
- `-p` replaces all ports of the file, and `--no-publish` opens none.
- `--live` and `--no-live` replace `live`.

For the limits, the options of the start come first, then the yard's own rules, then this file, then your rules for all yards, then the defaults. A server that you have closed with `sandyard deny` stays closed, whatever the file says.

The start message names the approved version and what came from it, and `sandyard log` has the servers and limits that the run really had, with the same version in its line `access`.

## What the agent can do with it

A file that you have committed is in the agent's copy, and it is locked there. The agent can still put another content into a commit. Then `sandyard diff` and the short report name the file under `Risks`, and after you have landed such a commit, the next start refuses until you have approved that version. A file that you have not committed never enters a yard.
