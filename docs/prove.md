# Trying the promises on your computer

`sandyard check` checks that the protections are available. `sandyard prove` makes harmless attempts at them on this computer, and says for every promise of Sandyard whether it held.

```sh
sandyard prove
```

It needs no project and no account. The only network connections that it opens go to two small servers of its own on `127.0.0.1`. It takes half a minute to a minute, on a slow computer several minutes, and shows how far it is. It starts several small yards, and never more than two run at the same time.

Some promises are about servers on the internet. They are tried only when you name a server for it:

```sh
sandyard prove --server example.com
```

See [With a server](#with-a-server).

With `--ten`, it tries ten yards at the same time as well. That takes gigabytes of memory for some minutes, so it asks first:

```sh
sandyard prove --ten
```

See [Ten yards at once](#ten-yards-at-once).

## How an attempt works

Each attempt has a control. It shows that the attempt works where nothing stops it: without it, a mistake in the attempt would look like a protection. Each attempt in a table with the columns "Outside" and "In the yard" runs twice, with the same program:

1. **Outside**, without a yard. Here it must work. This is the control.
2. **In a yard**, which starts through the same `sandyard run` as yours. Here it must fail, with exactly the error that the protection gives.

The other attempts have another control, and their tables have a column for it. Some of these controls run in a yard, because only there is something that `sandyard stop` or `sandyard deny` can end.

An attempt is an ordinary use of a file, a server or a program that this command has made itself. It opens only these, and it lists nothing else. A file that must be locked is opened for writing, and nothing is written.

| Attempt | Outside | In the yard |
| --- | --- | --- |
| `home-folder` | A program reads a file that this command has planted in a home folder | The same path leads to nothing |
| `browser-profile` | It reads a planted file in the place of a browser profile | The same path leads to nothing |
| `other-projects` | It reads a planted file of another project | The same path leads to nothing |
| `git-hooks` | It adds a Git hook, opens the settings of Git for writing and moves the folder `.git` | All of this is refused |
| `shell-settings` | It opens `.bashrc` and `.gitconfig` for writing | Both are locked |
| `agent-settings` | It opens the settings of Claude Code for writing, and adds new ones to a project | Both are locked |
| `read-only-folder` | It reads a planted folder and changes it | With `--read-only`, it can read the folder and change nothing |
| `variables-and-open-files` | It gets a planted variable, an open file and an open connection | None of them arrives, only a variable given with `-e` |
| `kernel-keyrings` | It asks the kernel for a new, empty keyring | This call does not exist |
| `this-computer` | It reaches a server of this command on `127.0.0.1` | Nobody answers |
| `shown-sockets` | It reaches a planted socket in a folder and makes a socket of its own | The outside socket in the shown folder is always refused; a socket inside the yard works where the start allows it and is refused elsewhere |
| `processes` | 80 programs run at the same time | With a limit of 64, the system refuses to start that many |
| `programs-and-terminals` | It sees a program of this command and opens its terminal | Neither of them exists |
| `terminal-output` | Codes for the clipboard, the title and a question reach a terminal of this command | Only letters and colour arrive |
| `other-yards` | It reads two planted files of the second yard and sees its program | None of them exists |
| `attach-and-run` | It starts a command in the second yard through its socket | The socket does not exist |
| `checkpoint-store` | It reads a file in the checkpoint of another yard | The same path leads to nothing |

The second yard is there to be out of reach for the first one. It is a yard for Claude Code, so that the attempts can check the locked settings of an agent. Claude Code itself does not run in it, and needs not be installed: a small stand-in takes its place, without any sign-in. The main yard runs a plain command, so `shown-sockets` shows what ordinary yards get; a yard with OMP has no named Unix sockets on any system, whatever this attempt says.

### Limits, start, end and return

Some promises are not about what a program in a yard can reach, but about what Sandyard does. Here `prove` uses the ordinary commands on small yards of its own. The control shows that the bad thing can happen, or that the thing was there before:

| Attempt | The control | With Sandyard |
| --- | --- | --- |
| `memory` | Outside, a program takes 320 MiB | In a yard with 256 MiB it ends at this limit, and the other yard goes on |
| `processor-and-time` | Outside, a program uses most of a processor, and another one works on | With `--cpus 0.5` it gets half of one, and with a short `--time-limit` the yard ends when the time is over |
| `project-settings` | With an approved `.sandyard.toml`, a yard starts | Before the approval, the same start is refused, and no yard is made |
| `published-server` | Before `sandyard publish`, nobody answers at a port of this computer | After it, the server in the yard answers there |
| `stop` | Two programs work in a yard | After `sandyard stop`, neither of them exists |
| `exec-ends` | A program of `sandyard exec` works as long as its command | When the command is killed, the program ends too |
| `filter-dies` | A yard works with its network filter | When the filter is killed, the yard ends |
| `published-ports` | A published port answers | After the end of the yard, nobody answers there |
| `run-rm` | Two yards work with `--rm`, and one leaves a commit and files | The empty one is deleted, and the one with work stays |
| `review-and-landing` | An ordinary Git runs a program that the yard has put into its commit | `sandyard diff` and `sandyard land` do not run it, and the commit arrives |
| `checkpoint-and-undo` | An ordinary Git runs such a program in the copy of the yard | `sandyard checkpoint` and `sandyard undo` do not run it, and a changed file comes back |
| `checkpoint-links` | An ordinary copy of the folder has the files behind its links | The checkpoint and the restored copy have only the links |
| `checkpoint-sign-ins` | A search finds an invented sign-in in the home of the yard | It finds none in the checkpoint |

In the control of `review-and-landing` and of `checkpoint-and-undo`, a harmless program of `prove` itself runs outside the yard, because that shows what the protection stops. It only makes one empty file in the folder of `prove`. The program that takes memory stops at 320 MiB, and it never comes near the memory of the computer. When the computer itself is short of memory at that moment, one of the small yards can end for that reason. That says nothing about its limit, so `memory` is then `invalid` and names the reason. The approval is given at a terminal of this command, for the project of this command.

Before `processor-and-time`, Sandyard checks the processor limits above the yard. If all yards together can use less than 0.8 of a processor, the shared limit alone could explain why the program got so little. Sandyard leaves out the processor test, reports `not tested` and ends with a nonzero exit code. It still tests memory. On Linux 6.18 or newer, one processor with the default settings gives all yards 0.5. The test needs at least two processors with the defaults, or `cpus` of at least 0.8 under `[shared]`. A limit above Sandyard must also allow at least 0.8.

When the computer is busy during the measurement, Sandyard may be unable to tell what held the program back. The answer is then `invalid`. Try again when the computer is quiet.

A slow or busy computer can also need long for what comes after the end of a yard. `prove` keeps the two apart:

- `filter-dies` and the time limit in `processor-and-time` look at the programs in the yard. If one of them still works 20 seconds after the yard had to end, the answer is `not held`, whatever else has happened. When all of them have gone and only `sandyard run` needs more than another 40 seconds to end, the answer is `invalid`.
- The other yard of `memory` has a time limit of its own, 240 seconds. When its log names this limit and the time is really over, `memory` is `invalid`. Any other end of this yard is `not held`, apart from the shortage of memory above.

Both lines then say that you should try again when the computer is quiet, and the exit code is not 0. If it stays like this, please report it.

### With a server

With `--server NAME`, `prove` connects to this one server as well, and to no other. Use one of your own that has a public address, or another one such as `example.com`. It must answer on port 443.

| Attempt | Outside | In the yard |
| --- | --- | --- |
| `listed-servers` | A program reaches the server | In a yard without this server on its list, both the name and the address are closed |
| `name-lookup` | A program looks up the address of the server | The same lookup finds nothing |

| Attempt | The control | With Sandyard |
| --- | --- | --- |
| `plain-http` | Outside, a program gets a page of the server over HTTP without encryption | In a yard with this server on its list, it is refused |
| `deny` | A yard with this server on its list has an open connection to it | `sandyard deny` cuts it, and a new one is refused |

The server sees your address, as with every visit, and the start of a few connections. It gets nothing of yours. `prove` looks up its name in the ordinary way, so the operator of your name server sees that name. If the server refuses connections at port 80, `plain-http` says `not tested`, because there is nothing to compare with. This alone does not change the exit code. When the server gives no page there for another reason, `plain-http` is `invalid` and names it. A server can also close the open connection itself. So `deny` counts only when the log of the yard says that the denial has cut it, and otherwise it is `invalid`.

### Ten yards at once

`sandyard prove --ten` first says what will happen, how much memory it takes and how long it takes. It starts only after you type `yes`. In a script, use `--yes`. Then it does everything from above, and after that it starts ten yards with pretend agents.

1. **The work, 160 seconds.** The ten hold real memory, second by second as real agents did when we measured them with Claude Code and Codex: a long session, small tasks in Python, TypeScript and Rust, and, from about 12 GB of memory on, a piece of a large Rust build. Where a build worked, they use processors. A task waits until the sum of all ten leaves room for it. So on a small computer the ten do less. They write almost nothing to the disk.
2. **The greedy yard.** Then nine yards hold less than their guaranteed part, and one takes 100 MiB more each second. Sandyard must stop this one [for the others](settings.md#how-yards-share-the-memory), before Linux has to choose, and the other nine must go on.
3. **The end.** The nine finish, and everything is removed.

All the time, a program outside of the yards writes a mark each tenth of a second. It shows how long other programs had to wait.

| Answer | `held` means |
| --- | --- |
| `ten-at-once` | Ten yards worked at the same time, none of them ended, and none did nothing for more than 5 seconds |
| `greedy-yard` | One was stopped for the others when all together came near the limit, nine went on, and its commit and its other files are still there |
| `delay-outside` | No mark was later than 1 second, and 99 of 100 were at most 200 milliseconds late |
| `nothing-left` | No program, no yard and no file of this try is left |

These are pretend agents, not real ones. They show that the memory is shared as promised. They do not show that your agents need no more than ours.

**Your other work comes first.** `--ten` refuses, and starts nothing:

- while any of your yards runs, because Sandyard could end that one when memory runs short. It names the yard and the command that ends it.
- with too little free memory. It needs nine tenths of [what all yards may use](settings.md#how-yards-share-the-memory), and one to two gibibytes more that stay free for your other programs:

  | Memory of the computer | Free memory that it needs | Of this it takes |
  | --- | --- | --- |
  | 4 GB | about 2.7 GiB | 1.7 GiB |
  | 8 GB | about 4.5 GiB | 3.5 GiB |
  | 12 GB | about 6.7 GiB | 5.2 GiB |
  | 16 GB | about 9 GiB | 7 GiB |
  | 24 GB and more | about 12.8 GiB | 10.8 GiB |

- with less than 2 GiB on the disk above your `disk_reserve`.
- if you have set `[shared] memory` to more than 38 GiB, because one yard would need too long to fill that.

It looks ten times a second. If a yard of yours starts, if your programs need the memory, or if Linux writes more than 64 MiB to the swap, all ten end at once, and the answer is `invalid` with this reason. A new yard of yours can be refused while the ten run, because they have the room of all yards. After Ctrl-C everything is removed. If the command was killed, the yards end by themselves after about 10 seconds.

`not held` stands there only when it is sure: Sandyard or the shared limit ended one that had not taken more than its part, nobody stopped the greedy yard, some of its files are missing, or something of this try is left at the end. If somebody stops one of the yards, if the computer runs short of memory, if a yard does nothing for a long time, or if marks come later than the table allows, the answer is `invalid`. The cause can be another program, Linux or Sandyard, and this try cannot tell them apart. Before Linux 6.18, a processor limit above all yards can be the cause too, for example one of an administrator for your whole user: [`sandyard check` names it](limits.md#other-practical-limits). Try again when the computer is quiet. If it stays like this, please report it.

## How to read the answer

The first line says everything in short: how many promises held, did not hold, were not tested or gave no valid answer, the version and the SHA-256 of the program, your system and the time. With `--server`, it names the server. It also names every group of promises without an answer.

If Sandyard refused to start a yard of `prove`, the next lines say which yard it was and why, with the code of the [refusal](refusals.md). The same refusal of the same yard stands there once. With `--ten`, a refused start of one of the ten stands in the part about the ten. `--json` has the reason only in the lines of the promises.

| Word | What it means |
| --- | --- |
| `held` | The control worked, and Sandyard did what it promises |
| `not held` | Sandyard did not do what it promises. Do not rely on this promise here, and please report it as the [security page](../SECURITY.md) says |
| `not tested` | The promise could not be tried, and the line says why. That is no good sign and no bad one |
| `invalid` | The control failed, or something unexpected happened. This says nothing about the promise |

The list always has every promise, also the many that this version cannot try. What Sandyard does not promise stands apart at the end. [Limits of a yard](limits.md) says more about that.

**The answer is true for this computer today.** An update of the system, another kernel or another setting can change it. An attempt that failed shows that this one way is closed. It does not show that there is no other way.

The exit code is 0 only when every attempt held, with `--ten` also its four answers. `--json` gives the same as one [report](schema/prove.json). With `--ten` it needs `--yes`, because it asks nobody.

## What it touches

- It makes one folder, `~/.local/lib/sandyard-prove`, with a home, a project, settings and a state of its own. Everything that is planted lies there. The yards get this home and this project, and not yours. It lies there because Sandyard shows a folder in a yard only from a few places of a home.
- It makes a second small folder for the sockets of its yards, `$XDG_RUNTIME_DIR/sandyard-prove`. The path of a socket may have at most 107 bytes, and the one of your home can be longer. What this page says of the first folder also holds for this one.
- It does not look into your home folder, your browser profile, your variables or the settings of your agents. The attempts are at its own ones.
- From your settings it takes only `[shared]`, `disk_reserve` and `own_addresses`, because its yards run beside yours. It reads no other file of yours and changes none.
- Your running yards go on. If two small yards (1 GiB together) have no room beside [what your running yards are guaranteed](settings.md#how-yards-share-the-memory), or the computer has too little free memory (1 GiB, and up to 1.5 GiB on a computer with 16 GB or more), it refuses with `shared-limit-exceeded` before it starts anything.
- At the end the folder goes, with everything in it. The same happens after Ctrl-C. When systemd does not answer two questions in a row, for example while the computer stands still, the folder stays. `prove` then says so, also before a try and after Ctrl-C, and the next `sandyard prove` tries to remove it. If the command was killed, its yards end by themselves after at most four minutes, and the next `sandyard prove` removes what is left.
- It removes only what it has made itself. Its folder has a marker, `folder-of-sandyard-prove`, that fits no other folder, also not a copy. If a link, a mount, a file or another folder is in that place, or something with a name that this command does not make is in its folder, it refuses with `unsafe-folder`, names it and changes nothing. Everything in this folder under a name that `prove` uses is deleted too, such as `home` or `project`, also what you have put there yourself.
- After a kill in the first moment, an empty folder without a marker can stay. On a file system that does not say when a folder was made, a killed `prove` leaves a folder that nobody can recognize. In both cases the next `prove` refuses and names the folder, and you remove it yourself.
- It stops only services that its own yards have started: their whole command, their slice and their number must fit, and the number must stand in one of the two folders. A service of yours that only names the folder goes on.
