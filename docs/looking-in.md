# Looking into a running yard

While a run goes on, you can start a second program in its yard: one command with `sandyard exec`, or a shell to type in with `sandyard shell`. Run them in the project folder, from a second terminal.

```sh
sandyard exec -- git log --oneline
sandyard shell
```

If the project has several yards, name the one you mean with `--yard NAME`. `sandyard ls` shows which yards run.

## The same walls and limits

The second program runs inside the yard, beside the agent. It has the walls, the server list and the limits of the agent, and what it uses counts against the memory and process limits of that yard. It starts in the yard's copy of your project, with the home folder of the yard.

It gets the same variables as the agent, the ones that the start message lists after `Variables inside:`. No other variable and no open file of your terminal goes along, not even `TERM`.

The words after `--` start as they are. No shell in the yard reads them, but your own shell does before Sandyard starts. So put `$HOME` or `*` in single quotes. If you want a shell in the yard to read them, say so:

```sh
sandyard exec -- sh -c 'echo "$HOME"'
```

`sandyard shell` starts `/bin/bash` of the yard as the command itself.

## What comes back

`exec` and `shell` return the exit code of the command, or 128 and the number of the signal that ended it. A command that does not exist gives 127, and one that cannot be started gives 126.

When your input and both outputs are a terminal, the command gets a terminal of its own inside the yard. Keys such as Ctrl-C go to the command, and a new window size reaches it.

What the command prints passes the same filter as what the agent prints: colours and cursor moves show, and writes to your clipboard, window titles and questions to your terminal are dropped. In a terminal that does not read UTF-8, letters could still do that, so each letter outside ASCII comes out as `?` there. Sandyard cannot always tell (see [Limits](limits.md#14-looking-in-detaching-and-terminal-output)). The filter also works when you send the output into a file or a pipe, and it changes bytes that are not text. So do not copy a binary file out of a yard with `exec`.

When the command has ended, `exec` passes on the rest of its output for as long as you go on reading it, and then returns the command's code. Each piece that you take gives it ten seconds again. If nothing takes any of the output for ten seconds and nothing waits in a pipe, `exec` closes the pipes without a word. If output still waits in a pipe at that time, `exec` takes up to 1 MiB on each output before closing them; if an output has not reached its end (for example because a program left behind still holds or writes to it), `exec` drops any further output and says so on its error output. What it has taken, and the code, wait for you until you read on, or until the yard ends. If the command leaves a program running that still holds its output, `exec` returns the code ten seconds after the last output was taken, or after that program has written as much as a pipe can hold (1 MiB) on one output.

## When it ends

A second program lives only as long as the run. When the agent exits, or you stop the yard, it ends too, within 30 seconds. If it had not exited by then, it has no exit code: `exec` returns 1 and says that the yard has ended. The work of the command may be done all the same. On a yard that does not run, `exec` and `shell` start nothing and refuse with `yard-stopped` (in a project without a yard, with `invalid-command`). A yard that is just starting or stopping, or that another command such as `sandyard diff` works on, refuses them with `yard-stopped` too: run the same command again in a moment. A start that has much to copy takes longer. If the yard ends or stops answering before it confirms the start, the message says that the command may have run.

When `sandyard exec` or `sandyard shell` ends before its command, for example by Ctrl-C or a closed window, Sandyard kills the command in the yard, with every program of its process group, also when its output goes into a file or a pipe. The log then says that the command ended, without an exit code. Other commands of `exec`, an attached terminal and the run go on.

## Trust it as little as the yard

Everything in a yard runs as the same user. Assume that the agent can see what you do in the yard, and can change what your commands read and show, also in a `sandyard shell`. Never type a password or a key there.
