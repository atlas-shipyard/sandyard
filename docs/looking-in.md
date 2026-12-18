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

The words after `--` start as they are. No shell reads them, so `$HOME` and `*` stay as you wrote them. If you want a shell to read them, say so:

```sh
sandyard exec -- sh -c 'echo "$HOME"'
```

`sandyard shell` starts `/bin/bash` of the yard as the command itself.

## What comes back

`exec` and `shell` return the exit code of the command, or 128 and the number of the signal that ended it. A command that does not exist gives 127, and one that cannot be started gives 126.

When your input and both outputs are a terminal, the command gets a terminal of its own inside the yard. Keys such as Ctrl-C go to the command, and a new window size reaches it.

What the command prints passes the same filter as what the agent prints: colours and cursor moves show, and writes to your clipboard, window titles and questions to your terminal are dropped. The filter also works when you send the output into a file or a pipe, and it changes bytes that are not text. So do not copy a binary file out of a yard with `exec`.

If the command leaves a program running that still holds its output, `exec` waits ten seconds and then returns the command's code.

## When it ends

A second program lives only as long as the run. When the agent exits, or you stop the yard, it ends too, within 30 seconds. On a yard that does not run, `exec` and `shell` start nothing and refuse with `yard-stopped`. If the yard ends or stops answering before it confirms the start, the message says that the command may have run.

Closing the window of a `sandyard shell` hangs up the shell. A command whose output goes into a file or a pipe can go on in the yard after you end `sandyard exec` with Ctrl-C, until it ends by itself or the run ends.

## Trust it as little as the yard

Everything in a yard runs as the same user. Assume that the agent can see what you do in the yard, and can change what your commands read and show, also in a `sandyard shell`. Never type a password or a key there.
