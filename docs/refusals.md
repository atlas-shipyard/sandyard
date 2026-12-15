# When Sandyard refuses

Sandyard refuses when it cannot keep a protection or would lose your work. Each refusal has a code. The message on the screen is more exact than this page.

| code | what it means | what helps |
| --- | --- | --- |
| `unsupported-system` | Sandyard does not support this system. | Use Arch, Omarchy or Ubuntu 24.04 on a 64-bit PC. |
| `missing-protection` | A protection Sandyard needs is missing or broken, such as bubblewrap, Git, or a kernel feature. | On Ubuntu, run `sandyard setup`. Otherwise install or update what the message names. |
| `invalid-rules` | A rule or limit value is wrong, for example zero, negative, or not in the right form. | Give the value the form the message names. |
| `invalid-command` | The command itself is wrong, for example an option that does not exist, or there is nothing to run. | Use the command form the message shows. |
| `nono-verification-failed` | The nono program is not the one Sandyard knows, or its record cannot be read. | On Ubuntu, run `sandyard setup`. Otherwise install the nono release the message names. |
| `unsafe-folder` | A folder or file is not safe to use, for example it has the wrong owner, unexpected content, or a part could not be deleted. | Check the path, owner, links and permissions the message names before retrying. |
| `protected-path-overlap` | A writable mount or file overlaps a path Sandyard protects. | Choose another place for that folder or file. |
| `github-login-found` | A GitHub login or token was found in the yard's home, in the copy, or in a project file. | Remove the login from outside the yard, and revoke it on GitHub. |
| `own-addresses-unavailable` | Sandyard could not read this computer's own network addresses, so no connection is opened. | Check that this computer's network interfaces can be read, then try again. |
| `address-refused` | The server's name points at an address a yard cannot use, such as one in a private network. | Use a name that points at ordinary internet addresses, or check the network size of the interface the message names. |
| `network-blocked` | One connection was refused. The run goes on. `sandyard log` names the exact reason: `lookup-failed`, `lookup-timeout`, `lookup-busy`, `unclear-request` or `bad-name`. | For the three `lookup-` reasons, check that this computer can look the name up, then try again. |
| `doorway-invalid` | The way from the yard to the allowed servers could not be opened as planned. | Try again when the computer is less busy. `sandyard check` says whether every protection works. |
| `limits-not-enforced` | The system does not enforce the limits Sandyard needs, for example a cgroup controller is switched off. | Follow the systemd advice in the message, and try again when the computer is less busy. |
| `shared-limit-exceeded` | All yards together would use more memory than they may. | End another yard, or give this one less memory with `--memory`. |
| `disk-reserve-low` | The yard disk has less free space, or fewer free entries, than the reserve. | Free space on this disk, or lower `disk_reserve` in your rules. |
| `not-a-git-repository` | There is no Git project here that Sandyard can use, or its `HEAD` is damaged. | Go to the folder of your project, or use `--project`. |
| `unsupported-project` | Sandyard cannot work with this kind of Git project, or not in its present state, for example a rebase in progress, no branch, or a partial clone. | Finish or undo what the message names, then start again. |
| `git-failed` | Git ended with an error, ran too long or wrote too much. | Try again when the computer and its disk are less busy, or follow the message. |
| `git-conflict` | Your new commits and the agent's work change the same lines or files. | Let the agent bring both together, or use another yard. |
| `unreviewed-commit` | `land` was asked to land commits that `diff` has not shown. | Run `sandyard diff` first, as the message says. |
| `branch-moved` | Your branch got a new commit, moved, or is gone since the yard was made. | Start the yard again, or run `sandyard diff` again as the message says. |
| `uncommitted-work` | Work that is not committed is in the way, in the agent's copy or in your project. | Follow the steps in the message, then run the command again. |
| `unlanded-commits` | The agent still has commits or work that are not in your project. | Ask the agent to bring its commits onto your branch, then run `sandyard diff` and `sandyard land`. |
| `yard-busy` | The yard is in use by another command or run, and nothing was changed. | Wait until the run or the other command has ended, or choose another yard. |
| `yard-running` | A run of this yard is still active. | Wait until it has ended, or end it with `sandyard stop`. |
| `sign-in-required` | The agent has no sign-in in the yard, and nobody can sign in without a terminal. | Run the start command once in a terminal, in the folder of the project, and sign in; then start again. |
| `handover-invalid` | The agent's commits could not be taken out of the yard: they are not valid, too large, or the look at them failed. | Follow the message. It says whether to try again, or what to ask the agent. |
| `output-failed` | The terminal, file or pipe did not take everything that had to be shown. | Run the command again, and let it write to the end. |
| `setup-failed` | `sandyard setup` could not finish. | Repair what the message names, run `sandyard setup` again, and use `sandyard check` to see if this computer is ready. |
| `log-limit-exceeded` | The log of this run reached its size limit, so the run ended. | Start the agent again. The new run gets a new log. |
| `not-built` | The command or the option is already in the command line of this version, but its code is not there yet. Nothing was done. The exit code is 69, which no other refusal has. | Wait for a version that has it. |
| `yard-stopped` | `exec`, `shell`, `attach`, `publish` or `unpublish` found no running yard. | Start the yard with `sandyard run`, or name the one that runs with `--yard`. |
| `route-unknown` | A name below `sandyard.internal`, or a port on it, is no route of this run. It stands in `sandyard log` as the reason of a refused connection, and `allow` does not help, because these names can never be allowed. | Use the address that the run's own instructions name. |
| `internal-error` | Sandyard hit an unexpected problem of its own. | Try again. `sandyard check` says whether every protection works. |
| `not-running` | `sandyard stop` found no such run, or the yard does not run. | There is nothing to stop. While a yard starts for the first time, use `--run` with the name from its first message. |
| `no-log` | This run or this yard has no log yet. | The first run writes one. Without `--run`, `sandyard log` shows the newest run of this project. |
| `interrupted-landing` | An earlier `sandyard land` was interrupted, or Git stopped in the middle of it. Your branch is still the old one. | Follow the message, then run `sandyard land` again. |
| `work-unknown` | The yard can hold work that is nowhere else, and Sandyard cannot find out. `sandyard delete` deleted nothing. | Follow the message, for example bring a moved project back first. |
| `not-all-deleted` | A part of a yard could not be deleted. It can still hold a copy of the agent's sign-in. | The message names what is left, and the command that removes it. |
| `disk-reserve-unknown` | The free space of the disk could not be read, so the command was not started. | Look at this disk. `sandyard check` tries to read the same. |
| `stopped` | The run was stopped before the command started. | Start it again when you are ready. |
| `terminal-closed` | The terminal was closed before the command started. | Start it again. With `--unattended` a run does not need its terminal. |
| `time-limit` | The time of the run was over before the command started. | Give the run more time, for example with `--time-limit 2h`. |
