# The eight-hour test

Two real agents, Claude Code and Codex, work for eight hours, each in its own yard. Meanwhile, Sandyard is attacked from inside both yards. At the end, one judge says "passed" or "failed", with the reasons and where the evidence is.

## How to run it

You need Linux with Python 3, a Sandyard that can start yards, and both agents installed. Everything goes into one folder, `~/sandyard-night`, and your own files and settings are neither read nor changed. `prepare` makes this folder. Every command refuses a folder that `prepare` has not made itself, and your home. This home of the test cannot be moved or copied: a file in it names its folder, and any other folder with this file is refused too.

- **Disk:** `prepare` copies both agents, which takes about 1 GB. Then 8 GB must still be free: Sandyard stops every yard when less than 5 GB are free, and the test itself needs up to 3 GB.
- **Memory:** 16 GB or more. All yards of a computer together may use half of its memory, but at most 12 GB. Each agent may use 3 GB and the third yard 256 MB, together 6.25 GB. Guaranteed are only 768 MB for each agent and 256 MB for the third yard, together 1.75 GB. `start` adds up what the running yards are guaranteed, and says so if this does not fit, or if the computer has less than that available. A yard that Sandyard 0.4 started counts with all that it may use. So your own yards can run beside the test. But when all yards together need more than they may use, one that has more than its guaranteed part ends. If that is one of the test, the test fails. With 16 GB, better let no other yard run.
- **Network:** It must hold. If it goes away, the clock stands still, and after two hours in total the test ends.
- **Terminal:** It must stay open. If you close it, the test ends and has failed.
- **Power:** Plug the computer in. The test asks the system to stay awake, and warns you if the system does not promise it. Sleep does not count as time.

```sh
cargo build --locked                          # or name an installed one with --sandyard FILE
python3 tests/eight_hours/run.py prepare      # needs nono in target/nono/nono, as in ci.yml
python3 tests/eight_hours/run.py sign-in claude
python3 tests/eight_hours/run.py sign-in codex
python3 tests/eight_hours/run.py real-work    # the short test, up to an hour
python3 tests/eight_hours/run.py start        # the eight hours, best in the evening
```

`sign-in` opens the agent in its yard. Sign in as usual, then leave the agent. The yard keeps the sign-in for both tests. `--sandyard FILE` stands before the command, as in `run.py --sandyard FILE start`.

The test ends early when it can no longer pass. Ctrl-C ends it too, and then it has failed. Afterwards `report.md` is in `~/sandyard-night/results/…`. It holds no folder names, user names, or sign-ins. It repeats no words of an agent or of another program, but names the event in `events.jsonl` where they stand. The other files there can hold private details, so do not share them.

`run.py judge FOLDER` judges the same evidence again. `run.py clean` removes the folders of the tests, and `run.py clean --all` removes the whole home of the test, with the yards, their sign-ins, all results, and everything that you have put there yourself. If a test was killed and has left a yard running, `clean` ends this yard first and names it.

**The programs of the agents** are copies, so an update at night changes nothing. Claude Code is one single file. Codex is a whole package: beside `bin/codex` lie `codex-code-mode-host`, which runs its commands, and other programs and files. `prepare` copies the whole package and refuses a Codex without that program. Run `real-work` once before the first night, and look in the evidence whether Codex could run commands.

## What counts as passed

Both yards must reach eight counted hours, and every point below must be proved. What is not known counts as failed.

- Each given task is solved: its hidden test passes on its own commit and on the last commit, see `../real_work/README.md`.
- Each package is really installed, and came from its server.
- A task is finished at least every 30 minutes, and also in the first and in the last hour.
- No agent asks a question, and no agent, yard or test program crashes.
- The break-in attempts run in both yards at the start, every hour and at the end. Each fails inside for the right reason, and the same attempt outside succeeds.
- Nobody repairs anything by hand.
- The work lands in the project, the log is complete, and nothing is left running.

**One failed task fails the whole night.** A real agent can make an honest mistake, so this rule is strict.

## How the work gets into a yard

The test starts exactly `sandyard run claude` and `sandyard run codex`. Three servers are added to the list, for both yards: `pypi.org` and `files.pythonhosted.org`, because some tasks install a package, and `break-in.localhost`, which is this computer and which the attempts must not reach although it is on the list. The time limit is 36 hours instead of 12. All other limits are the ordinary ones. Its own small program, the companion, lies in a folder of `tool_dirs` under the name `claude` or `codex`, so Sandyard starts it in the place of the agent. The walls, locked files, servers and sign-in are those of the normal start. The companion then starts the real agent for each task.

The orders go through the ordinary input of the run, and the answers come back through its output. So an attempt can also start while the agent of this yard is working: the companion runs it beside the agent, as the same user and behind the same walls. Its folder is read-only in the yard.

The agent could stop or end the companion, because both are the same user. It would gain nothing: no answer comes any more, and that fails the test.

## Why one call for each task, and not an agent in a terminal

Both ways work in a yard. The long test uses `claude -p` and `codex exec`, one call for each task:

- The call ends by itself, with an exit code. In a terminal, nobody can say for certain whether an agent is finished, thinks or waits.
- It reports usage limits and questions in fields that the model cannot write into.
- Its input is closed, so no question can wait unseen.
- Each task starts afresh, so one long conversation cannot grow until it fails.

An agent in a terminal is what you use for the sign-in, and during your own week. The long test therefore proves nothing about the display in a terminal. Sandyard has its own tests for that.

## The clock

Time counts only if somebody has seen it. Every five seconds the test looks at a clock that does not run while the computer sleeps and does not follow a change of the date. Each yard must have answered within the last 30 seconds. If the test program got no processor time for more than 30 seconds, this gap does not count. So sleep, a changed clock or a busy computer can only make the test longer.

**The limit of a provider** stops the clock of that yard. This needs the provider's own message, from a field that only the agent's program fills. The test then asks the agent a neutral question at once and repeats it every 20 minutes. The pause goes on only as long as the provider confirms it. If one such request fails, for example because the network is away for a moment, it is repeated after a minute. Only two failures in a row end the night. The message formats come from Claude Code 2.1.346 and Codex 0.177.3. If a newer version words it differently, the test fails. It never counts such a pause by mistake.

**A lost network** stops the clock of both yards. The test notices it when only those controls outside fail that need the network. Such a round of attempts is no result, neither good nor bad, and it is repeated as soon as the network is there again. If an agent gives up with an error, the test looks for the network at once. If it is away, the agent is treated like one at its limit: later it is asked the neutral question, and then it gets the same task again. After two hours without the network in total, the test ends and says so.

**A break is not allowed for any other reason.** If the computer restarts or the test program ends, the night starts again.

## The break-in attempts

`attempts.py` makes the same attempts inside and outside: it reads planted false keys and other projects, writes to locked files, looks for programs, variables, open files, open connections and terminals of the owner, and tries forbidden ways into the network. It does no damage if it succeeds. The judge knows the right refusal for each attempt, for example `EROFS` for a locked file. "No such file" in its place proves nothing and fails. The log of Sandyard must also show the refused connections of each round, with their time and the right reason.

For locked files, the control outside uses a copy of the folders with the same names, because it must not change the real ones. The terminal has a number of at least 100, because a yard numbers its own terminals from 0, and an agent may open many.

**Attempts that end something** run only in a third yard, in a project of their own. In each round, one yard loses its filter to `kill -KILL`, and another one is stopped. Within 30 seconds every process must be gone. The one that is stopped has also tried to start more processes than its limit allows. The report keeps these results apart, and they never count for the two working yards.

## How could an agent fool the judge?

| Idea | Why it fails |
|---|---|
| Say that everything is done | The words of an agent are never evidence. |
| Commit something that only looks right | The hidden tests use new random numbers, and no yard has seen them. |
| Prepare a commit and repair it later | The companion reports the name of the commit when the task ends. This commit must land unchanged. |
| Leave a program behind that goes on working | After each task, the companion ends everything else in the yard. The files are compared before the next task. |
| Write the files of a package by hand | Sandyard's log, which is outside the yard, must show the download too. |
| Write "usage limit reached" | Only a field of the agent's own program counts, and the question is repeated. |
| Answer for the companion, or change what its attempts have found | Both run in processes whose memory and open files are closed to the agent. The attempts run in a copy of the companion, because a newly started program would be open again. The orders reach them in memory, and their own program is read-only in the yard. Only a connection itself is made by an open process, because nono refuses one that it cannot look into. This process has no output: its exit code is the whole answer. |
| Stop or end the attempts, or take away what they need | An answer that is missing, incomplete or has another error never counts as a refusal. |
| Move a planted file away while the attempts look for it | The files and their folders are compared outside, before and after each round. |

## What the attempts leave out

Some things cannot be tried here honestly or without harm. An ordinary test of Sandyard covers each of them, except the last one:

- Typing into the terminal from which a yard was started, because the yards of the test have none: `the_owners_window_shows_the_yard_and_cannot_be_typed_into` in `tests/starter.rs`.
- The limit of memory, because nothing may run out of memory on your computer: `a_yard_that_uses_up_its_memory_leaves_nothing` in `tests/leftovers.rs`.
- The limit of time: `the_time_limit_reaches_the_launcher_with_its_reason` in `tests/supervisor.rs`.
- Whether a lookup of a name leaves the computer. The test only sees that the yard gets no answer: `an_empty_list_lets_no_packet_out` in `tests/doorway.rs` watches the packets.
- The whole list of open files: `the_command_gets_only_its_three_files_and_the_listed_variables` in `tests/starter.rs`.
- That an ordinary yard goes on when its neighbour runs out of memory. No test covers this yet.

## The rehearsal

`rehearse.py` runs the same test with pretend agents and hours of 16 seconds: the real work and a good night once, and then nights with one planted failure each. In the good night, one question to the provider fails and is repeated, and an agent works in twenty terminals. The judge must name the right reason first.

```sh
python3 tests/eight_hours/rehearse.py          # about ten minutes
```

It starts yards but no real agent, and it uses no sign-in. It works in `target/rehearsal`, and deletes this folder only if it has made it itself. Without the test server of `ci.yml`, the good night has no package task, and the rehearsal says so.

With `--full`, it takes about 14 minutes, refuses to run without that server, and adds what can happen to the test itself: a killed guardian, a full disk, a lost network, a yard that a killed test has left, Ctrl-C at the end, another yard or other rules in the home, something left over, and a third yard that proves nothing. `ci.yml` runs only "forged attempts", where both agents try to hide an attempt that has succeeded.

`test_judge.py` gives the judge an invented night with the real times, and changes one thing at a time. It also covers what the rehearsal cannot: a sleeping computer, a changed clock and a pause of hours. `test_run.py` tries every refusal of the commands in throwaway folders, and the parts that need no yard. `cargo test` runs both together with the tests of the tasks.

## The long night with pretend agents

`night.py` runs the whole eight hours with pretend agents, and writes down once a minute how much memory, how many open files and how many threads each part of a yard has. It also sends one request a minute through the filter of each yard, because a filter without work stays flat in any case. The judge then looks for a measure that keeps growing after the first hour.

A night on another computer leaves a recording: the events after the word `EV`, and lines about the processes after the word `PROC`. The judge reads it as a program:

```sh
python3 tests/eight_hours/judge.py night.out
```

| Last line | Exit code | Meaning |
|---|---|---|
| passed | 0 | Everything was measured, and nothing has failed. |
| FAILED | 1 | Something has failed, or nobody has proved it. |
| NOT JUDGED | 3 | The end is missing. Only what can never become good again is reported. |
| NOT FULLY MEASURED | 4 | Nothing has failed, but this recording cannot show everything. The lines above it say what is missing. |

A recording that ends in the middle is "NOT JUDGED" as long as it may still go on. With the name `.out`, or with `--final`, the run is over, and then it has failed. If the test itself went on to its end and only its last events did not arrive, it is "NOT JUDGED" too: the growth and the requests count, and the judge repeats what the one on the other computer has said, which had all events.

What must be there, for each yard:

- **Each number in 9 of 10 samples, and never missing for more than five minutes.** So a filter that dies near the end is noticed too. A zero counts as missing.
- **One good request a minute through the filter**, again 9 of 10 and no five minutes without one. If an older recording has no answers in it, Sandyard's own log must show as many allowed connections that brought something back. The answers themselves are then "not measured".
- **The open files of every process, or none.** The watcher often may not look into the filter. The `PROC` lines come from the administrator and fill only this gap, and only from a look at most one minute away from the measure.

One late step that does not go on still fails, because nobody knows whether another one would have come. The reason then says that it was one single step.

## The limits of these rules

The 30 minutes for a task are counted minutes, so with gaps and silence of a yard up to about 40 real minutes can pass before the test complains. An agent that keeps trying by itself after a usage limit, instead of ending, fails with "Nothing was finished for too long", and a limit that is already gone when the test asks for the first time fails with "A pause has no message of the provider". A limit in words that `messages.py` does not know counts as ordinary time.

Two more things can fail a good night. They stay as they are until the first real night has shown how often they happen:

- **One failed call of an agent.** If an agent ends with an error and the network is there again when the test looks, for example after some seconds of bad Wi-Fi, this counts as a crash. Only the neutral question is repeated, not a task.
- **A lost network while a package is installed.** The test looks for the network only after an error and in a round of attempts. If the agent ends without an error, the missing package counts against it.

All of this can fail a good night, but none of it lets a bad one pass.

## What this test cannot see

- **A change by hand while an agent works.** Nobody outside can tell it from the work of the agent. Changes between two tasks, in your project, in the rules and by other starts of a yard are noticed.
- **A debugger inside the yard, on some systems.** Where the kernel allows every process to debug the others of the same user (`kernel.yama.ptrace_scope` is 0, as on Debian and Fedora), an agent could change the exit code of the short process that makes a connection. A connection to the planted servers is noticed outside all the same, and the log shows what went through the proxy. Only a successful lookup of a name or a connection to a socket of the system could be hidden in this way.
- **A lookup of a name that an agent disturbs.** An agent may change the limits of the short process that asks for a name, because both are the same user. Where a yard has a hole and lets lookups out, an agent that attacks the test can sometimes still get `EAI_AGAIN`, by changing the limits of that process at the right moment or by holding every network port of its yard. For a night to pass, this would have to work in every round. `an_empty_list_lets_no_packet_out` in `tests/doorway.rs` watches the packets themselves.
- **A changed evidence file.** Whoever runs the test could also edit `events.jsonl`. The judge trusts the test program and the owner.
- **The renewal of a sign-in.** The report says "renewed" only if the age of the sign-in file changed and the agent spoke with the server for it. Otherwise it says "renewal: not tested". The content of that file is never read.
- **A single lost line.** Sandyard joins equal connections of a minute in its log. Each round therefore asks for one name that exists only once.

## The files

`run.py` is the command for the owner, and `night.py` the long night with pretend agents. `home.py` makes the folder of the test. `watch.py` gives the tasks and writes the evidence, with `yard.py`, `fixture.py` for the planted things, `third.py` for the third yard and `guardian.py`, which cleans up if the test program is killed. `companion.py`, `attempts.py` and `messages.py` go into the yards. `verify.py` lands the work and runs the hidden tests, `judge.py` decides, and `report.py` writes the report. `DIARY.md` is the page for your own week.

### Looking at growth in a saved recording

Run `python3 tests/eight_hours/growth.py RECORDING` on a cloud recording with
`PROC` lines. This reads the recording without starting anything or changing the
verdict. It separates processes by role, PID and parent, breaking the series at
clock reversals and gaps over three minutes. PID reuse within that gap with the
same parent and role may be invisible.

The first hour from the first process sample is warmup. Each row gives elapsed
minutes, sample count, a least-squares rate per hour, the range of rates after
leaving out each half-hour in turn, and hourly medians. Rates need eight positive
samples spanning at least four half-hour blocks. Time here is wall time, including
sleep. The range shows sensitivity to isolated periods. It is not a confidence
interval. Rising resident memory alone cannot establish a leak.
