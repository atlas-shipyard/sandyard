# Ten-yards test tools

Small, standalone tools for measuring and judging ten concurrent yards without asking Sandyard:

- `player.py` — takes and gives back real touched memory by a TSV curve file, grows steadily, or allocates a burst across anonymous memory, shared in-memory mappings, disk-backed file cache, and many small files.
- `marker.c` and `marker.py` — writes a monotonic mark every 100 ms in independent OS processes placed in the user's `app.slice` (when available), recording each process's actual cgroup path:
  - `no-fsync` and `fsync`: memory-locked (`mlockall(MCL_CURRENT | MCL_FUTURE)`, ~2.6 MiB RSS, zero page faults, flat RSS).
  - `canary`: ordinary unlocked process (`mlock=no`) that reads pages from its own disk file (larger than CPU cache, default 64 MiB) in rotation and does a few milliseconds of CPU work on each tick. Its timing and page faults are reported beside the verdict (advisory, does not decide the overall verdict).
- `observe.py` — samples `/proc/meminfo`, `/proc/vmstat` (`workingset_refault_file`, `pgmajfault`), `/proc/pressure/{cpu,memory,io}`, cgroup v2 `sandyard.slice` and `sandyard-*.service` counters/events (excluding probes and `sandyard-offline-*`), watched outside processes/units, and captures the `journalctl` window into `kernel.jsonl` and `journal.jsonl`. Never calls Sandyard.
- `judge.py` — offline judge reading only the marks, `kernel.jsonl`, and `journal.jsonl`. Returns `good` (exit 0), `bad` (exit 1), or `unknown` (exit 2 — "I do not know", never counts as good).
- `controls.py` — ready-to-run control checks (quiet baseline, player accuracy, hand-stopped yard, CPU block, full host memory). Dangerous controls require both `--disposable-vm` and `systemd-detect-virt --vm`.
- `tape.py`, `pretend.py`, `runs.py` and `judge_runs.py` — ten pretend agents at work for hours without a person, see [The runs](#the-runs). `test_runs.py` tests them with made-up numbers.
- `turns.py` — finds programs that are ready to run and get no turn on a processor, see [Programs without a turn](#programs-without-a-turn).
- `test_tools.py` — fast tests (a few seconds, <= 128 MiB) run by `cargo test --test ten_yards` or `python3 -B tests/ten_yards/test_tools.py -v`.

## Curve file format

Plain UTF-8 tab-separated values (`\t`). Blank lines and lines starting with `#` are ignored. The first non-comment line is the header:

```tsv
# Curve format v1
time_s	anon_mib	shmem_mib	file_mib	small_files	phase
0.0	40.0	0.0	0.0	0	waiting
10.0	180.0	16.0	32.0	500	building
30.0	90.0	4.0	0.0	100	writing
```

- Required columns: `time_s` (finite float >= 0, strictly increasing), `anon_mib` (finite float >= 0).
- Optional columns: `shmem_mib` (default 0), `file_mib` (default 0), `small_files` (integer >= 0, default 0), `phase` (metadata string, ignored by the player).
- Unknown or duplicate columns are refused.
- `--interp linear` (default) linearly interpolates between consecutive timestamps; `--interp step` holds each row until the next timestamp. Use `--loop` to repeat and `--offset SECONDS` to stagger yards along a curve.

## Starting each tool

```sh
# 1. Player: replay a curve, grow steadily, or burst
python3 -B tests/ten_yards/player.py --curve curve.tsv --loop --duration 120 --work-dir /path/on/disk
python3 -B tests/ten_yards/player.py --grow-mib-per-sec 100 --max-mib 1024 --hold-after 5
python3 -B tests/ten_yards/player.py --curve curve.tsv --then-grow-mib-per-sec 100 --work-dir /path/on/disk
python3 -B tests/ten_yards/player.py --burst-mib 3072 --hold-after 10

# 2. Marker + unlocked canary (independent processes in user app.slice)
python3 -B tests/ten_yards/marker.py --mode all --out-dir run-dir --duration 60
python3 -B tests/ten_yards/marker.py --mode both --out-dir run-dir --duration 60
python3 -B tests/ten_yards/marker.py --mode canary --out run-dir/marks_canary.tsv --duration 60

# 3. Observer: kernel memory/vmstat/pressure/cgroups + journal (never queries Sandyard)
python3 -B tests/ten_yards/observe.py --out-dir run-dir --duration 61 --watch-pid browser=1234

# 4. Judge: offline verdict (0=good, 1=bad, 2=unknown, 3=usage)
python3 -B tests/ten_yards/judge.py --dir run-dir --expect-seconds 60 --expect-yards 10 --json
python3 -B tests/ten_yards/judge.py --dir run-dir --expect-seconds 60 --expect-yards 10 \
  --expect-yards-seconds 55 --decide no-fsync --expected-ended sandyard-run10.service
python3 -B tests/ten_yards/judge.py --dir run-dir --expect-seconds 60 --expect-yards 0 --no-guard --allow-no-app-slice

# 5. Controls (dangerous controls require --disposable-vm inside a real VM)
python3 -B tests/ten_yards/controls.py quiet-baseline --duration 30
python3 -B tests/ten_yards/controls.py player-accuracy --peak-mib 200
python3 -B tests/ten_yards/controls.py observe-freshness
python3 -B tests/ten_yards/controls.py hand-stopped-yard --disposable-vm --duration 5
python3 -B tests/ten_yards/controls.py cpu-block --disposable-vm --duration 10
python3 -B tests/ten_yards/controls.py memory-full --disposable-vm --duration 25
```

## What the judge calls late

For each mark `i` at cadence `interval_ms` (default 100 ms), plus any trailing stall between the last written mark and `# end` above `--soft-ms`, the judge computes:

- `completion_ms[i] = (done_mono_ns[i] - target_mono_ns[i]) / 1e6` (wake delay plus work/write/fsync duration)
- `step_ms[i] = (done_mono_ns[i] - done_mono_ns[i - 1]) / 1e6` (or `interval_ms + completion_ms[0]` for mark 0)
- `effective_ms[i] = max(step_ms[i], interval_ms + completion_ms[i])`

Each mark above `--soft-ms` (default 200 ms) contributes `ceil((effective_ms - soft_ms) / interval_ms)` late 100 ms slots against total run slots (`run_duration / interval_ms`). A track is **late** if:

1. Any mark (or tail stall) exceeds `--hard-ms` (default 1000 ms), OR
2. Fewer than `--soft-pass-ratio` (default 0.99) of all slots stay within `--soft-ms`, OR
3. Fewer than `--window-pass-ratio` (default 0.99) of slots stay within `--soft-ms` in any whole-second window of `--window-seconds` (default 60 s).

The canary is evaluated with the same time rules and its `in-time` / `late` status and page faults are shown beside the verdict without deciding the verdict. Missing/cut-off/short/misaligned files, gaps, clock jumps, observer stalls, watched entries dead at start, missing guard (unless `--no-guard`), missing/unreadable/mismatched journal, or locked-marker page faults/RSS growth produce `unknown` (exit 2), never `good`.

## The runs

`runs.py` starts ten yards on a throwaway desktop computer (16 GB, 8 processors, Ubuntu with its memory guard) and lets pretend agents work in them. No option of `sandyard run` is used but the name of the yard. **Never start it on a computer that somebody uses:** it fills all memory. It refuses outside a virtual machine.

```sh
python3 -B tests/ten_yards/runs.py list                                           # all runs and their times
python3 -B tests/ten_yards/runs.py do --throwaway-machine --commit SHA trial      # everything once, with short times
python3 -B tests/ten_yards/runs.py do --throwaway-machine --commit SHA --tree "$(git rev-parse "SHA^{tree}")" short-01 short-02
python3 -B tests/ten_yards/runs.py next --logs FOLDER --commit SHA --minutes 180  # what is missing and fits into this time
python3 -B tests/ten_yards/runs.py show --logs FOLDER --commit SHA                # what is finished
python3 -B tests/ten_yards/runs.py unpack LOG FOLDER                              # the evidence out of a log
python3 -B tests/ten_yards/judge_runs.py FOLDER/short-01                          # judge it once more
```

| Run | What happens |
| --- | --- |
| `long-1`, `long-2` | Ten agents work for two hours |
| `short-01` to `short-18` | The same for 20 minutes, each with another timetable |
| `weight-100` | A control: the timetable of `short-18`, but the yards get the usual processor weight of 100, and offline services do not wait for each other. It needs a build with the switches for tests |
| `bursts` | Nine yards hold 90% of their guaranteed part, and the tenth takes 6 GiB at once, the usual limit of a yard. 20 times, in turn. The yard writes down that it has heard the word, and without that the run is invalid. The result has a line for each burst: how fast it was, and which yard ended by whom |
| `slow-disk` | The disk writes 20 MB each second, and a program outside has written much more than that. Then memory runs short. Does the watch end a yard before every process waits for memory? The result has the answer beside the verdict (`question`). The markers write to that slow disk, so they can be late for the disk alone |

Before the first and after the last run of each start of the machine, the markers run for two minutes without yards. If they are late three times already, no run begins. Only the trial goes on, because it is no evidence for anything. `trial-work` and `trial-weight-100` play five seconds of the timetable in one, so their yards write about five times as much to the disk each second. Late markers in them do not show that a long run would have late markers.

**In each run of work** four things happen: a yard stops for a `sandyard checkpoint` and goes on. A program outside takes the memory slowly while one yard is above its part, and that yard must end for the computer. The program stops six seconds after the memory of that yard is back. One yard goes on taking while nine are within their parts, and it must end for the others. And all ten end at the same moment. In the long runs, the second and third come only after each yard has worked for 90 minutes.

**The timetable** is made of measured curves (`curves/`), for half of the yards of Claude Code and for the others of Codex: a long session all the time, small tasks with rests between them, and at most two large builds at once. A task waits until the sum of all ten leaves room, 85% of the line at which Sandyard acts. So a yard uses up to 2.4 GiB while the others leave room. Ten large builds at the same moment are not in here, and nobody promises them. `tape.py` prints the timetable of a run.

**What the judge asks** (`judge_runs.py`):

- Which yard ended, and why? The cause comes from the kernel, the journal of the memory guard and the memory at that moment. After that it is compared with what `sandyard log` says, also with `memory_cause`, if this version has it.
- Did exactly one end each time, and the one that was meant? Only in a burst it may be another one, which is counted. Is its work still there? The program in the yard writes down each commit that it has made. Each of these must be in the copy afterwards, with its line in the last version of the file, and the file without a commit must be the last one or a newer one.
- Was it the right one? A yard that Sandyard ends for the others or for the computer must hold more than its guaranteed part at the order, and no other yard may hold more than it. The last look before the order and the one with it say that, and not what the yard held a second earlier. This counts in a burst too: there the kernel may take any yard, but Sandyard may not. With `before-memory-guard` a yard can end within its part. Then Linux must have searched for free memory more in the yards than outside them. Of the yards that waited for at least a fifth of the last second it must be the one that was searched most, and who waited more does not matter. If none waited so much, it must be the one that was searched most of all. Where the looks are too far apart to decide, the result says `NOT KNOWN` with the numbers, and the run has not passed.
- Who ended it? The ends by the watch of Sandyard, by the memory guard of the system (`systemd-oomd`) and by the kernel are counted apart. So is a yard that Sandyard itself ended just before that guard would have acted (`before-memory-guard`). That needs at least five seconds in which everybody below `user@.service` waited more than the guard allows, and yards that waited nearly as much. The order of Sandyard has a reason too, and it must be the same. The guard can kill a whole list of groups at once and then names only the last one, so its list of candidates is read too. `before-memory-guard` is allowed only for the planted yard while a program outside takes the memory. For each end the result has what the guard wrote, and how much everybody below `user@.service` waited for memory just before, which is the number by which the guard decides. If Sandyard gives no reason for an end, the run has failed.
- Sandyard also ends a yard with `for-computer` while the numbers still show much available memory, if a slow disk has much to write. The judge believes it only if less than 1 GiB was left without the files that were not written yet, and everybody below `user@.service` waited for a fifth of the time, both for two seconds.
- Was nothing outside ended? Did the shell, the terminal, the editor, the browser with its five pages and the memory guard run all the time? A program that ended and began anew between two looks is found in the journal. If the kernel ends a process beside a yard and does not say that it belongs to that yard, it counts as a program outside.
- Were the markers in time? **In a run with yards, the marker that does not wait for the disk decides:** 99 of 100 marks within 200 ms over the whole run, and none later than one second. A mark is due every 100 ms, and a late one counts once for each 100 ms that it is over. That is what Sandyard has to keep. Two more numbers are written down in every result and decide nothing:
  - **The marker that waits for the disk (`fsync`).** Without root, Sandyard can give no yard a share or a limit of the disk, so it promises nothing about it (`DISK_MARKER_DECIDES`). A program that saves a file and waits for the disk can wait longer than a second while yards build.
  - **The worst minute.** The judge once asked for 99 of 100 in each single minute too. That was its own addition and no requirement, and it was stricter (`WORST_MINUTE_DECIDES`).

  Both decided until 24 December 2026, and by them the run of that day had failed: `short-01` with the program of that day had 99.04% of the marks without `fsync` in time, 95.5% in its worst minute, and 0.6 seconds for the latest one. With `fsync` it was 92.8%, and 1.5 seconds for the latest one. By the rule above that run has passed. So the worst minute was taken out after these numbers were known. That the marker with `fsync` is only reported was agreed before the first run, and the judge had not followed it. The limits themselves are the same as before: a run with yards below 99%, or with one mark later than a second, has failed.

  **Without yards nothing was changed:** there both markers and the worst minute decide, because a computer that is late by itself is no place to measure.
- Did a program have no turn on a processor? `turns.py` looks in every run (`turns` in the result): how many programs of the yards were ready to run and had no turn for more than half a second, the longest of these waits, the one of the thread that watches the memory of a yard, and whether the journal of the disk waited for a program. This changes no verdict. If a watcher did not look until the end, the result says `NOT KNOWN`.
- What held a marker up? Each stall of more than a second is written down (`stalls`): what the disk wrote and read meanwhile, how much was not written yet, how many yards stood still too, how long the pages of the browser were silent, and at which place in Linux the marker waited. This changes no verdict.
- Did each yard work for three quarters of the time, commit, end by itself when it was asked to, and never stand still for five seconds? Work is not only that the yard is there: each second the program in it says what it holds, and the yard must really hold that, seen from outside. For half of the time it must play its curve. All ten together must hold at least three quarters of what the timetable has on average. A yard has nothing more to do from the order that ends it, because its last process can need another minute on a busy disk. The marks of a yard have no numbers and nobody promises their pace, so one that is missing cannot be told from one that is late.
- A row of its own, which does not change the verdict of the run: did the tenth yard start at most a second slower than the first? The time goes from the command to the first sign of the program in the yard. `show` counts this row over all runs.

A run is `passed`, `failed` or `invalid`. **Invalid** is a run whose computer stood still, or in which a number is missing, whatever else it shows. It has to be done again. Those who look write into memory and are kept out of the swap, and the one who looks for the ends is a process of its own that never starts another program. So a computer that only waits for its disk is not taken for one that stood still. If that one went on and the desktop gave no answer for 15 seconds, the run has failed. The same holds if even that one stood still, but every process was waiting for memory for at least half of that time. A yard that ends for its memory although nobody planned it is a line that begins with `STOP`.

**After a stop** only the run that was cut off is lost. Each run starts its own yards, is judged at once, and writes its result (`RESULT`) and its evidence (`EVIDENCE`) into the output before the next one begins. `next` reads the logs and names what is missing. If the desktop is not whole after a run, the machine is given up in the same way: the runs that are left stay missing. If a yard ended for its memory although nobody had planned it, no other run begins either. `do` ends with 0 if all passed, 1 if not, 3 if it did not begin, 4 if the computer was not quiet before, and 5 after such an end.

**What counts as finished:**

- A real run begins only with the unchanged files of its commit (`--tree`) and on the computer of the promise, with 16 GB and eight processors. It installs only the program that names these files, and `next` and `show` count it only when the tree is that of the commit. With `--archive FILE` they count only the runs with exactly this archive of the release.
- `next` and `show` do not trust the result in a log. They judge its evidence again with the judge that they belong to. So a repair of the judge needs no new run. Without the whole evidence and the commit in it, a run is missing.
- A run counts only if it did what the list of runs says, with the same times and sizes.
- A run that passed counts only if the markers without yards passed before and after it, for two minutes each and in the same log. Else it is done again. A run that failed is finished and is not done again in silence.
- `show` prints every result, also one that failed or was invalid and has a repeat. No result takes the place of another one.
- Evidence that was damaged on its way into the log spoils only its own run.
- The scripts can be of another commit than the program (`--repo`, `--scripts`). Both are in the evidence.

## Programs without a turn

On Linux 6.8 (Ubuntu 24.04), a processor limit on a group that holds other groups can leave a program without a turn for many seconds, although it is ready to run and its own group is below its limit. If that program has the journal of the disk open, every write of the computer waits, and the disk is idle meanwhile. **Never start this on a computer that somebody uses.** It refuses outside a virtual machine.

```sh
sudo python3 -B tests/ten_yards/turns.py --throwaway-machine two-processors          # the small test, 90 seconds, without Sandyard
sudo python3 -B tests/ten_yards/turns.py --throwaway-machine starved starved.jsonl   # each wait of more than half a second
sudo python3 -B tests/ten_yards/turns.py --throwaway-machine journal journal.jsonl   # what the journal of the disk waits for
```

`runs.py` starts the last two beside each run by itself.

- **The small test** has two groups below a parent, a busy program on each of two processors, and a thread that sleeps. The limit of one processor is on the parent, on both groups, or nowhere. With the limit on the parent the thread woke up to 28.9 seconds late on Linux 6.8.0-163. With the limit on the two groups it was 0.014 seconds. On 6.12 and 7.0 it was at most 0.066 seconds in both forms.
- **The sleep must be random.** The limit begins anew every 100 ms. A thread that sleeps exactly 100 ms wakes at that moment again and again, and the test shows nothing.
- `starved` notes the weight and the clock of the group on that processor after one second. The weight 2 and a clock far ahead are the fault. It writes a line when the wait is over.
- `journal` writes `jbd2_journal_wait_updates` if a program still has the journal open. Every other place is the disk. `busy_ms` does not have the flushes in it, so look at `flush_ms` too before you call a disk idle.
