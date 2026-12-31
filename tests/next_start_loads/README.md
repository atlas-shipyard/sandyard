# What the next start loads (F190)

This suite records what each of the four pinned presets (`claude`, `codex`, `grok`, `omp`) opens,
probes, or executes at startup without a sign-in or API key, verifies that an untrusted program
inside an ordinary yard cannot alter locked files or locked directories, confirms that reset,
cleaned, and temporary paths clear planted state before the next start while documented writable
state (such as sessions, logs, and `env/bin` shims) remains explicitly listed, and confirms with
an unlocked positive control that removing preset locks lets the next start load a changed config.

## Files

- `agents.json` — Pinned versions, public download URLs, archive layouts, and verified SHA-256 /
  SHA-512 checksums for all four agents on `x86_64` and `aarch64`.
- `inventory.json` — Comparable data listing every observed path under `/home/yard` and
  `/work/shop` for each preset without a sign-in, with its protection class (`locked_file`,
  `locked_dir`, `reset_on_start`, `cleaned_on_start`, `reset_tmp`, `writable_documented`),
  per-preset `completion_endpoint` (screen marker `Darkmode` for Claude and `Ctrl+Cexitsetup`
  for OMP; live strace path `.codex/installation_id` read for Codex and
  `.grok/skills/resume-cursor/SKILL.md` observed for Grok) and `required_loads` milestones
  that must succeed on both starts, explicit `extra_locked_targets` checked in mutation runs,
  and a separate `unobserved_in_this_scenario` section naming preset-protected and writable
  paths that were not observed in no-sign-in runs alongside their hypothesized trigger
  conditions.
- `strace_parser.py` — Parses `strace -f -qq -s 512 -y -e trace=%file,read,pread64,splice,sendfile,copy_file_range,clone,clone3[,fork,vfork]`
  output (including `AT_FDCWD<...>` and numeric `<...>` dirfd annotations, parent-to-child cwd
  inheritance, `O_PATH` excluded from read opens, non-ENOENT errors on probes and execs, resumed
  records validated before `<unfinished ...>`/`<detached ...>` suffix classification with
  matching syscall names required, incomplete reads of regular files including `= ?` results
  classified as unfinished file syscalls, and explicit counts/samples for unresolved, unmatched,
  orphan-resumed, and unfinished records) into normalized yard-relative paths and tracks canary
  reads and `execve` argvs.
- `mutate_in_yard.py` — Runs inside an ordinary yard and attempts ordinary file changes (write,
  same-mount replace, rename, and creating a sibling file beside a locked file, plus write,
  same-filesystem replace, rename, and mkdir inside a locked directory), checks that locked file
  contents stay intact when a writable parent allows a sibling file, and plants canaries in
  `reset_on_start`, `cleaned_on_start`, and `reset_tmp` targets.
- `judge.py` — Defines the single source of truth for expected targets, compares observed Run 1 /
  Run 2 traces (with full-string pattern matching), requires every ordinary start to observe
  its preset `completion_endpoint` strictly before the first stop attempt (Ctrl-C) and stop
  with `stop_reason == "endpoint_reached"` (deadlines without the endpoint and post-Ctrl-C
  arrivals fail), checks required startup milestones (including OMP's setup screen,
  `copy/.git/index`, and processor-matching embedded native addon on both starts), terminal-mode
  `execve` argvs, exact 1-to-1 mutation coverage (rejecting `EXDEV` as proof of a lock),
  explicit reset/cleaned/tmp outcomes, unlocked positive controls, and the live OMP RED check
  (requiring the planted file's text in a successful read as the sole cause of failure).
- `pc_suite.py` — Live runner for both `x86_64` and `aarch64` (inside `Arm64Machine`), writing
  both the verdict JSON and per-architecture normalized observations JSON. After the startup
  marker and settling period, it waits up to five more seconds for outstanding file calls.
  It records the length and SHA-256 of the complete startup trace before sending Ctrl-C so
  the judge sees the same bytes even if the agent opens files during shutdown. A read that
  stays open fails the run.
- `arm64_run.py` and `arm64_guest.sh` — Runs cross-compiled Arm64 `tests/omp` (`locks` and
  `embedded_addon_restored_on_restart`), `tests/codex`, unmodified `sandyard check`, and
  `pc_suite.py --arch aarch64` (including the live OMP RED check) inside an emulated Ubuntu 24.04
  Arm64 `Arm64Machine`.
- `test_next_start_loads.py` and `tests/next_start_loads.rs` — Fast unit tests
  (`cargo test --test next_start_loads`).

## Scope and limits

- Four `<any>` patterns in `inventory.json` admit subtrees under `.codex/skills/.system`,
  `.codex/tmp/arg0-linux/codex-arg0<rand>`, `.grok/bundled/skills`, and `.grok/skills`.
- Canary read checks search the captured `strace -s 512` `read`/`pread64` buffers.
- The pre-stop completion endpoints for Codex (`.codex/installation_id`) and Grok
  (`.grok/skills/resume-cursor/SKILL.md`) were verified live on `x86_64`; on `aarch64` they
  were chosen from the previously recorded Arm64 runs and have not yet been re-run inside
  `Arm64Machine`.
- Live PC and Arm64 runs run only inside throwaway machines (never on an owner's daily computer).

## Running

Fast unit tests (run in CI):

```sh
cargo test --test next_start_loads
```

Run `python3 -B tests/next_start_loads/pc_suite.py --self-check` to check the tracer alone.
Four small Python programs read a planted file using `read`, `splice`, `sendfile`, and
`copy_file_range`. Each trace must show the requested system call reading that file.
This works regardless of which system call the installed `cat` uses.
If `/usr/bin/strace` is missing or tracing is denied, the local fast suite reports
`SKIPPED` for this check and runs the other tests. CI, the standalone self-check,
and the live suite require tracing.
