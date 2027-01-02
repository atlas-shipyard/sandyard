"""Run Cargo test targets of "Run tests" side by side without losing any target.

  run_cargo_tests.py --exclude NAME... --alone NAME...

A target whose source file has the line ALONE_MARK among its first lines runs alone too.

Discovers every test target from `cargo metadata --no-deps --format-version 1`, verifies that every
excluded and solo target exists, runs `--lib`, `--bins --benches --examples`, and the `--alone`
targets one at a time, and runs all remaining independent `--test` targets across up to four worker
processes with `--test-threads=2`. Output is printed one completed task at a time so lines never
interleave. Every target runs even if one fails (`--no-fail-fast` semantics).

Each task writes its output to a file of its own, so no pipe can fill up, and the runner reads that file
while the task runs. Each test program has a time limit of its own (--limit, from its "Running" line on),
and the build before the first program another (--build-limit). After a limit the runner ends the whole
process group of the task, and the targets of the task that had not begun run in a new task. That new task
has fewer targets than the one before, so the runner always ends. What did not run and does not run again,
as after a build that hung, stands in a line "DID NOT RUN:". For a program that was ended, or that ended
without its "test result" line, as after a crash, the log names the program and the tests that had begun
and not ended. The lines of cargo are read without their colour codes (CARGO_TERM_COLOR=always).

--only NAME... is for a trial: it runs only these targets, and says so in its first line.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import NamedTuple

# Targets that take noticeably longer than a second in "Run tests", started first individually so
# they do not sit at the tail behind fast binaries.
SLOW_FIRST: tuple[str, ...] = (
    "push_key_paste",
    "push_guard",
    "land",
    "model_memory",
    "delivery",
    "ten_yards",
    "push_pr",
    "model_request",
    "upgrade",
    "eight_hours",
    "keys",
    "model_route",
    "copy",
    "filter",
    "own_folders",
    "keyroute",
    "doorway",
    "rules",
    "push_github",
    "import",
    "report",
    "sync",
    "safe_git",
    "nono",
    "next_start_loads",
)
BATCH_SIZE = 6
# Seconds for one test program, and for the build before the first one. Both stay well below the time
# limit of the job, so the log of a program that hangs is shown.
LIMIT = 2400
BUILD_LIMIT = 1800
# How often the runner looks at the file of a running task.
LOOK = 0.2
# CARGO_TERM_COLOR=always puts colour codes into the lines of cargo; they are taken out before a line is read.
COLOUR = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
RUNNING = re.compile(r"^\s+Running (?:unittests )?\S+ \((.+)\)\s*$")
ENDED_TEST = re.compile(r"\btest (\S+) \.\.\. (?:ok|FAILED|ignored)")
RESULT = re.compile(r"^test result: ")
# A test file with this line among its first lines runs alone, as if it were named with --alone. So a
# file that only some checkouts have needs no name in the workflow.
ALONE_MARK = "//! The complete checks run this file alone."
MARK_LINES = 20


def marked_alone(targets: list[tuple[str, str]]) -> list[str]:
    """The names of the targets whose source file says that it runs alone."""
    marked = []
    for name, src_path in targets:
        with open(src_path, encoding="utf-8") as source:
            head = [line.rstrip("\n") for _, line in zip(range(MARK_LINES), source)]
        if ALONE_MARK in head:
            marked.append(name)
    return marked


def metadata_tests() -> list[tuple[str, str]]:
    """Each integration test target with its source file."""
    done = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if done.returncode != 0:
        raise SystemExit(f"cargo metadata failed:\n{done.stderr}")
    data = json.loads(done.stdout)
    return [(t["name"], t["src_path"]) for t in data["packages"][0]["targets"] if "test" in t["kind"]]


def build_plan(
    all_tests: list[str],
    exclude: list[str],
    alone: list[str],
    threads: int = 2,
) -> tuple[list[tuple[str, list[str]]], list[tuple[str, list[str]]], list[str]]:
    all_set = set(all_tests)
    if len(all_set) != len(all_tests):
        raise SystemExit("duplicate test targets in cargo metadata")
    for name in exclude:
        if name not in all_set:
            raise SystemExit(f"excluded test target not found: {name}")
    remaining = [n for n in all_tests if n not in set(exclude)]
    if not remaining:
        raise SystemExit("no test targets left after exclusions")
    rem_set = set(remaining)
    for name in alone:
        if name not in rem_set:
            raise SystemExit(f"alone test target not found: {name}")

    alone_set = set(alone)
    parallel_names = [n for n in remaining if n not in alone_set]
    slow_set = set(SLOW_FIRST)
    slow = [n for n in SLOW_FIRST if n in set(parallel_names)]
    fast = sorted(n for n in parallel_names if n not in slow_set)

    solo_cmds: list[tuple[str, list[str]]] = [
        ("lib", ["cargo", "test", "--locked", "--no-fail-fast", "--lib", "--", "--show-output"]),
        (
            "bins-benches-examples",
            ["cargo", "test", "--locked", "--no-fail-fast", "--bins", "--benches", "--examples", "--", "--show-output"],
        ),
    ]
    for name in alone:
        solo_cmds.append(
            (name, ["cargo", "test", "--locked", "--no-fail-fast", "--test", name, "--", "--show-output"])
        )

    parallel_cmds: list[tuple[str, list[str]]] = []
    for name in slow:
        parallel_cmds.append(
            (
                name,
                [
                    "cargo", "test", "--locked", "--no-fail-fast", "--test", name,
                    "--", f"--test-threads={threads}", "--show-output",
                ],
            )
        )
    for i in range(0, len(fast), BATCH_SIZE):
        chunk = fast[i : i + BATCH_SIZE]
        parallel_cmds.append((",".join(chunk), group_cmd(chunk, threads)))

    covered = list(alone) + slow + fast
    if len(covered) != len(remaining) or set(covered) != rem_set:
        raise SystemExit("internal error: test target coverage mismatch")
    return solo_cmds, parallel_cmds, covered


def plain(line: str) -> str:
    """The line without colour codes."""
    return COLOUR.sub("", line)


class Ran(NamedTuple):
    label: str
    code: int
    took: float
    out: str
    # What the runner says about the programs of the task that did not end with their result.
    notes: list[str]
    # Targets of the task that had not begun when it was ended at a limit. They run in a new task.
    leftover: list[str]
    # What did not run after a limit and does not run again.
    not_run: list[str] = []


def targets_of(cmd: list[str]) -> list[str]:
    """The names after --test, before the words for the test programs."""
    words = cmd[: cmd.index("--")] if "--" in cmd else cmd
    return [words[i + 1] for i, word in enumerate(words[:-1]) if word == "--test"]


def threads_of(cmd: list[str]) -> int:
    """How many tests the programs of cmd run at a time. Without --test-threads, libtest takes
    RUST_TEST_THREADS or the processors that it may use, at most those of this process."""
    for word in cmd:
        if word.startswith("--test-threads="):
            return int(word.split("=", 1)[1])
    if os.environ.get("RUST_TEST_THREADS", "").isdigit():
        return int(os.environ["RUST_TEST_THREADS"])
    return len(os.sched_getaffinity(0))


def begun(program: str, ended: set[str], threads: int) -> str:
    """The tests of `program` that had begun and not ended. libtest starts its tests in the order of
    --list and at most `threads` at a time, so the tests that had begun are the first ones of that list,
    as many as have ended and `threads` more. If `threads` is more than libtest took, the words can name
    a test that still waited, never leave out one that had begun."""
    try:
        listed = subprocess.run([program, "--list"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as err:
        return f"Its tests could not be listed: {err}."
    if listed.returncode != 0:
        return f"Its tests could not be listed (exit code {listed.returncode})."
    names = [line[: -len(": test")] for line in listed.stdout.splitlines() if line.endswith(": test")]
    done = sum(1 for name in names if name in ended)
    running = [name for name in names[: done + threads] if name not in ended]
    return f"Tests that had begun and not ended: {', '.join(running) or 'none'}."


def not_begun(cmd: list[str], programs: list[str]) -> list[str]:
    """The targets of cmd that run again in a new task after a limit: those that had not begun. Only when
    one of the programs that had begun is known as a target of cmd, so the list is always shorter than
    the targets of cmd, and a task that runs again can never be the same one."""
    targets = targets_of(cmd)
    started = {Path(program).name.rsplit("-", 1)[0] for program in programs}
    if not started & set(targets):
        return []
    return [name for name in targets if name not in started]


def exited(proc: subprocess.Popen) -> bool:
    """Whether the task has exited. It stays unreaped, so its number cannot name another group yet."""
    return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def end_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_one(label: str, cmd: list[str], log_path: Path, limit: float = LIMIT,
            build_limit: float = BUILD_LIMIT) -> Ran:
    began = time.monotonic()
    programs: list[str] = []
    at = began
    timed_out = False
    with open(log_path, "wb") as log, open(log_path, "rb") as reading:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)
        rest = b""
        while True:
            gone = exited(proc)
            rest += reading.read()
            *lines, rest = rest.split(b"\n")
            for line in lines:
                if found := RUNNING.match(plain(line.decode("utf-8", "replace"))):
                    programs.append(found[1])
                    at = time.monotonic()
            if gone:
                break
            if time.monotonic() - at > (limit if programs else build_limit):
                timed_out = True
                break
            time.sleep(LOOK)
        # Also what the task has started and left behind ends with it.
        end_group(proc)
        code = proc.wait()
    out = log_path.read_text(encoding="utf-8", errors="replace")
    # Each program with what it wrote up to the next one.
    sections: list[tuple[str, list[str]]] = []
    for line in map(plain, out.splitlines()):
        if found := RUNNING.match(line):
            sections.append((found[1], []))
        elif sections:
            sections[-1][1].append(line)
    notes = []
    for number, (program, lines) in enumerate(sections):
        if any(RESULT.match(line) for line in lines):
            continue
        ended = {found[1] for line in lines for found in ENDED_TEST.finditer(line)}
        if timed_out and number == len(sections) - 1:
            said = f"TIME LIMIT: {program} in {label} ran longer than {limit:g} s and was ended."
        else:
            said = f"ENDED WITHOUT A RESULT: {program} in {label} ended without its test result line."
        notes.append(f"{said} {begun(program, ended, threads_of(cmd))}")
    if timed_out and not sections:
        notes.append(f"TIME LIMIT: {label} was built for longer than {build_limit:g} s and was ended. "
                     "No test program had begun.")
    leftover: list[str] = []
    not_run: list[str] = []
    if timed_out:
        leftover = not_begun(cmd, programs)
        if not leftover:
            started = {Path(program).name.rsplit("-", 1)[0] for program in programs}
            not_run = [name for name in targets_of(cmd) if name not in started]
            if not targets_of(cmd):
                not_run = [f"the programs of {label} after {programs[-1]}" if programs else label]
    # A limit or a program without its result fails the task also when cargo has not said so.
    code = code or int(timed_out or bool(notes))
    return Ran(label, code, time.monotonic() - began, out, notes, leftover, not_run)


def group_cmd(names: list[str], threads: int) -> list[str]:
    cmd = ["cargo", "test", "--locked", "--no-fail-fast"]
    for name in names:
        cmd.extend(["--test", name])
    cmd.extend(["--", f"--test-threads={threads}", "--show-output"])
    return cmd


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run independent Cargo test targets side by side.")
    ap.add_argument("--exclude", nargs="*", default=[], help="Test target names to omit.")
    ap.add_argument("--alone", nargs="*", default=[], help="Test target names to run alone.")
    ap.add_argument("--workers", type=int, default=0, help="Parallel worker count (default: min(4, cpus)).")
    ap.add_argument("--threads", type=int, default=2, help="Per-worker --test-threads value.")
    ap.add_argument("--limit", type=float, default=LIMIT, help="Seconds for one test program.")
    ap.add_argument("--build-limit", type=float, default=BUILD_LIMIT, help="Seconds before the first program.")
    ap.add_argument("--log-dir", help="Folder for the file of each task (default: a new temporary one).")
    ap.add_argument("--only", nargs="*", default=[],
                    help="For a trial: only these integration targets, without lib, bins and the others.")
    args = ap.parse_args(argv)
    if not (args.limit > 0 and args.build_limit > 0):
        ap.error("the limits need a number of seconds above 0")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    targets = metadata_tests()
    all_tests = [name for name, _ in targets]
    marked = [name for name in marked_alone(targets) if name not in args.exclude and name not in args.alone]
    alone = [*args.alone, *marked]
    solo_cmds, parallel_cmds, covered = build_plan(all_tests, args.exclude, alone, threads=args.threads)
    if args.only:
        unknown = [name for name in args.only if name not in covered]
        if unknown:
            raise SystemExit(f"--only names a target that is not there: {', '.join(unknown)}")
        solo_cmds = [(label, cmd) for label, cmd in solo_cmds if label in args.only]
        parallel_cmds = [(",".join(args.only), group_cmd(args.only, args.threads))]
        print(f"A PART ONLY: {', '.join(args.only)}. The library, the programs and "
              f"{len(covered) - len(args.only)} other targets do not run.", flush=True)
        covered = args.only

    workers = args.workers or min(4, max(1, os.cpu_count() or 1))
    workers = max(1, min(workers, len(parallel_cmds) or 1))
    began = time.monotonic()
    failed: list[str] = []
    print_lock = threading.Lock()
    own_dir = args.log_dir is None
    log_dir = Path(tempfile.mkdtemp(prefix="run-cargo-tests-") if own_dir else args.log_dir)
    numbers = iter(range(1, 1_000_000))

    def start(pool: concurrent.futures.Executor, label: str, cmd: list[str]) -> concurrent.futures.Future[Ran]:
        name = f"{next(numbers):03d}-{label.replace(',', '+')}"[:120]
        return pool.submit(run_one, label, cmd, log_dir / f"{name}.log", args.limit, args.build_limit)

    def report(ran: Ran) -> None:
        with print_lock:
            sys.stdout.write(ran.out)
            if ran.out and not ran.out.endswith("\n"):
                sys.stdout.write("\n")
            for note in ran.notes:
                sys.stdout.write(note + "\n")
            if ran.code != 0:
                sys.stdout.write(f"FAILED target group {ran.label} (exit code {ran.code}, {ran.took:.1f}s)\n")
            if ran.leftover:
                sys.stdout.write(f"The targets that had not begun run again in a new task: {', '.join(ran.leftover)}\n")
            if ran.not_run:
                sys.stdout.write(f"DID NOT RUN: {', '.join(ran.not_run)}\n")
            sys.stdout.flush()
        if ran.code != 0:
            failed.append(ran.label)

    def again(ran: Ran, cmd: list[str]) -> tuple[str, list[str]]:
        """The task for the targets that had not begun. It has fewer targets than the one before, so there are
        never more new tasks than targets."""
        if not set(ran.leftover) < set(targets_of(cmd)):
            raise SystemExit(f"internal error: {ran.label} would run again with {ran.leftover}")
        return ",".join(ran.leftover), group_cmd(ran.leftover, args.threads)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            pending = {start(pool, label, cmd): cmd for label, cmd in parallel_cmds}
            while pending:
                done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
                for fut in done:
                    cmd = pending.pop(fut)
                    ran = fut.result()
                    report(ran)
                    if ran.leftover:
                        label, cmd = again(ran, cmd)
                        pending[start(pool, label, cmd)] = cmd
            for label, cmd in solo_cmds:
                while True:
                    ran = start(pool, label, cmd).result()
                    report(ran)
                    if not ran.leftover:
                        break
                    label, cmd = again(ran, cmd)
    finally:
        if own_dir:
            shutil.rmtree(log_dir, ignore_errors=True)

    total_took = time.monotonic() - began
    besides = " (a part only)" if args.only else " plus lib/bins/benches/examples"
    print(
        f"Ran {len(covered)} integration test targets{besides} "
        f"in {total_took:.1f}s ({workers} workers; {len(failed)} failed).",
        flush=True,
    )
    if failed:
        print(f"Failed groups: {', '.join(failed)}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
