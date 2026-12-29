#!/usr/bin/env python3
"""Who is ready to run and gets no turn on a processor? As root, and only in a throwaway machine.

On Linux 6.8 (Ubuntu 24.04) a processor limit on a group that holds other groups can starve a program for seconds: it
wakes while the outer group is held back, and its own group enters the queue with the weight 2 and a clock far ahead.
If the program has the journal of the disk open, every write of the computer waits.

  turns.py --throwaway-machine starved OUT       every 200 ms: programs of the yards that are ready and have no turn
  turns.py --throwaway-machine journal OUT       every 20 ms: what the journal of the disk waits for
  turns.py --throwaway-machine two-processors    the small test without Sandyard

The first two write lines of JSON until they are stopped (SIGTERM or Ctrl-C) or their `--seconds` are over.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import random
import re
import resource
import signal
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import controls  # noqa: E402
import observe  # noqa: E402

GROUPS = Path("/sys/fs/cgroup")
SCHEDULER = Path("/sys/kernel/debug/sched/debug")
FORMS = ("above", "children", "above", "none")
ONE_PROCESSOR = "100000 100000"


def text(path: Path | str) -> str:
    """Empty if the program or the group has ended meanwhile."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def queue_of(dump: str, processor: int, group: str) -> dict[str, str]:
    """What the scheduler has noted for this group on this processor, out of its debug file."""
    for part in re.split(r"\n(?=cfs_rq\[)", dump):
        if part.split("\n", 1)[0] == f"cfs_rq[{processor}]:{group}":
            found = {}
            for name in ("se->load.weight", "se->vruntime", "avg_vruntime", "throttled", "throttle_count"):
                if value := re.search(rf"^\s*\.{re.escape(name)}\s*:\s*(\S+)", part, re.MULTILINE):
                    found[name.removeprefix("se->")] = value[1]
            return found
    return {}


def state(stat: str) -> tuple[str, str, int]:
    """Name, state and processor of a thread. The name may have spaces and brackets in it."""
    fields = stat[stat.rindex(")") + 2:].split()
    return stat[stat.index("(") + 1:stat.rindex(")")], fields[0], int(fields[36])


def disk() -> tuple[Path, str]:
    """The numbers of the disk below /home, and the name of the part that has the file system."""
    device = os.stat("/home").st_dev
    place = Path(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}").resolve()
    return (place.parent if (place / "partition").exists() else place) / "stat", place.name


class Turns:
    """Remembers since when each thread is ready to run without a new turn."""

    def __init__(self) -> None:
        self.since: dict[tuple[str, str], dict] = {}

    def look(self, now: float, ready: dict[tuple[str, str], dict]) -> list[dict]:
        """`ready` has the threads that are ready, by number and count of turns. Gives back those whose waiting is over."""
        over = [{**row, "long": round(now - row["from"], 2)} for key, row in self.since.items() if key not in ready]
        self.since = {key: self.since.get(key, {**row, "from": now}) for key, row in ready.items()}
        return [row for row in over if row["long"] > 0.5]


class Lines:
    """The first and the last line say that it looked from the beginning to the end."""

    def __init__(self, out: Path) -> None:
        self.file = out.open("w", encoding="utf-8", buffering=1)
        self.write({"what": "begin", "at": time.monotonic()})

    def write(self, line: dict) -> None:
        self.file.write(json.dumps(line) + "\n")

    def __enter__(self) -> Lines:
        return self

    def __exit__(self, kind: type | None, *_: object) -> None:
        if kind in (None, KeyboardInterrupt, SystemExit):
            self.write({"what": "end", "at": time.monotonic()})
        self.file.close()


def starved(out: Path, until: float) -> None:
    turns = Turns()
    with Lines(out) as file:
        while time.monotonic() < until:
            begin, ready = time.monotonic(), {}
            for top in GROUPS.glob("user.slice/user-*.slice/user@*.service/sandyard.slice"):
                for threads in top.rglob("cgroup.threads"):
                    for number in text(threads).split():
                        stat, count = text(f"/proc/{number}/stat"), text(f"/proc/{number}/schedstat").split()
                        if not stat or len(count) < 3:
                            continue
                        name, now, processor = state(stat)
                        if now == "R":
                            ready[number, count[2]] = {"thread": number, "name": name, "processor": processor, "group": "/" + str(threads.parent.relative_to(GROUPS))}
            for row in turns.look(time.monotonic(), ready):
                file.write(row)
            for (number, _), row in turns.since.items():
                if "queue" not in row and time.monotonic() - row["from"] > 1:
                    # The place of the program is a group below the one of the yard, or the same.
                    dump, group = text(SCHEDULER), row["group"]
                    row["queue"] = queue_of(dump, row["processor"], group) or queue_of(dump, row["processor"], group.rsplit("/", 1)[0])
                    row["in_the_file_system"] = any(word in text(f"/proc/{number}/stack") for word in ("ext4", "jbd2"))
            time.sleep(max(0.02, 0.2 - (time.monotonic() - begin)))
        for row in turns.look(time.monotonic(), {}):
            file.write({**row, "still": True})


def journal(out: Path, until: float) -> None:
    numbers, part = disk()
    writer = next(p.name for p in Path("/proc").iterdir() if p.name.isdigit() and text(p / "comm").startswith(f"jbd2/{part}"))

    def now_at() -> tuple[int, int]:
        fields = text(numbers).split()
        return int(fields[9]), int(fields[16])  # ms with work in the queue, and ms of flushes, which are not in the first

    where, since, first = "", time.monotonic(), now_at()
    with Lines(out) as file:
        while time.monotonic() < until:
            now, at = time.monotonic(), text(f"/proc/{writer}/wchan")
            if at != where:
                # `jbd2_journal_wait_updates` is a program that still has the journal open. The others are the disk.
                if now - since > 0.25 and where not in ("", "0", "kjournald2"):
                    last = now_at()
                    file.write({"from": round(since, 3), "long": round(now - since, 2), "where": where, "busy_ms": last[0] - first[0], "flush_ms": last[1] - first[1]})
                where, since, first = at, now, now_at()
            time.sleep(0.02)


def nap() -> float:
    """Never the same: 100 ms again and again is the period of the limit, and then every wake-up comes when it begins anew."""
    return random.uniform(0.05, 0.15)


def enter(group: Path, processor: int) -> None:
    (group / "cgroup.procs").write_text(str(os.getpid()))
    os.sched_setaffinity(0, {processor})


def busy(group: Path, processor: int, end: float) -> None:
    enter(group, processor)
    while time.monotonic() < end:
        sum(range(20000))


def sleeper(group: Path, processor: int, end: float, answer: multiprocessing.Queue) -> None:
    enter(group, processor)
    late = []
    while (begin := time.monotonic()) < end:
        wanted = nap()
        time.sleep(wanted)
        late.append(time.monotonic() - begin - wanted)
        sum(range(1000))
    answer.put(late)


def two_processors(seconds: float) -> dict[str, list[float]]:
    """Each pair of processors has a parent group with two children. B is busy on both. A is busy on the first, and on the
    second it has a thread that sleeps. The same limit is on the parent, or on both children, or nowhere."""
    start = multiprocessing.get_context("fork")
    (GROUPS / "cgroup.subtree_control").write_text("+cpu")
    top = GROUPS / "ten-yards-turns"
    top.mkdir()
    late: dict[str, list[float]] = {form: [] for form in FORMS}
    pairs, end = [], time.monotonic() + seconds
    try:
        (top / "cgroup.subtree_control").write_text("+cpu")
        for number in range(os.cpu_count() // 2):
            form, x, y = FORMS[number % len(FORMS)], 2 * number, 2 * number + 1
            parent = top / f"pair-{number}"
            a, b = parent / "a", parent / "b"
            parent.mkdir()
            (parent / "cgroup.subtree_control").write_text("+cpu")
            a.mkdir()
            b.mkdir()
            for group in {"above": (parent,), "children": (a, b), "none": ()}[form]:
                (group / "cpu.max").write_text(ONE_PROCESSOR)
            answer = start.Queue()
            programs = [start.Process(target=busy, args=(b, x, end)), start.Process(target=busy, args=(b, y, end)),
                        start.Process(target=busy, args=(a, x, end)), start.Process(target=sleeper, args=(a, y, end, answer))]
            pairs.append((form, parent, programs, answer))
            for program in programs:
                program.start()
        for form, _, _, answer in pairs:
            late[form] += answer.get(timeout=seconds + 300)
    finally:
        for _, parent, programs, _ in pairs:
            for program in programs:
                if program.pid:
                    program.join(10)
                    program.kill()
                    program.join()
            for group in (parent / "a", parent / "b", parent):
                group.rmdir()
        top.rmdir()
    return late


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--throwaway-machine", action="store_true", help="yes, nobody uses this computer")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("starved", "journal"):
        command = commands.add_parser(name)
        command.add_argument("out", type=Path)
        command.add_argument("--seconds", type=float, default=float("inf"))
    commands.add_parser("two-processors").add_argument("--seconds", type=float, default=90)
    args = parser.parse_args()
    if not args.throwaway_machine:
        parser.error("say --throwaway-machine: this can hold up every write of the computer")
    if reason := controls.why_not_disposable_vm(True, controls.detect_vm()):
        parser.error(reason)
    if os.geteuid():
        parser.error("this needs root")
    if args.command == "two-processors":
        print(f"Linux {os.uname().release}, {os.cpu_count()} processors, {args.seconds:.0f} s")
        for form, late in two_processors(args.seconds).items():
            if late:
                print(f"limit {form}: {len(late)} wake-ups, the latest {max(late):.3f} s late, {sum(one > 1 for one in late)} over 1 s")
        return 0

    def stop(*_: object) -> None:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)  # `sudo` hands on the signal that this program has already got
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    # While memory is short it must go on looking.
    resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    if not observe.stay_in_memory():
        print("this cannot stay in memory", file=sys.stderr)
        return 3
    try:
        {"starved": starved, "journal": journal}[args.command](args.out, time.monotonic() + args.seconds)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
