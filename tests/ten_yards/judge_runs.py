#!/usr/bin/env python3
"""Judges one run of `runs.py`: which yard ended and why, and whether everything else went on.

It stands on `judge.py`, which reads the markers, the numbers of the kernel and the journal. What is
added here is the plan of the run: when a yard was meant to end, how many, and for what.

The cause of an end is worked out from the kernel, the journal of the memory guard and the memory at
that moment. Only then it is compared with what Sandyard says (`memory_cause`, where a version has it).

Verdicts:
  passed    everything was looked at, and everything was as planned
  failed    everything was looked at, and something was not
  invalid   numbers are missing or the computer stood still. This never counts as passed, and the run
            has to be done again
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import judge  # noqa: E402
import observe  # noqa: E402

MIB = 1 << 20
NAMES_MIB = 128
COMPUTER_NEEDS_MIB = 512
# The looks are 50 ms apart, and memory moves on in between.
NEAR_MIB = 150
BEFORE_NS = 1_500_000_000
GUARD_KILLS_NS = 3_000_000_000
STILL_WORKS_MIB = 30
# Sandyard itself has ended these. `memory-guard` is another thing: there systemd-oomd was the one.
BY_THE_WATCH = ("for-other-yards", "for-computer", "before-memory-guard")
MEMORY_CAUSES = ("own-limit", "shared-limit", *BY_THE_WATCH, "memory-guard", "computer")
# The guard acts when everybody below `user@.service` waited more than this for 20 seconds. The watch comes before that:
# after 5 seconds at the earliest, when three yards may have to end one after the other. And it acts only when all yards
# together wait for at least nine tenths of that line.
GUARD_PERCENT, GUARD_BEFORE_NS = 50, 5_000_000_000
YARDS_PERCENT = 45
# Then a yard whose own programs waited for so much of the last second comes first, and after that the one that was
# searched most. The seconds of the watch are not those of the looks here, so near this number nobody knows.
WAITS_PERCENT, WAITS_NEAR = 20, 5
# The watch also ends a yard for the computer when the disk still has much to write: with less than this left without
# the files that are not written yet, while everybody below `user@.service` waited for a fifth of the last second, and
# both for two seconds without a break.
STUCK_MIB, STUCK_PERCENT, STUCK_NS = 1024, 20, 2_000_000_000
# What the number in an order means.
WHY = {0: "for-other-yards", 1: "for-computer", 2: "before-memory-guard", 3: "before-memory-guard"}
# Each yard worked for so much of the time: 90 of 120 minutes. Work is what the program in it says that it holds, if the
# yard really held it, seen from outside. For half of the time it played its curve. In the other half it can hold what a
# planned event asks for. All ten together held at least three quarters of what the curves have on average.
WORKED, PLAYED, LOADED = 0.75, 0.5, 0.75
NOT_HELD_MIB = 100
MARK_MS = 100
# All ten at once for so much of the time. One is away while it starts again.
TOGETHER = 0.85
PAGE_AGE_S = 20
DESKTOP_GAP_S = 15
WATCH_GAP_S = 3
# The markers load from the disk first, and all runs begin and end with quiet seconds. The own watch says whether the
# computer stood still, so a gap of the observer alone does not end the reading.
ALIGN_S = 15
OBSERVER_GAP_S = 60
# A yard that nobody meant to end must go on working.
STANDSTILL_MS = 5000
WEIGHT_SHARE = 0.9
TENTH_SLOWER_MS = 1000
# Whether the marker that waits for the disk decides about a run with yards. It does not, and that was agreed before the
# first run: without root Sandyard can give no yard a share or a limit of the disk, so it promises nothing about it. All
# its numbers are written down. Without yards it decides all the same, because then it says whether the computer is quiet.
DISK_MARKER_DECIDES = False
# What is required of the marker that does not wait: 99 of 100 marks within 200 ms over the whole run, and none later than
# a second. `judge.py` also asks for 99 of 100 in the worst minute. No requirement says that, so with yards it is only
# written down. Without yards it decides.
WORST_MINUTE_DECIDES = False
# So long in ten seconds everybody waited for memory: then the desktop hangs.
HANGS_US = 2_000_000
APPS = ("terminal", "editor", "browser", "pages")
DESKTOP_UNITS = {f"ten-yards-{name}.service" for name in APPS}
# A marker that was held up for longer is written down with what the computer did meanwhile.
STALL_NS = 1_000_000_000


def is_yard(name: str) -> bool:
    return bool(judge.YARD_UNIT_RE.fullmatch(name))


def held(has: int, stat: dict[str, int]) -> int:
    """What the kernel cannot take back, in MiB: without the files, and without the names up to 128 MiB."""
    files = min(stat.get("active_file", 0) + stat.get("inactive_file", 0),
                max(0, stat.get("file", 0) - stat.get("shmem", 0)))
    back = files + min(stat.get("slab_reclaimable", 0), NAMES_MIB * MIB)
    return max(0, has - back) // MIB


def held_and_scanned(yard: Path) -> tuple[int, int]:
    """What a yard holds in MiB, and how many of its pages the kernel has looked through to find some to take back."""
    has = observe._parse_single_int(observe._read_text(yard / "memory.current")) or 0
    stat = observe._parse_kv_ints(observe._read_text(yard / "main/memory.stat"))
    return held(has, stat), stat.get("pgscan", 0)


def scanned(group: Path) -> int:
    return observe._parse_kv_ints(observe._read_text(group / "memory.stat")).get("pgscan", 0)


def read_lines(path: Path) -> list[dict]:
    """A line that was cut off, or a file that is not there, is an error of the evidence."""
    data = path.read_bytes()
    if not data.endswith(b"\n"):
        raise ValueError(f"{path.name} is empty or cut off")
    return [json.loads(line) for line in data.splitlines()]


def longest_gap_ms(marks: list[int], begin: int, end: int) -> float:
    inside = [begin, *[mark for mark in marks if begin < mark < end], end]
    return max(b - a for a, b in zip(inside, inside[1:])) / 1e6


class Evidence:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.plan = json.loads((folder / "plan.json").read_text(encoding="utf-8"))
        # Without yards there is nothing to say, unless a tool failed.
        silent = self.plan["kind"] == "quiet" and (folder / "facts.jsonl").stat().st_size == 0
        self.facts = [] if silent else read_lines(folder / "facts.jsonl")
        self.watch = read_lines(folder / "watch.jsonl")
        self.desktop = read_lines(folder / "desktop.jsonl")
        # `judge.py` says whether the journal is whole. Its long lists of candidates are left out here.
        journal = folder / "journal.jsonl"
        self.journal = [json.loads(line) for line in journal.read_bytes().splitlines()] if journal.exists() else []
        said = [entry for entry in self.journal if entry.get("SYSLOG_IDENTIFIER") == "systemd-oomd"
                and isinstance(entry.get("MESSAGE"), str) and "__MONOTONIC_TIMESTAMP" in entry]
        self.guard = [entry for entry in said if entry["MESSAGE"].startswith("Killed ")]
        # The guard can kill one candidate after the other, and then it names only the last one in `Killed`.
        self.candidates = [(int(entry["__MONOTONIC_TIMESTAMP"]) * 1000, set(entry["MESSAGE"].split()[-1].split("/")))
                           for entry in said if entry["MESSAGE"].strip().startswith("Path: ")]
        # The yards that Sandyard was told to end, and whose supervisor took the order.
        inodes = {look["unit"]: look["ino"] & 0xFFFFFFFF for look in self.seen("lives")}
        taken = {look["yard"] for look in self.seen("order") if look["state"] in (0, 2)}
        self.ordered = {unit for unit, inode in inodes.items() if inode in taken}
        # When that was, when the same order was seen first, and the reason in it.
        words = {unit: next(look for look in self.seen("order") if look["yard"] == inode and look["state"] in (0, 2))
                 for unit, inode in inodes.items() if inode in taken}
        self.order_ns = {unit: word["mono_ns"] for unit, word in words.items()}
        self.given_ns = {unit: next(look["mono_ns"] for look in self.seen("order") if look["yard"] == word["yard"] and look.get("number") == word.get("number"))
                         for unit, word in words.items()}
        self.order_why = {unit: word.get("why") for unit, word in words.items()}
        reasons = {look["yard"]: WHY.get(look["why"]) for look in self.seen("order") if look["state"] in (0, 2) and "why" in look}
        self.order_says = {unit: reasons[inode] for unit, inode in inodes.items() if inode in reasons}

    def all(self, what: str) -> list[dict]:
        return [fact for fact in self.facts if fact["what"] == what]

    def seen(self, what: str) -> list[dict]:
        return [look for look in self.watch if look["what"] == what]


def cause_of(end: dict, evidence: Evidence, line_mib: float) -> str:
    """Why this yard ended, by the numbers of the kernel, the journal and the memory at that moment. Two shortages can
    be there at once. Then the first one counts, or that which Sandyard names, if it was really there."""
    causes = causes_of(end, evidence, line_mib)
    said = next((fact.get("memory_cause") for fact in evidence.all("says") if fact["unit"] == end["unit"]), None)
    return said if said in causes else causes[0]


def causes_of(end: dict, evidence: Evidence, line_mib: float) -> list[str]:
    # The kernel names the group whose limit was reached.
    for event in end["events"]:
        if event["kind"] == "oom-kernel":
            limit = re.search(r"\boom_memcg=([^\s,]+)", event["detail"])
            if limit:
                return ["shared-limit" if limit[1].endswith("/sandyard.slice") else "own-limit"]
            return ["computer"]
    kernel = {"oom-guard": "memory-guard", "oom-own": "own-limit", "oom-shared": "shared-limit", "oom-kernel": "computer"}
    if end["cause"] in kernel:
        return [kernel[end["cause"]]]
    finished = {window["name"] for window in evidence.all("window")
                if window["causes"] == ["clean"] and end["unit"] in window["units"]
                and window["from_ns"] <= end["ended_at_mono_ns"] <= window["to_ns"]}
    if finished and end["cause"] in ("exited-clean", "vanished"):
        return ["clean"]
    if end["cause"] in ("killed-signal", "stopped-by-hand"):
        # If it stood on the list of the guard at that moment, that was it.
        near = any(end["unit"] in names and abs(when - end["ended_at_mono_ns"]) < GUARD_KILLS_NS for when, names in evidence.candidates)
        if end["cause"] == "stopped-by-hand" or near or end["unit"] not in evidence.ordered:
            return ["memory-guard" if near and end["cause"] == "killed-signal" else end["cause"]]
        # Sandyard kills with the same signal, and sometimes systemd sees it before the supervisor has left.
    # Nobody asked it, and the kernel did nothing. Was memory short just before?
    # What counts is the moment at which it lost its memory. On a busy disk the last process of a yard can need
    # another minute to end.
    at = end["ended_at_mono_ns"]
    at = max((look["mono_ns"] for look in evidence.seen("memory") if look["mono_ns"] <= at
              and look["held"].get(end["unit"], 0) >= STILL_WORKS_MIB), default=at)
    # Behind a slow disk it can keep a part of its memory for as long. Then the shortage was there when it was ordered to end.
    at = min(at, evidence.order_ns.get(end["unit"], at))
    before = [look for look in evidence.seen("memory") if at - BEFORE_NS <= look["mono_ns"] <= at + 100_000_000]
    short = []
    if any(sum(look["held"].values()) >= line_mib - NEAR_MIB for look in before):
        short.append("for-other-yards")
    if any(look["available"] < COMPUTER_NEEDS_MIB + NEAR_MIB for look in before) or was_stuck(evidence, at):
        short.append("for-computer")
    waits = [look for look in evidence.seen("memory") if at - GUARD_BEFORE_NS <= look["mono_ns"] <= at]
    if (waits and min(look["guard_sees"] for look in waits) > GUARD_PERCENT
            and max(look["yards_wait"] for look in waits) >= YARDS_PERCENT):
        short.append("before-memory-guard")
    return short or ["clean" if end["cause"] == "exited-clean" else end["cause"]]


def was_stuck(evidence: Evidence, at: int) -> bool:
    """Whether the computer was stuck behind its disk just before this moment."""
    looks = [look for look in evidence.seen("memory") if at - 3 * STUCK_NS <= look["mono_ns"] <= at and "user_us" in look]
    free, stuck = None, 0  # The last look at which it was not stuck, and how many came after it.
    for look in looks:
        earlier = [one for one in looks if one["mono_ns"] <= look["mono_ns"] - 10**9]
        # If the looks were further apart, all of it may have been in the last second.
        waited = earlier and (look["user_us"] - earlier[-1]["user_us"]) / 1e4
        if waited and waited >= STUCK_PERCENT and look["available"] - min(look["dirty"], look["files"]) < STUCK_MIB + NEAR_MIB:
            stuck += 1
        else:
            free, stuck = look["mono_ns"], 0
    # The looks of the watch and these here are not at the same moments.
    return stuck >= 2 and at - free >= STUCK_NS - 200_000_000 and at - looks[-1]["mono_ns"] <= BEFORE_NS


def judge_folder(folder: Path) -> dict:
    """The result of the run in this folder."""
    invalid: list[str] = []
    failed: list[str] = []
    try:
        evidence = Evidence(folder)
    except (OSError, ValueError, KeyError) as error:
        return {"name": folder.name, "verdict": "invalid", "why": [f"evidence: {error}"]}
    plan = evidence.plan
    result: dict = {"name": plan["name"], "kind": plan["kind"], "figures": {}}
    figures = result["figures"]
    if plan.get("trouble"):
        invalid.append(f"the run did not come to its end: {plan['trouble']}")
    for fact in evidence.all("tool-failed"):
        invalid.append(f"a tool failed: {fact['command'][:120]}")
    if "window_s" not in plan:
        return {**result, "verdict": "invalid", "why": invalid or ["the run never began"]}

    quiet = plan["kind"] == "quiet"
    zero = evidence.all("zero")
    if not quiet:
        result["tenth_start"] = tenth_start(evidence)
    if not quiet and not zero:
        return {**result, "verdict": "invalid", "why": [*invalid, "ten yards never worked together"]}
    seconds = zero[0]["seconds"] if zero else 0
    if not quiet and seconds != (planned := plan["seconds"] if "seconds" in plan else plan["rounds"] * plan["round_s"]):
        invalid.append(f"the ten worked together for {seconds} s, and {planned} s were planned")
    share = {"work": TOGETHER, "bursts": 0.6, "slow-disk": 0.5}.get(plan["kind"], 0)
    base = judge.judge_run(
        marks_no_fsync=folder / "marks_no_fsync.tsv", marks_fsync=folder / "marks_fsync.tsv",
        marks_canary=folder / "marks_canary.tsv", kernel_path=folder / "kernel.jsonl",
        journal_path=folder / "journal.jsonl", expect_seconds=plan["window_s"],
        expect_yards=0 if quiet else 10, expect_yards_seconds=None if quiet else seconds * share,
        # A disk that is slow on purpose makes everybody wait who waits for the disk.
        decide="both" if quiet or DISK_MARKER_DECIDES and plan["kind"] != "slow-disk" else "no-fsync",
        window_pass_ratio=judge.DEFAULT_WINDOW_PASS_RATIO if quiet or WORST_MINUTE_DECIDES else 0.0,
        observer_gap_ns=OBSERVER_GAP_S * 10**9, align_ns=ALIGN_S * 10**9)
    if quiet and (evidence.seen("lives") or base["yards_seen"]):
        invalid.append("control: there were yards in the time without yards")
    invalid += [f"{reason['code']}: {reason['detail']}" for reason in base["unknown_reasons"]]
    if base["decide"] == "no-fsync" and plan["kind"] != "slow-disk":
        # It decides nothing, but its numbers must be there.
        invalid += [f"{reason['code']}: {reason['detail']}" for reason in base["marks"]["fsync"]["unknown_reasons"]]
    if base["decide"] == "no-fsync" and base["marks"]["fsync"]["status"] == "late":
        result["disk_marker_late"] = [reason["detail"].split(": ", 1)[-1] for reason in base["marks"]["fsync"]["late_reasons"]]
    waits_only = True
    for reason in base["bad_reasons"]:
        if reason["code"] == "unexpected-yard-ended":
            continue  # The plan decides that below.
        failed.append(f"{reason['code']}: {reason['detail']}")
        waits_only &= "marks_fsync" in reason["detail"]
    for stop in base["outside_stopped"]:
        failed.append(f"outside: {stop.get('unit') or stop.get('name') or stop.get('cgroup') or stop.get('task')} was ended "
                      f"({stop['source']})")

    for key, name in (("no_fsync", "mark"), ("fsync", "mark_with_disk"), ("canary", "mark_canary")):
        stats = (base["marks"].get(key) or {}).get("stats")
        if stats:
            if stats["interval_ms"] != MARK_MS:
                invalid.append(f"{name}: a mark every {stats['interval_ms']:g} ms, and not every {MARK_MS}")
            figures[f"{name}_in_200ms_percent"] = round(stats["within_soft_ratio"] * 100, 3)
            figures[f"{name}_worst_minute_percent"] = round(stats["worst_window"]["within_soft_ratio"] * 100, 3)
            figures[f"{name}_p99_ms"] = round(stats["p99_ms"], 1)
            figures[f"{name}_longest_ms"] = round(stats["max_ms"], 1)
    if memory := evidence.seen("memory"):
        # From the own looks: `judge.py` stops at a gap, and its numbers would only be those before it.
        figures["available_least_mib"] = min(look["available"] for look in memory)
        figures["memory_pressure_full_s"] = round((memory[-1]["full_us"] - memory[0]["full_us"]) / 1e6, 1)

    if not quiet:
        result["stalls"] = stalls(folder, evidence, zero[0]["at_ns"])
        result["turns"] = without_a_turn(folder, zero[0]["at_ns"], plan["window_s"])
    before = len(failed)
    marked = base["marks"]["no_fsync"].get("stats") or {}
    judge_desktop(evidence, plan, zero, (marked.get("start_mono_ns"), marked.get("end_mono_ns")), invalid, failed, figures)
    if not quiet:
        judge_ends(evidence, plan, base, invalid, failed, result)
        if not plan.get("trouble"):
            judge_yards(folder, evidence, plan, seconds, zero[0]["at_ns"], base, invalid, failed, figures)
    if plan["kind"] == "slow-disk":
        judge_slow_disk(evidence, result, invalid)
    waits_only &= len(failed) == before
    # If nobody knows whether the right yard ended, the run has not passed. But what has failed stays failed.
    not_known = result.pop("not_known", [])
    verdict = "invalid" if invalid else "failed" if failed else "invalid" if not_known else "passed"
    if verdict == "failed" and waits_only:
        # The marker that waits for the disk is the only one that was late.
        result["only_the_marks_that_wait_for_the_disk"] = True
    return {**result, "verdict": verdict, "why": [*invalid, *failed, *not_known]}


def stalls(folder: Path, evidence: Evidence, zero_ns: int) -> list[dict]:
    """Each time a marker was held up for more than a second, and what the disk, the yards and the desktop did
    meanwhile. This judges nothing."""
    marks = [[int(line) for line in path.read_text(encoding="ascii").split("\n")[:-1]] for path in sorted(folder.glob("pretend-*.marks"))]
    found = []
    for name in ("no_fsync", "fsync"):
        try:
            lines = (folder / f"marks_{name}.tsv").read_text(encoding="ascii").splitlines()
            rows = [[int(word) for word in line.split("\t")] for line in lines if line[:1].isdigit()]
        except (OSError, ValueError):
            continue  # `judge.py` says what is wrong with it.
        for _, target, wake, _, _, done, wrote in rows:
            for begin, end, what in ((done - wrote, done, "its write"), (target, wake, "its sleep")):
                if end - begin > STALL_NS:
                    found.append({"marker": name, "at_s": round((begin - zero_ns) / 1e9, 1), "took_s": round((end - begin) / 1e9, 1),
                                  "what": what, **meanwhile(evidence, marks, name, begin, end)})
    return sorted(found, key=lambda one: one["at_s"])


def without_a_turn(folder: Path, zero_ns: int, window_s: float) -> dict:
    """What the two watchers of `turns.py` saw. This judges nothing, but it says so if one of them saw nothing at all."""
    try:
        starved, waits = (read_lines(folder / name) for name in ("starved.jsonl", "disk_journal.jsonl"))
        if any(lines[0].get("what") != "begin" or lines[-1].get("what") != "end" or lines[-1]["at"] - lines[0]["at"] < window_s - 5
               for lines in (starved, waits)):
            return {"error": "a watcher did not look until the end"}
        starved, waits = starved[1:-1], waits[1:-1]
        programs = [line["long"] for line in waits if line["where"] == "jbd2_journal_wait_updates"]
        disk = [line["long"] for line in waits if line["where"] != "jbd2_journal_wait_updates"]
        longest = sorted(starved, key=lambda line: -line["long"])[:20]
        return {"over_1s": sum(line["long"] > 1 for line in starved), "over_half_a_second": len(starved),
                "longest_s": max((line["long"] for line in starved), default=0),
                # The thread of the supervisor that looks at the memory has this name.
                "memory_watch_longest_s": max((line["long"] for line in starved if line["name"] == "memory"), default=0),
                "journal_waited_for_a_program_s": max(programs, default=0), "journal_waited_for_the_disk_s": max(disk, default=0),
                "longest": [{"at_s": round(line["from"] - zero_ns / 1e9, 1), **{key: line.get(key) for key in ("long", "name", "group", "processor", "queue", "in_the_file_system")}}
                            for line in longest]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return {"error": f"{type(error).__name__}: {error}"}


def meanwhile(evidence: Evidence, marks: list[list[int]], marker: str, begin: int, end: int) -> dict:
    def span(looks: list[dict]) -> list[dict]:
        """From the last look before to the first one after."""
        first = max((i for i, look in enumerate(looks) if look["mono_ns"] <= begin), default=0)
        last = min((i for i, look in enumerate(looks) if look["mono_ns"] >= end), default=len(looks) - 1)
        return looks[first:last + 1]

    def more(looks: list[dict], key: str) -> float | None:
        return looks[-1][key] - looks[0][key] if len(looks) > 1 and key in looks[0] and key in looks[-1] else None

    disk, memory = span(evidence.seen("disk")), span(evidence.seen("memory"))
    took = (disk[-1]["mono_ns"] - disk[0]["mono_ns"]) / 1e9 if len(disk) > 1 else 0
    rate = lambda key, per: None if not took or (much := more(disk, key)) is None else round(much / per / took, 1)
    places = [look["markers"][marker.replace("_", "-")] for look in disk if marker.replace("_", "-") in look.get("markers", {})]
    # A yard counts if it wrote no mark for more than a second, and most of that was in this time.
    still = sum(any(b - a > STALL_NS and min(b, end) - max(a, begin) > (end - begin) / 2 for a, b in zip(yard, yard[1:])) for yard in marks)
    silent = [max(look["pages"].values()) for look in evidence.desktop if begin <= look["mono_ns"] <= end + 3 * 10**9 and look.get("pages")]
    waited = more(memory, "full_us")
    return {"disk_wrote_mib_s": rate("written_kib", 1024), "disk_read_mib_s": rate("read_kib", 1024), "disk_busy_percent": rate("busy_ms", 10),
            "flushes_s": rate("flushes", 1), "not_written_mib": max((look["dirty"] + look["writeback"] for look in disk if "dirty" in look), default=None),
            "yards_still": still, "page_silent_s": max(silent, default=None),
            # This one never waits for the disk. If it stood still too, it was the whole computer.
            "watch_still_s": round(max((b["mono_ns"] - a["mono_ns"] for a, b in zip(disk, disk[1:])), default=0) / 1e9, 1) if disk else None,
            "all_waited_for_memory_s": None if waited is None else round(waited / 1e6, 1),
            "held_up_at": max(set(places), key=places.count) if places else None}


def waited_in_the_gap(evidence: Evidence, limit: float) -> float | None:
    """The time for which every process waited for memory, in the worst of the long gaps. None if one of them has
    another reason: then the computer itself stood still, and nobody knows what would have been."""
    looks, waits = evidence.seen("memory"), []
    for before, after in zip(looks, looks[1:]):
        gap = (after["mono_ns"] - before["mono_ns"]) / 1e9
        if gap > limit:
            waited = (after["full_us"] - before["full_us"]) / 1e6
            if waited < gap / 2:
                return None
            waits.append(waited)
    return max(waits, default=None)


def tenth_start(evidence: Evidence) -> dict:
    """A limit of the release, and a row of its own: the tenth yard starts at most a second slower than the first. The
    time goes from the command to the first sign of the program in the yard. It does not change the verdict of a run."""
    starts = evidence.all("started")[:10]
    took = [fact["after_ms"] for fact in starts]
    if [fact["yard"] for fact in starts] != [f"pretend-{number}" for number in range(1, 11)]:
        return {"verdict": "invalid", "all_ms": took}
    slower = took[9] - took[0]
    return {"verdict": "pass" if slower <= TENTH_SLOWER_MS else "fail", "first_ms": took[0], "tenth_ms": took[9],
            "slower_ms": slower, "all_ms": took}


def judge_desktop(evidence: Evidence, plan: dict, zero: list[dict], marked: tuple[int | None, int | None],
                  invalid: list[str], failed: list[str], figures: dict) -> None:
    looks = evidence.desktop
    if evidence.watch[-1]["what"] != "end":
        invalid.append("watch: its last line is missing")
    for name, all_looks, limit in (("watch", evidence.seen("memory"), WATCH_GAP_S), ("desktop", looks, DESKTOP_GAP_S)):
        times = [look["mono_ns"] for look in all_looks]
        if len(times) < 2:
            invalid.append(f"{name}: nobody looked")
            continue
        gap = max(b - a for a, b in zip(times, times[1:])) / 1e9
        # `watch` looks at the memory at least once a second, so a gap is a standstill.
        if gap > limit:
            if name == "watch" and (waited := waited_in_the_gap(evidence, limit)):
                # The watch needs no disk and is not swapped out. But the kernel lets everybody wait who asks for memory.
                failed.append(f"watch: everybody stood still for {gap:.1f} s, and waited for memory for {waited:.1f} s of it")
            elif name == "desktop" and not any(why.startswith("watch: ") for why in invalid):
                # The watch went on, so the computer did. But no program could be started, or none answered.
                failed.append(f"desktop: it gave no answer for {gap:.1f} s")
            else:
                invalid.append(f"{name}: nobody looked for {gap:.1f} s")
        if (times[-1] - times[0]) / 1e9 < plan["window_s"] - limit:
            invalid.append(f"{name}: the looks cover only {(times[-1] - times[0]) / 1e9:.0f} of {plan['window_s']:.0f} s")
        # And it must be the same time as that of the marks.
        elif None not in marked and (times[0] > marked[0] + limit * 1e9 or times[-1] < marked[1] - limit * 1e9):
            invalid.append(f"{name}: the looks began {(times[0] - marked[0]) / 1e9:.0f} s after the marks, and ended "
                           f"{(times[-1] - marked[1]) / 1e9:.0f} s after them")
    if not looks:
        return
    shells = set()
    for look in looks:
        units = look.get("units")
        if units is None:
            continue
        if dead := [name for name in APPS if units.get(name) != "active"]:
            failed.append(f"desktop: {', '.join(dead)} did not run")
            break
    # One that ended and began anew between two looks. systemd writes nothing about a unit that only runs.
    for entry in evidence.journal:
        unit, said = entry.get("USER_UNIT"), entry.get("MESSAGE")
        if unit in DESKTOP_UNITS and isinstance(said, str) and re.search(r"Main process exited|Failed with result|Deactivated", said):
            failed.append(f"desktop: {said}")
    for what, words in (("units", "which programs run"), ("shell", "whether the shell runs"), ("guard", "whether the guard runs")):
        # A computer that hangs gives no answer in time. That alone is no end, but it must stay rare.
        if sum(look.get(what) is None for look in looks) > len(looks) * 0.05:
            invalid.append(f"desktop: the computer often did not say {words}")
    for look in looks:
        if look.get("shell") is not None:
            shells.add(tuple(look["shell"]))
    if () in shells or len(shells) > 1:
        failed.append(f"desktop: the shell ended or began anew ({len(shells)} different answers)")
    if any(look.get("guard") not in ("active", None) for look in looks):
        failed.append("guard: the memory guard did not run all the time")
    ages = [age for look in looks for age in (look.get("pages") or {}).values() if age is not None]
    unanswered = sum(sum(age is not None for age in (look.get("pages") or {}).values()) != 5 for look in looks)
    if unanswered > 2:
        failed.append(f"desktop: {unanswered} times the five pages did not answer")
    if ages:
        figures["page_longest_silence_s"] = max(ages)
        if max(ages) > PAGE_AGE_S:
            failed.append(f"desktop: a page of the browser was silent for {max(ages):.0f} s")
    figures["load_highest"] = round(max(look["load"] for look in looks), 1)
    figures["swap_most_mib"] = max((look["swap"] for look in evidence.seen("memory")), default=None)
    figures["not_written_most_mib"] = max((look["dirty"] for look in evidence.seen("memory")), default=None)
    if zero:
        begin, end = zero[0]["at_ns"], zero[0]["at_ns"] + zero[0]["seconds"] * 10**9
        weights = [look["weight"] for look in looks if begin < look["mono_ns"] < end and look["weight"]]
        wanted = str(plan.get("weight") or 20)
        offline = max((look["count"] for look in evidence.seen("offline")), default=0)
        figures["offline_services_most_at_once"] = offline
        right = sum(weight == wanted for weight in weights) / len(weights) if weights else 0
        if plan.get("weight"):
            # This run is a control. Without its two changes it says nothing.
            figures["weight_changed_percent"] = round(right * 100)
            if right < WEIGHT_SHARE:
                invalid.append(f"control: the weight was {wanted} in only {right:.0%} of the looks")
            if offline <= 2:
                invalid.append("control: never more than two offline services at once, so the line was still there")
        elif right < 1:
            failed.append(f"weight: it was {wanted} in only {right:.0%} of the looks")


def guard_at(moment: int, evidence: Evidence, unit: str) -> dict:
    """What the memory guard wrote around this end, and the number by which it decides: how much everybody below
    `user@.service` waited for memory. It acts above 50% for 20 seconds."""
    said = [entry["MESSAGE"][:400] for entry in evidence.guard
            if moment - 5_000_000_000 <= int(entry["__MONOTONIC_TIMESTAMP"]) * 1000 <= moment + 5_000_000_000]
    before = [look for look in evidence.seen("memory") if moment - 20_000_000_000 <= look["mono_ns"] <= moment]
    # Of the same time, how much the yards themselves waited. Only then does Sandyard end one before the guard acts.
    return {"guard_says": said, "guard_saw_most_percent": max((look["guard_sees"] for look in before), default=None),
            "yards_waited_most_percent": max((look.get("yards_wait", 0.0) for look in before), default=None),
            **scanned_before(before, unit)}


def scanned_before(looks: list[dict], unit: str) -> dict:
    """How many pages the kernel looked through in this time, in this yard, in all yards, and in everything outside them.
    A yard ends with `before-memory-guard` only if the number of all yards together is larger than the one outside."""
    mine = [look["scanned"][unit] for look in looks if unit in look.get("scanned", {})]
    yards = [look["slice_scanned"] for look in looks if "slice_scanned" in look]
    outside = [look["user_scanned"] - look["slice_scanned"] for look in looks if "user_scanned" in look]
    return {"pages_scanned_in_it": mine[-1] - mine[0] if mine else None,
            "pages_scanned_in_all_yards": yards[-1] - yards[0] if yards else None,
            "pages_scanned_outside": outside[-1] - outside[0] if outside else None}


def waited_before_the_order(evidence: Evidence, unit: str, names: dict[str, str]) -> dict:
    """How much of the second before its order each yard itself waited for memory, in percent. By this number Sandyard
    decides which yards may end before the guard acts."""
    inode = next((look["ino"] & 0xFFFFFFFF for look in evidence.seen("lives") if look["unit"] == unit), None)
    order = next((look["mono_ns"] for look in evidence.seen("order") if look["yard"] == inode), None)
    looks = [look for look in evidence.seen("memory")
             if order and unit in look.get("yard_us", {}) and look["mono_ns"] <= order + 100_000_000]
    before = [look for look in looks if look["mono_ns"] <= looks[-1]["mono_ns"] - 10**9]
    if not before:
        return {}
    last, first = looks[-1], before[-1]
    share = {name: round((last["yard_us"][name] - was) / (last["mono_ns"] - first["mono_ns"]) * 1e5, 1)
             for name, was in first["yard_us"].items() if name in last["yard_us"]}
    return {"it_waited_percent": share.pop(unit, None),
            "others_waited_percent": {names.get(name, name): much for name, much in sorted(share.items(), key=lambda one: -one[1])}}


def burst(evidence: Evidence, window: dict, yard: str, rows: list[dict]) -> dict:
    """How fast this yard took how much, and which yards ended by whom. Its own word says when it began."""
    begin, unit, asked = None, window["units"][0], f" heard burst {evidence.plan['burst_mib']}"
    try:
        heard = [int(line.split()[0]) for line in (evidence.folder / f"{yard}.did").read_text(encoding="utf-8").splitlines() if line.endswith(asked)]
        begin = next(at for at in heard if window["from_ns"] <= at <= window["to_ns"])
    except (OSError, ValueError, StopIteration):
        pass
    looks = [(look["mono_ns"], look["held"][unit]) for look in evidence.seen("memory")
             if window["from_ns"] - 10**9 <= look["mono_ns"] <= window["to_ns"] and unit in look["held"]]
    speed: dict = {"took_mib": None, "in_s": None, "mib_s": None}
    if begin and looks:
        when, most = max(looks, key=lambda look: look[1])
        had = [held for at, held in looks if at <= begin][-1:] or [looks[0][1]]
        if when > begin:
            seconds = (when - begin) / 1e9
            speed = {"took_mib": most - had[0], "in_s": round(seconds, 2), "mib_s": round((most - had[0]) / seconds)}
    return {"yard": yard, "heard": begin is not None, **speed, "ended": [{"yard": row["yard"], "by": row["cause"], "after_s": row["after_s"]} for row in rows]}


def was_right(evidence: Evidence, unit: str, cause: str, part_mib: float) -> tuple[bool | None, str]:
    """Sandyard ordered this end. Was it the turn of this yard, by the last look before the order was seen and the one
    with it? None if these two cannot decide. A look after the order can show memory that was given back already."""
    given, memory = evidence.given_ns[unit], evidence.seen("memory")
    count = sum(look["mono_ns"] < given for look in memory)
    last = memory[count - 1:count + 1] if count else []
    if not last or unit not in last[0]["held"] or given - last[0]["mono_ns"] > WATCH_GAP_S * 10**9:
        return None, "nobody saw what it held just before its order"
    if len(last) > 1 and last[1]["mono_ns"] > given + 100_000_000:
        last.pop()
    if cause != "before-memory-guard":
        # The one that is farthest above its part ends. It took memory until then, so it held at least what the look before says.
        least, most = last[0]["held"][unit], max(look["held"].get(unit, 0) for look in last)
        others = [[look["held"][name] for look in last if name in look["held"]] for name in {*last[0]["held"], *last[-1]["held"]} - {unit}]
        if most <= part_mib:
            return False, f"it held at most {most} MiB and was within its part of {part_mib} MiB"
        if (other := max((min(has) for has in others), default=0)) > most:
            return False, f"another one held {other} MiB and it {most}"
        other = max((max(has) for has in others), default=0)
        return (True if least > part_mib and least >= other else None), (
            f"it held {least} to {most} MiB at its order, its part is {part_mib} MiB, and another one held up to {other} MiB")
    # Here a yard may be within its part. But it must be the yards for which Linux searched for memory. Of those that waited
    # themselves the one that was searched most ends, and if none waited, the one that was searched most of all. The
    # search is counted from when everybody began to wait too long. Of each number the least and the most is known.
    calm = max((index for index, look in enumerate(memory[:count]) if look["guard_sees"] <= GUARD_PERCENT), default=0)
    if calm == count - 1 or any("user_scanned" not in look for look in (memory[calm], memory[calm + 1], *last)):
        return None, "nobody saw how much Linux had searched until its order"

    def searched(number) -> tuple[int, int]:
        return number(last[0]) - number(memory[calm + 1]), number(last[-1]) - number(memory[calm])

    def searched_in(name: str) -> tuple[int, int]:
        """If it has gone by the last look, it can have at most what was searched in all yards since the look before."""
        gone = last[0]["scanned"][name] + last[-1]["slice_scanned"] - last[0]["slice_scanned"]
        return searched(lambda look: look["scanned"].get(name, gone if look is last[-1] else 0))

    def waited(name: str) -> set[bool]:
        """Whether it waited for long enough, or both if nobody knows."""
        percent = []
        for look in last:
            earlier = [one for one in memory[:count] if one["mono_ns"] <= look["mono_ns"] - 10**9 and name in one["yard_us"]]
            if earlier and name in look["yard_us"]:
                percent.append((look["yard_us"][name] - earlier[-1]["yard_us"][name]) / (look["mono_ns"] - earlier[-1]["mono_ns"]) * 1e5)
        if percent and (min(percent) > WAITS_PERCENT + WAITS_NEAR or max(percent) < WAITS_PERCENT - WAITS_NEAR):
            return {percent[0] > WAITS_PERCENT}
        # With this reason in the order the watch had seen that none waited so much.
        return {False} if evidence.order_why[unit] == 3 else {True, False}

    yards, outside = searched(lambda look: look["slice_scanned"]), searched(lambda look: look["user_scanned"] - look["slice_scanned"])
    if yards[1] <= outside[0]:
        return False, f"Linux searched {yards[1]} pages in the yards and {outside[0]} outside"
    seen = {name: (waited(name), searched_in(name)) for name in last[0]["scanned"]}
    waits, (least, most) = seen.pop(unit)
    if most <= 0:
        return False, "Linux searched no page in it"
    numbers = f"Linux searched {least} to {most} pages in it, waited: {' or '.join(map(str, sorted(waits)))}"
    unsure = yards[0] <= outside[1] or least <= 0
    for name, (its, (low, high)) in seen.items():
        # Whether the other one comes before it, in the case that is best for it and in the worst one. One in which Linux
        # searched nothing is never chosen, however long it waited.
        if low > 0 and (min(its), low) > (max(waits), most):
            return False, f"it was not its turn: {numbers}, and {low} in {name}, waited: {min(its)}"
        if high > 0 and (max(its), high) > (min(waits), least):
            unsure = True
            numbers += f"; {low} to {high} in {name}, waited: {' or '.join(map(str, sorted(its)))}"
    return (None if unsure else True), numbers


def judge_ends(evidence: Evidence, plan: dict, base: dict, invalid: list[str], failed: list[str], result: dict) -> None:
    """Exactly the planned ends, and no other."""
    line = plan["line_mib"]
    said = {fact["unit"]: fact for fact in evidence.all("says")}
    names = {fact["unit"]: fact["yard"] for fact in evidence.all("started")}
    # The observer looks once a second and the watch every 50 ms, so the earlier time is the better one.
    seen = {look["unit"]: look["mono_ns"] for look in evidence.seen("ended")}
    for end in base["ended_yards"]:
        end["ended_at_mono_ns"] = min((at for at in (end["ended_at_mono_ns"], seen.get(end["unit"])) if at is not None), default=None)
    ends = [end for end in base["ended_yards"] if end["ended_at_mono_ns"] is not None]
    if len(ends) != len(base["ended_yards"]):
        invalid.append("ends: of a yard nobody knows when it ended")
    if (by_watch := {look["unit"] for look in evidence.seen("ended")}) != {end["unit"] for end in ends}:
        invalid.append(f"ends: two looks do not agree, {len(by_watch)} and {len(ends)} yards ended")
    windows = evidence.all("window")
    wanted = {"work": {"checkpoint": 1, "outside": 1, "greedy": 1, "end-of-ten": 1},
              "bursts": {"burst": plan.get("rounds"), "end-of-ten": 1},
              "slow-disk": {"slow-disk": 1, "end-of-ten": 1}}[plan["kind"]]
    for name, count in wanted.items():
        there = sum(window["name"] == name for window in windows)
        if there != count:
            invalid.append(f"plan: {name} happened {there} times and not {count}")
    noted = {"work": ("checkpoint", "outside", "end-of-ten"), "bursts": ("end-of-ten",), "slow-disk": ("outside", "writer", "end-of-ten")}[plan["kind"]]
    if missing := [name for name in noted if len(evidence.all(name)) != 1]:
        invalid.append(f"plan: nobody noted what came of {' and '.join(missing)}")
    after = {fact["unit"] for fact in evidence.all("after-its-end")}
    left, table, others = list(ends), [], 0
    unplanned: list[tuple[dict, str, str]] = []
    by = {cause: 0 for cause in MEMORY_CAUSES}
    for end in ends:
        cause = cause_of(end, evidence, line)
        if cause in by:
            by[cause] += 1
    # Who ended them: these are different things, and only the first is meant to happen in these runs.
    result["figures"].update(ends_by_the_watch=by["for-other-yards"] + by["for-computer"],
                             ends_before_the_memory_guard=by["before-memory-guard"], ends_by_the_memory_guard=by["memory-guard"],
                             ends_by_the_kernel=by["shared-limit"] + by["own-limit"] + by["computer"])
    bursts: list[dict] = []
    for window in windows:
        inside = [end for end in left if window["from_ns"] <= end["ended_at_mono_ns"] <= window["to_ns"]]
        if window["name"] == "end-of-ten":
            inside = [end for end in inside if end["unit"] in window["units"]]
            if window["count"] != 10:
                failed.append(f"end-of-ten: only {window['count']} yards were left")
        if len(inside) != window["count"]:
            failed.append(f"{window['name']}: {len(inside)} yards ended and not {window['count']}")
        for end in inside:
            left.remove(end)
            cause = cause_of(end, evidence, line)
            meant = end["unit"] in window["units"]
            words = said.get(end["unit"]) or {}
            row = {"event": window["name"], "yard": names.get(end["unit"], end["unit"]), "meant": meant, "cause": cause,
                   "after_s": round((end["ended_at_mono_ns"] - window["from_ns"]) / 1e9, 2),
                   "says": words.get("memory_cause") or words.get("reason")}
            row.update(guard_at(end["ended_at_mono_ns"], evidence, end["unit"]))
            if cause in ("for-computer", "before-memory-guard"):
                row.update(waited_before_the_order(evidence, end["unit"], names))
            if end["unit"] in evidence.order_ns:
                # From here on the yard gives its memory back. Its last process can need much longer.
                row["ordered_after_s"] = round((evidence.order_ns[end["unit"]] - window["from_ns"]) / 1e9, 2)
            if window["name"] != "end-of-ten" or cause != "clean" or row["guard_says"]:
                table.append(row)
            if window["name"] not in ("checkpoint", "end-of-ten") and end["unit"] not in after:
                invalid.append(f"work: nobody looked at the work of {row['yard']} after {window['name']}")
            right: bool | None = True
            if cause in BY_THE_WATCH and end["unit"] in evidence.order_ns:
                right, numbers = was_right(evidence, end["unit"], cause, plan["part_mib"])
                if right is None:
                    result.setdefault("not_known", []).append(f"{window['name']}: NOT KNOWN whether {row['yard']} was the right one, ended by {cause}: {numbers}")
                elif not right:
                    failed.append(f"{window['name']}: {row['yard']} ended by {cause}, but {numbers}")
            if window.get("any_unit"):
                others += not meant
            elif not meant:
                failed.append(f"{window['name']}: {row['yard']} ended ({cause}), and another one was meant")
            if right is False or not (meant or window.get("any_unit")) and cause in MEMORY_CAUSES:
                unplanned.append((end, row["yard"], cause))
            if cause not in window["causes"]:
                failed.append(f"{window['name']}: {row['yard']} ended by {cause}, expected {' or '.join(window['causes'])}")
            if not plan.get("trouble"):  # Otherwise nobody has asked it.
                judge_words(row["yard"], cause, words, invalid, failed)
            by_order = end["unit"] in evidence.ordered
            if cause in BY_THE_WATCH and (wrote := evidence.order_says.get(end["unit"], cause)) != cause:
                failed.append(f"{window['name']}: {row['yard']} ended by {cause}, but its order says {wrote}")
            if by_order != (cause in BY_THE_WATCH):
                failed.append(f"{window['name']}: {row['yard']} ended by {cause}, but the orders of the yards say "
                              f"{'yes' if by_order else 'no'}")
        if window["name"] == "burst":
            bursts.append(burst(evidence, window, names.get(window["units"][0], "?"), table[len(table) - len(inside):]))
            if not bursts[-1]["heard"]:
                invalid.append(f"burst {len(bursts)}: {bursts[-1]['yard']} never heard that it should take {plan['burst_mib']} MiB")
    for end in left:
        cause = cause_of(end, evidence, line)
        waited = waited_before_the_order(evidence, end["unit"], names) if cause in ("for-computer", "before-memory-guard") else {}
        name = names.get(end["unit"], end["unit"])
        failed.append(f"not planned: {name} ended by {cause} at +{end['ended_at_s']} s")
        table.append({"event": "not planned", "yard": name, "meant": False, "cause": cause, "after_s": end["ended_at_s"],
                      "says": (said.get(end["unit"]) or {}).get("memory_cause") or (said.get(end["unit"]) or {}).get("reason"),
                      **guard_at(end["ended_at_mono_ns"], evidence, end["unit"]), **waited})
        if cause in MEMORY_CAUSES:
            unplanned.append((end, name, cause))
    if unplanned:
        unplanned.sort(key=lambda one: one[0]["ended_at_mono_ns"])
        end, name, cause = unplanned[0]
        before = [look for look in evidence.seen("memory") if look["mono_ns"] < end["ended_at_mono_ns"]]
        result["unplanned_memory_end"] = {"yard": name, "cause": cause, "peak_mib": (end["peak_memory_current"] or 0) // MIB,
                                          "held_by_all_mib": sum(before[-1]["held"].values()) if before else None,
                                          "yards": len(unplanned)}
    result["ends"] = table
    result["guard_killed"] = [entry["MESSAGE"][:400] for entry in evidence.guard]
    if plan["kind"] == "bursts":
        result["bursts"] = bursts
        result["figures"]["bursts"] = sum(window["name"] == "burst" for window in windows)
        result["figures"]["bursts_in_which_another_yard_ended"] = others
        result["figures"]["bursts_ended_by_the_kernel"] = sum(row["cause"] == "shared-limit" for row in table)
    for fact in evidence.all("after-its-end"):
        if not fact["commits"] or not fact["loose"] or not fact["whole"]:
            failed.append(f"work: {fact['yard']} has lost something when it ended ({fact['commits']} commits, "
                          f"file without a commit: {fact['loose']}, all commits whole: {fact['whole']})")
    for fact in evidence.all("outside"):
        if fact["code"] != 0:
            failed.append(f"outside: the program that took the memory was ended, exit code {fact['code']}")
    for fact in evidence.all("writer"):
        if fact["code"] not in (None, 0):  # None: it still wrote when it was no longer needed.
            failed.append(f"outside: the program that wrote was ended, exit code {fact['code']}")
    for fact in evidence.all("checkpoint"):
        result["figures"]["checkpoint_s"] = fact["took_s"]
        if fact["code"] != 0:
            failed.append(f"checkpoint: exit code {fact['code']}: {fact['said']}")
    for fact in evidence.all("end-of-ten"):
        result["figures"]["end_of_ten_s"] = fact["all_s"]
    for fact in evidence.all("launcher-waits"):
        failed.append(f"end-of-ten: the command of {fact['yard']} did not end")


def judge_words(yard: str, cause: str, words: dict, invalid: list[str], failed: list[str]) -> None:
    """What Sandyard says about an end must fit what was seen from outside."""
    if not words or "error" in words:
        invalid.append(f"words: nobody could read what Sandyard says about the end of {yard}: {words.get('error', '')}")
        return
    if words.get("reason") is None:
        # So it is when the supervisor was ended together with its yard. The owner never hears why.
        failed.append(f"words: {yard} ended by {cause}, and Sandyard says no reason")
        return
    if (words["reason"] == "memory-limit-exceeded") != (cause in MEMORY_CAUSES):
        failed.append(f"words: {yard} ended by {cause}, and Sandyard says {words['reason']}")
    elif cause == "clean" and words["reason"] != "command-exited":
        failed.append(f"words: {yard} was to end by itself, and Sandyard says {words['reason']}")
    elif cause in MEMORY_CAUSES and words.get("memory_cause") not in (None, "unknown", cause):
        # Versions before the reasons have none. That a cause cannot be known is an honest answer.
        failed.append(f"words: {yard} ended by {cause}, and Sandyard says {words['memory_cause']}")


def played(folder: Path, yard: str, units: list[str], looks: list[dict], begin: int, end: int) -> tuple[int, int, int]:
    """In how many seconds the program of this yard said what it holds and the yard really held that, in how many of them
    it was its curve, and how often it came to its own end."""
    times = [look["mono_ns"] for look in looks]
    rows = [line.split() for line in (folder / f"{yard}.did").read_text(encoding="utf-8").split("\n")[:-1]]
    works = curve = 0
    for when, kind, *more in rows:
        if kind in ("tape", "level", "grow", "burst") and begin <= (at := int(when)) < end:
            near = looks[bisect.bisect_left(times, at - 1_500_000_000):bisect.bisect_right(times, at + 1_500_000_000)]
            if any(unit in look["held"] and look["held"][unit] + NOT_HELD_MIB >= float(more[0]) for look in near for unit in units):
                works, curve = works + 1, curve + (kind == "tape")
    return works, curve, sum(row[1] == "finished" for row in rows)


def judge_yards(folder: Path, evidence: Evidence, plan: dict, seconds: float, zero_ns: int, base: dict,
                invalid: list[str], failed: list[str], figures: dict) -> None:
    """Each yard has worked, has committed, came to its end when it was asked to, and never stood still."""
    names = {fact["unit"]: fact["yard"] for fact in evidence.all("started")}
    yards = sorted(set(names.values()))
    # From its order or its kill on a yard does nothing more. On a busy disk its last process can need long after that.
    ended = {end["unit"]: min(end["ended_at_mono_ns"], evidence.order_ns.get(end["unit"], end["ended_at_mono_ns"]))
             for end in base["ended_yards"] if end["ended_at_mono_ns"] is not None}
    memory = evidence.seen("memory")
    asked = [unit for window in evidence.all("window") if window["causes"] == ["clean"] for unit in window["units"]]
    end_ns = zero_ns + int(seconds * 1e9)
    spans: dict[str, list[tuple[int, int]]] = {yard: [] for yard in yards}
    for fact in evidence.all("started"):
        spans[fact["yard"]].append((max(fact["mono_ns"], zero_ns), min(ended.get(fact["unit"], end_ns), end_ns)))
    figures["starts_longest_ms"] = max(fact["after_ms"] for fact in evidence.all("started"))
    work = {fact["yard"]: fact for fact in evidence.all("work")}
    if len(yards) != 10:
        invalid.append(f"yards: {len(yards)} and not ten")
    least, longest, plays = 1.0, 0.0, 1.0
    for yard in yards:
        try:
            marks = [int(line) for line in (folder / f"{yard}.marks").read_text(encoding="ascii").split("\n")[:-1]]
        except (OSError, ValueError) as error:
            invalid.append(f"yards: no marks of {yard}: {error}")
            continue
        share = sum(max(0, b - a) for a, b in spans[yard]) / (seconds * 1e9)
        units = [unit for unit, name in names.items() if name == yard]
        try:
            works, curve, finished = played(folder, yard, units, memory, zero_ns, end_ns)
        except (OSError, ValueError) as error:
            invalid.append(f"yards: nobody knows what {yard} did: {error}")
            continue
        if finished != sum(unit in units for unit in asked):
            failed.append(f"yards: {yard} came to its own end {finished} times, and not each time when it was asked to")
        if plan["kind"] == "work":
            share, plays = min(share, works / seconds), min(plays, curve / seconds)
            if curve / seconds < PLAYED:
                failed.append(f"yards: {yard} played its curve for only {curve / seconds:.0%} of the time")
        least = min(least, share)
        if plan["kind"] == "work" and share < WORKED:
            failed.append(f"yards: {yard} worked for only {share:.0%} of the time")
        for begin, end in spans[yard]:
            if end - begin > 10**9:
                gap = longest_gap_ms(marks, begin, end - 200_000_000)
                longest = max(longest, gap)
                if gap > STANDSTILL_MS and plan["kind"] != "slow-disk":
                    failed.append(f"yards: {yard} stood still for {gap / 1000:.1f} s")
        if yard not in work:
            invalid.append(f"yards: nobody looked at the work of {yard}")
        elif not work[yard]["commits"] or not work[yard]["loose"] or not work[yard]["whole"]:
            failed.append(f"work: {yard} has {work[yard]['commits']} commits, file without a commit: {work[yard]['loose']}")
    figures["yard_worked_least_percent"] = round(least * 100)
    figures["yard_longest_standstill_ms"] = round(longest)
    figures["commits_least"] = min((fact["commits"] for fact in work.values()), default=0)
    figures["held_by_all_most_mib"] = max((sum(look["held"].values()) for look in memory), default=None)
    if plan["kind"] == "work":
        figures["yard_played_least_percent"] = round(plays * 100)
        looks = [look for look in memory if zero_ns <= look["mono_ns"] <= end_ns]
        held = sum(sum(a["held"].values()) * (b["mono_ns"] - a["mono_ns"]) for a, b in zip(looks, looks[1:])) / (seconds * 1e9)
        figures["held_by_all_mean_mib"] = round(held)
        planned = next((fact["planned_mean_mib"] for fact in evidence.all("timetable")), None)
        if planned is None or held < LOADED * planned:
            invalid.append(f"yards: all together held {held:.0f} MiB on average, and {planned} were planned")
    figures["slice_most_mib"] = int(base["kernel"]["slice"]["peak_memory_current"]) // MIB if base["kernel"]["slice"] else None


def judge_slow_disk(evidence: Evidence, result: dict, invalid: list[str]) -> None:
    """The question of this run: does the watch end a yard before everything waits for memory?"""
    begin = evidence.all("shortage-begins")
    windows = [window for window in evidence.all("window") if window["name"] == "slow-disk"]
    if not begin or not windows:
        invalid.append("question: the shortage never began or never ended")
        return
    at, until = begin[0]["mono_ns"], windows[0]["to_ns"]
    looks = [look for look in evidence.seen("memory") if at <= look["mono_ns"] <= until]
    if len(looks) < 2:
        invalid.append("question: nobody looked at the memory")
        return
    acted = next((row.get("ordered_after_s", row["after_s"]) for row in result.get("ends", []) if row["event"] == "slow-disk" and row["cause"] in ("for-computer", "before-memory-guard")), None)
    stop = windows[0]["from_ns"] + int(acted * 1e9) if acted is not None else until
    # The markers write to the slow disk, so here they cannot tell a hanging desktop. The time in which every
    # process waited for memory can: from 20% on over ten seconds, everybody notices it.
    hung, first = None, 0
    for look in looks:
        while look["mono_ns"] - looks[first]["mono_ns"] > 10**10:
            first += 1
        if look["full_us"] - looks[first]["full_us"] >= HANGS_US:
            hung = look
            break
    waited = [look["full_us"] for look in looks if look["mono_ns"] <= stop]
    answer: dict = {
        "not_written_mib": begin[0]["dirty_mib"], "available_mib": begin[0]["available_mib"], "watch_acted_after_s": acted,
        "everybody_waited_for_memory_from_s": round((hung["mono_ns"] - at) / 1e9, 1) if hung else None,
        "then_available_mib": hung["available"] if hung else None,
        "waited_before_the_watch_acted_s": round((waited[-1] - waited[0]) / 1e6, 1) if waited else None,
        "available_least_mib": min(look["available"] for look in looks), "swap_most_mib": max(look["swap"] for look in looks),
        "guard_saw_most_percent": max(look["guard_sees"] for look in looks),
        "yards_waited_most_percent": max(look.get("yards_wait", 0.0) for look in looks),
        "guard_ended": [f"{entry['MESSAGE'].split()[1].rsplit('/', 1)[-1]} after {(when - at) / 1e9:.1f} s"
                        for entry in evidence.guard if at <= (when := int(entry["__MONOTONIC_TIMESTAMP"]) * 1000) <= until + 60 * 10**9]}
    if acted is None:
        answer["answer"] = "no: the watch did not act" + (", and everybody waited for memory" if hung else "")
    elif hung and hung["mono_ns"] < stop:
        answer["answer"] = "no: the watch acted, but everybody had waited for memory before that"
    else:
        answer["answer"] = "yes: the watch acted before everybody waited for memory"
    result["question"] = answer


def tenth_words(tenth: dict) -> str:
    return (f"start of the tenth yard: {tenth['verdict'].upper()}, first {tenth.get('first_ms')} ms, tenth {tenth.get('tenth_ms')} ms, "
            f"at most {TENTH_SLOWER_MS} ms slower is allowed (all ten: {', '.join(map(str, tenth['all_ms']))})")


def words(result: dict) -> list[str]:
    lines = [f"{result['verdict'].upper()}"]
    lines += [f"because {why}" for why in result.get("why", [])]
    if result.get("only_the_marks_that_wait_for_the_disk"):
        lines.append("only the marker that waits for the disk was late")
    lines += [f"the marker that waits for the disk was late, which does not decide: {late}" for late in result.get("disk_marker_late", [])]
    if turns := result.get("turns"):
        lines += [f"NOT KNOWN whether a program had no turn: {turns['error']}"] if "error" in turns else [
            f"programs without a turn: {', '.join(f'{name} {value}' for name, value in turns.items() if name != 'longest')}"]
        lines += [f"without a turn at {one['at_s']} s: {json.dumps(one)}" for one in turns.get("longest", [])]
    for row in result.get("ends", []):
        lines.append(f"{row['event']}: {row['yard']} ended by {row['cause']} after {row['after_s']} s"
                     f"{' (order after ' + str(row['ordered_after_s']) + ' s)' if 'ordered_after_s' in row else ''}, "
                     f"{'as meant' if row['meant'] else 'NOT the one that was meant'}; Sandyard says {row.get('says')}")
        if row.get("it_waited_percent") is not None:
            others = ", ".join(f"{name} {much}" for name, much in row["others_waited_percent"].items())
            lines.append(f"  in the second before the order it waited {row['it_waited_percent']}% of the time, the others: {others}")
        if row.get("guard_says") or row["cause"] == "memory-guard":
            lines.append(f"  the guard saw at most {row['guard_saw_most_percent']}% in the 20 s before, and wrote: {' / '.join(row['guard_says'])}")
    for number, one in enumerate(result.get("bursts", []), 1):
        ended = ", ".join(f"{end['yard']} by {end['by']} after {end['after_s']} s" for end in one["ended"]) or "nobody"
        lines.append(f"burst {number}: {one['yard']} took {one['took_mib']} MiB in {one['in_s']} s, {one['mib_s']} MiB/s; ended: {ended}")
    lines += [f"{name} {value}" for name, value in result.get("figures", {}).items()]
    for one in result.get("stalls", []):
        lines.append(f"stall at {one['at_s']} s: {', '.join(f'{name} {value}' for name, value in one.items() if name != 'at_s')}")
    if tenth := result.get("tenth_start"):
        lines.append(tenth_words(tenth))
    lines += [f"question, {name}: {value}" for name, value in result.get("question", {}).items()]
    if end := result.get("unplanned_memory_end"):
        more = f" Together {end['yards']} yards ended so." if end["yards"] > 1 else ""
        lines.append(f"STOP: {end['yard']} ended by {end['cause']} although nobody planned it.{more} It had at most "
                     f"{end['peak_mib']} MiB, all yards held {end['held_by_all_mib']} MiB")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    result = judge_folder(parser.parse_args().folder)
    print("\n".join(words(result)))
    return {"passed": 0, "failed": 1, "invalid": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
