#!/usr/bin/env python3
"""Tests for the timetable of the ten pretend agents, the list of runs, and the judge of a run.

The judge gets a whole run with made-up numbers, which it must pass. Then one thing at a time is
wrong in it, and the judge must say so. Nothing here starts a yard, and nothing takes much memory.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
import unittest.mock
from pathlib import Path

import test_tools as made_up  # noqa: E402  (its folder is on the path when this file is started)
import judge_runs
import pretend
import runs
import tape
import turns

MIB = 1 << 20
S = 10**9
T0 = made_up.T0_MONO
ZERO = 5
WORK = 40
WINDOW = 58
SLICE = "/user.slice/user-1000.slice/user@1000.service/sandyard.slice"


def at(second: float) -> int:
    return T0 + round(second * S)


class World:
    """A run of ten yards, 58 seconds long, in which everything happens as planned.

    `ends` has for each planned end: the event, the yard, the second, the cause, and when it is back.
    """

    def __init__(self, kind: str = "work") -> None:
        self.kind = kind
        self.plan: dict = {"name": "short-01", "kind": kind, "window_s": WINDOW, "seconds": WORK, "line_mib": 7196, "part_mib": 768, "trouble": None}
        if kind == "work":
            self.ends = [("checkpoint", 2, 10.0, "clean", 11.0), ("outside", 5, 20.0, "for-computer", 21.5),
                         ("greedy", 8, 32.0, "for-other-yards", 33.5)]
        elif kind == "bursts":
            del self.plan["seconds"]
            self.plan.update(rounds=3, round_s=WORK / 3, burst_mib=6144)
            self.ends = [("burst", 1, 10.0, "shared-limit", 12.0), ("burst", 2, 20.0, "for-other-yards", 22.0),
                         ("burst", 3, 30.0, "shared-limit", 32.0)]
        else:
            self.ends = [("slow-disk", 3, 25.0, "for-computer", 27.0)]
        # Which yard really ends at a planned moment, when it is another one than the one that was meant.
        self.instead: dict[int, int] = {}
        # Ends that nobody planned: yard, second, cause.
        self.extra: list[tuple[int, float, str]] = []
        self.says: dict[str, dict] = {}
        self.work = {n: {"commits": 3, "loose": True, "whole": True} for n in range(1, 11)}
        self.outside_code = 0
        self.outside_stops: list[dict] = []
        self.watched_dead_from: int | None = None
        self.desktop_change = lambda second, look: look
        self.watch_change = lambda line: line
        self.facts_change = lambda fact: fact
        self.more: list[dict] = []
        # What the program in a yard writes down each second.
        self.did = lambda yard, second: "heard burst 6144" if kind == "bursts" and second == yard * 10 - 1 else "tape 300 20 0"
        self.writer: int | None = None
        self.finishes = lambda yard: True
        # How often Linux searches in a yard for memory and how long it waits, if not as its number says.
        self.most: dict[int, int] = {}
        self.waited: dict[int, int] = {}  # In percent, if that is another number.
        # What a yard holds at most before Sandyard ends it.
        self.victim_mib = 1200
        self.marks: dict[str, dict] = {"no-fsync": {}, "fsync": {}, "canary": {}}
        self.kernel: dict = {}
        self.yard_silent: tuple[int, float, float] | None = None
        self.weight = "20"
        self.starts_ms: dict[int, int] = {}
        self.quiet_ends = False
        self.order_why: dict[str, int] = {}
        # So long before such an end the guard sees that everybody waits. The product needs 5.1 seconds at least.
        self.guard_sees_s = 5.1
        self.yards_wait = 45.0
        # Sandyard ends a yard with a signal, and systemd names the signal and not the exit code.
        self.signal_seen = False
        # The time in which every process waited for memory, up to this second.
        self.full_us = lambda second: second * 10_000
        self.offline = 2
        # The looks at the disk, five in a second.
        self.disk = None
        self.end_of_ten = 10
        # What the two watchers of `turns.py` have written between their first and their last line.
        self.starved: list[dict] = []
        self.waits: list[dict] = []
        self.lost: list[str] = []

    def write(self, folder: Path) -> Path:
        """Works out all files of the evidence from what is above."""
        live: list[list] = []  # yard, unit, from, to, cause
        facts: list[dict] = []
        journal: list[dict] = []
        number = {n: 0 for n in range(1, 11)}

        def start(yard: int, second: float) -> str:
            number[yard] += 1
            unit = f"sandyard-run{yard}x{number[yard]}.service"
            live.append([yard, unit, second, None, None])
            facts.append({"mono_ns": at(second), "what": "started", "yard": f"pretend-{yard}", "unit": unit, "after_ms": self.starts_ms.get(yard, 900)})
            return unit

        def now(yard: int, second: float) -> list:
            return next(row for row in live if row[0] == yard and row[2] <= second and (row[3] is None or row[3] > second))

        def end(yard: int, second: float, cause: str) -> None:
            row = now(yard, second)
            row[3], row[4] = second, cause

        for yard in range(1, 11):
            start(yard, 1 + yard * 0.2)
        facts.append({"mono_ns": at(ZERO), "what": "zero", "at_ns": at(ZERO), "seconds": WORK})
        for index, (event, meant, second, cause, back) in enumerate(self.ends):
            real = self.instead.get(index, meant)
            window = {"mono_ns": at(second + 0.9), "what": "window", "name": event, "units": [now(meant, second - 0.1)[1]], "count": 1,
                      "causes": {"clean": ["clean"], "for-computer": runs.FOR_THE_COMPUTER, "before-memory-guard": runs.FOR_THE_COMPUTER}.get(cause, [cause]),
                      "from_ns": at(second - 1.5), "to_ns": at(back - 0.2)}
            if event == "burst":
                window.update(any_unit=True, causes=["shared-limit", "for-other-yards"])
            facts.append(window)
            if real:
                end(real, second, cause)
                facts.append({"mono_ns": at(back - 0.1), "what": "after-its-end", "yard": f"pretend-{real}",
                              "unit": next(r[1] for r in live if r[0] == real and r[3] == second), "code": 1, **self.work[real]})
                start(real, back)
            if event == "outside":
                facts.append({"mono_ns": at(back), "what": "outside", "code": self.outside_code, "took_mib": "9000"})
            if event == "checkpoint":
                facts.append({"mono_ns": at(back), "what": "checkpoint", "yard": "pretend-2", "code": 0, "took_s": 2.0, "said": ""})
        for yard, second, cause in self.extra:
            end(yard, second, cause)
            facts.append({"mono_ns": at(second + 1), "what": "after-its-end", "yard": f"pretend-{yard}",
                          "unit": next(r[1] for r in live if r[0] == yard and r[3] == second), "code": 1, **self.work[yard]})
        if self.kind == "slow-disk":
            facts.append({"mono_ns": at(23), "what": "shortage-begins", "dirty_mib": 2000, "available_mib": 7000})
            facts.append({"mono_ns": at(27), "what": "outside", "code": self.outside_code, "took_mib": "9000"})
            facts.append({"mono_ns": at(27), "what": "writer", "code": self.writer})
        if self.kind == "work":
            facts.append({"mono_ns": at(0), "what": "timetable", "planned_mean_mib": 3900})
        facts += self.more
        last = [row for row in live if row[3] is None]
        facts.append({"mono_ns": at(ZERO + WORK), "what": "window", "name": "end-of-ten", "units": [row[1] for row in last],
                      "count": len(last), "causes": ["clean"], "from_ns": at(ZERO + WORK), "to_ns": at(WINDOW)})
        for index, row in enumerate(last[: self.end_of_ten]):
            row[3], row[4] = ZERO + WORK + 1 + index * 0.1, "clean"
        facts += [{"mono_ns": at(56), "what": "work", "yard": f"pretend-{n}", **self.work[n]} for n in self.work]
        facts.append({"mono_ns": at(50), "what": "end-of-ten", "yards": len(last), "programs_s": 2.0, "all_s": 4.0})

        watch: list[dict] = [{"mono_ns": at(0), "what": "begin"}, {"mono_ns": at(1), "what": "offline", "count": 0},
                             {"mono_ns": at(46), "what": "offline", "count": self.offline}]
        for index, (yard, unit, begin, stop, cause) in enumerate(live):
            watch.append({"mono_ns": at(begin - 0.5), "what": "lives", "unit": unit, "ino": 5000 + index})
            reason = "memory-limit-exceeded" if cause in judge_runs.MEMORY_CAUSES else "command-exited" if cause == "clean" else "exited"
            says = {"reason": reason, "memory_cause": cause if reason == "memory-limit-exceeded" else None}
            facts.append({"mono_ns": at(56), "what": "says", "unit": unit, **{**says, **self.says.get(cause or "", {})}})
            if stop is None:
                continue
            watch.append({"mono_ns": at(stop), "what": "ended", "unit": unit})
            entry = {"__MONOTONIC_TIMESTAMP": str(at(stop) // 1000), "SYSLOG_IDENTIFIER": "systemd", "USER_UNIT": unit}
            if cause == "clean" and self.quiet_ends:
                pass  # The journal says nothing, and only the observer sees later that the yard is gone.
            elif cause == "clean":
                journal.append({**entry, "MESSAGE": f"{unit}: Main process exited, code=exited, status=0/SUCCESS"})
            elif cause in ("shared-limit", "own-limit", "computer"):
                limit = {"shared-limit": f",oom_memcg={SLICE}", "own-limit": f",oom_memcg={SLICE}/{unit}", "computer": ",global_oom"}[cause]
                journal.append({"__MONOTONIC_TIMESTAMP": str(at(stop) // 1000), "_TRANSPORT": "kernel", "MESSAGE":
                                f"oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=user.slice,mems_allowed=0{limit},"
                                f"task_memcg={SLICE}/{unit}/main,task=python3,pid=77,uid=1000"})
            elif cause == "killed-signal":
                journal.append({**entry, "MESSAGE": f"{unit}: Main process exited, code=killed, status=9/KILL"})
            elif cause == "memory-guard":
                journal.append({"__MONOTONIC_TIMESTAMP": str(at(stop) // 1000), "SYSLOG_IDENTIFIER": "systemd-oomd", "MESSAGE":
                                f"Killed {SLICE}/{unit} due to memory pressure for {SLICE} being 80.00% > 50.00% for > 20s"})
            else:
                how = "code=killed, status=9/KILL" if self.signal_seen else "code=exited, status=1/FAILURE"
                journal.append({**entry, "MESSAGE": f"{unit}: Main process exited, {how}"})
                if cause in judge_runs.BY_THE_WATCH:
                    watch.append({"mono_ns": at(stop - 0.1), "what": "order", "yard": 5000 + index, "state": 2,
                                  "why": self.order_why.get(cause, {"for-other-yards": 0, "for-computer": 1}.get(cause, 2))})
        journal = sorted(journal + self.outside_stops, key=lambda entry: int(entry.get("__MONOTONIC_TIMESTAMP", 1 << 62)))
        shortage = [(second, cause) for _, _, second, cause, _ in self.ends] + [(second, cause) for _, second, cause in self.extra]
        for tick in range(WINDOW * 10):
            second = tick / 10
            alive = [row for row in live if row[2] <= second and (row[3] is None or row[3] > second)]
            near = next((cause for moment, cause in shortage if moment - 0.5 <= second < moment), None)
            each = 690 if near == "for-other-yards" else 400
            rank = {row[1]: self.most.get(row[0], 11 if row[4] == "before-memory-guard" else row[0]) for row in alive}
            ends_soon = {row[1] for row in alive if row[4] in judge_runs.BY_THE_WATCH and row[3] - 6 <= second}
            guard_near = any(c == "before-memory-guard" and m - self.guard_sees_s <= second < m for m, c in shortage)
            watch.append({"mono_ns": at(second), "what": "memory", "available": 500 if near == "for-computer" else 7000, "dirty": 10,
                          "full_us": round(self.full_us(second)), "guard_sees": 60.0 if near == "memory-guard" or guard_near else 1.0, "swap": 0, "slice": 5000,
                          "yard_us": {row[1]: tick * self.waited.get(row[0], rank[row[1]]) * 1000 for row in alive},
                          "held": {row[1]: self.victim_mib if row[1] in ends_soon else each for row in alive},
                          "scanned": {unit: tick * much for unit, much in rank.items()},
                          "slice_scanned": tick * 55, "user_scanned": tick * 58, "yards_wait": self.yards_wait if guard_near else second / 2})
            if self.disk and tick % 2 == 0:
                watch.append({"mono_ns": at(second), "what": "disk", **self.disk(second)})
        watch.append({"mono_ns": at(WINDOW), "what": "end"})

        desktop = []
        for second in range(0, WINDOW + 1, 2):
            look = {"mono_ns": at(second), "units": {name: "active" for name in runs.DESKTOP}, "guard": "active", "shell": ["900"],
                    "pages": {str(n): 2.0 for n in range(1, 6)}, "weight": self.weight, "load": 6.0, "steal": 0}
            desktop.append(self.desktop_change(second, look))
        if self.plan["kind"] == "quiet":
            facts, watch = list(self.more), [line for line in watch if line["what"] not in ("lives", "ended", "order")]
        folder.mkdir()
        files = {"facts.jsonl": [self.facts_change(f) for f in facts], "desktop.jsonl": desktop,
                 **{name: [{"what": "begin", "at": at(0) / S}, *rows, {"what": "end", "at": at(WINDOW) / S}]
                    for name, rows in (("starved.jsonl", self.starved), ("disk_journal.jsonl", self.waits))},
                 "watch.jsonl": [self.watch_change(line) for line in sorted(watch, key=lambda line: line["mono_ns"])]}
        for name, lines in files.items():
            text = "".join(json.dumps(line) + "\n" for line in lines if line is not None)
            (folder / name).write_text(text, encoding="utf-8")
        (folder / "plan.json").write_text(json.dumps(self.plan), encoding="utf-8")
        for yard in range(1, 11):
            marks = [at(tick / 10) for tick in range(10, 570)]
            if self.yard_silent and self.yard_silent[0] == yard:
                marks = [mark for mark in marks if not at(self.yard_silent[1]) < mark < at(self.yard_silent[2])]
            (folder / f"pretend-{yard}.marks").write_text("".join(f"{mark}\n" for mark in marks), encoding="ascii")
            did = []
            for _, _, begin, stop, cause in (row for row in live if row[0] == yard):
                did += [f"{at(second)} {self.did(yard, second)}" for second in range(WINDOW) if begin <= second < (stop or WINDOW)]
                did += [f"{at(stop)} finished"] if cause == "clean" and self.finishes(yard) else []
            (folder / f"pretend-{yard}.did").write_text("".join(f"{line}\n" for line in did), encoding="ascii")
        samples = WINDOW * 2
        yards = {s: {row[1]: made_up._mk_yard(cgroup_ino=5000 + i) for i, row in enumerate(live)
                     if row[2] <= (s + 1) / 2 and (row[3] is None or row[3] > (s + 1) / 2)} for s in range(samples)}
        kernel = dict(samples=samples, yards_per_sample=yards)
        if self.watched_dead_from is not None:
            kernel["watched_per_sample"] = {s: {
                "systemd-oomd": {"kind": "system-unit", "unit": "systemd-oomd.service", "alive": s < self.watched_dead_from}}
                for s in range(samples)}
        since, until = made_up._write_synthetic_kernel(folder / "kernel.jsonl", **{**kernel, **self.kernel})
        made_up._write_synthetic_journal(folder / "journal.jsonl", journal, since_wall_ns=since, until_wall_ns=until)
        for mode, name in (("no-fsync", "no_fsync"), ("fsync", "fsync"), ("canary", "canary")):
            made_up._write_synthetic_marks(folder / f"marks_{name}.tsv", **{
                "mode": mode, "count": WINDOW * 10 - 1, "mlock": "no" if mode == "canary" else "yes", **self.marks[mode]})
        for name in self.lost:
            (folder / name).unlink()
        return folder


class JudgeOfARun(unittest.TestCase):
    def setUp(self) -> None:
        self.top = Path(tempfile.mkdtemp(dir=made_up._test_root()))
        self.addCleanup(shutil.rmtree, self.top)
        self.number = 0

    def judge(self, world: World) -> dict:
        self.number += 1
        return judge_runs.judge_folder(world.write(self.top / f"run-{self.number}"))

    def is_so(self, world: World, verdict: str, *words: str) -> dict:
        result = self.judge(world)
        why = "\n".join(result["why"])
        self.assertEqual(result["verdict"], verdict, why)
        for word in words:
            self.assertIn(word, why)
        return result

    # -- what passes

    def test_runs_as_planned_pass(self) -> None:
        for kind in ("work", "bursts", "slow-disk"):
            with self.subTest(kind):
                result = self.is_so(World(kind), "passed")
                self.assertEqual(result["why"], [])
        work = self.judge(World())
        self.assertEqual([(row["event"], row["yard"], row["cause"], row["meant"]) for row in work["ends"]],
                         [("checkpoint", "pretend-2", "clean", True), ("outside", "pretend-5", "for-computer", True),
                          ("greedy", "pretend-8", "for-other-yards", True)])
        self.assertEqual(work["figures"]["end_of_ten_s"], 4.0)

    def test_the_figures_go_beyond_a_standstill(self) -> None:
        """`judge.py` reads no further than to the first gap. The least memory often comes after it."""
        world = World()
        world.kernel = {"stall_before_sample": (12, 61 * S)}
        result = self.is_so(world, "invalid", "kernel-stalled")
        self.assertEqual(result["figures"]["available_least_mib"], 500)
        self.assertEqual(result["figures"]["memory_pressure_full_s"], round((WINDOW * 10 - 1) / 1000, 1))

    def test_an_older_version_that_names_no_cause_passes(self) -> None:
        world = World()
        for cause in ("for-computer", "for-other-yards"):
            world.says[cause] = {"memory_cause": None}
        self.is_so(world, "passed")
        for cause in ("for-computer", "for-other-yards"):
            world.says[cause] = {"memory_cause": "unknown"}
        self.is_so(world, "passed")

    def test_a_burst_may_end_another_yard_and_it_is_counted(self) -> None:
        world = World("bursts")
        world.instead = {0: 7, 2: 9}
        result = self.is_so(world, "passed")
        self.assertEqual(result["figures"]["bursts_in_which_another_yard_ended"], 2)
        self.assertEqual(result["figures"]["bursts_ended_by_the_kernel"], 2)
        # Beside each burst: how fast it was, and who ended by whom.
        self.assertEqual([[(end["yard"], end["by"]) for end in one["ended"]] for one in result["bursts"]],
                         [[("pretend-7", "shared-limit")], [("pretend-2", "for-other-yards")], [("pretend-9", "shared-limit")]])
        world.instead = {}
        # It heard the same word once before, and held more then. Only what belongs to this burst counts.
        heard = world.did
        world.did = lambda yard, second: f"tape 300 20 0\n{at(second + 0.1)} heard burst 6144" if yard == 2 and second in (5, 19) else heard(yard, second)
        world.watch_change = lambda line: line if line["what"] != "memory" or not at(19) < line["mono_ns"] < at(20) and not at(5) < line["mono_ns"] < at(6) else {
            **line, "held": {unit: (690 + round((line["mono_ns"] - at(19)) / S * 1000) if line["mono_ns"] > at(19) else 5000) if "run2x" in unit else has
                             for unit, has in line["held"].items()}}
        world.victim_mib = 690
        result = self.is_so(world, "passed")
        self.assertEqual({key: result["bursts"][1][key] for key in ("took_mib", "in_s", "mib_s")}, {"took_mib": 800, "in_s": 0.8, "mib_s": 1000})
        self.assertIn("burst 2: pretend-2 took 800 MiB in 0.8 s, 1000 MiB/s; ended: pretend-2 by for-other-yards after", "\n".join(judge_runs.words(result)))
        world.watch_change, world.victim_mib = (lambda line: line), 1300
        self.assertEqual(self.is_so(world, "passed")["bursts"][1]["mib_s"], None, "it took nothing after it had heard the word")
        for said in ("tape 300 20 0", "heard burst 3072", "heard burst 61440"):
            with self.subTest(said):
                world.did = lambda yard, second, said=said: said if (yard, second) == (2, 19) else heard(yard, second)
                self.is_so(world, "invalid", "burst 2: pretend-2 never heard that it should take 6144 MiB")

    # -- which yard ended, and why

    def test_an_end_that_nobody_planned(self) -> None:
        for cause, stops in (("for-other-yards", True), ("shared-limit", True), ("own-limit", True), ("computer", True),
                             ("memory-guard", True), ("before-memory-guard", True), ("exited-nonzero", False), ("clean", False)):
            with self.subTest(cause):
                world = World()
                world.extra = [(4, 40.0, cause)]
                result = self.is_so(world, "failed", f"not planned: pretend-4 ended by {cause}")
                self.assertEqual("unplanned_memory_end" in result, stops)

    def test_the_guard_kills_a_whole_list_and_names_only_the_last(self) -> None:
        """So it was on a real computer: ten yards, the browser and the shell, and one line with `Killed`."""
        def oomd(second: float, text: str) -> dict:
            return {"__MONOTONIC_TIMESTAMP": str(at(second) // 1000), "SYSLOG_IDENTIFIER": "systemd-oomd", "MESSAGE": text}

        for listed, when, cause in (("run4x1", 40.0, "memory-guard"), ("run5x1", 40.0, "killed-signal"), ("run4x1", 30.0, "killed-signal")):
            with self.subTest(f"{listed} at {when}"):
                world = World()
                world.extra = [(4, 40.0, "killed-signal")]
                world.outside_stops = [oomd(when, f"\tPath: {SLICE}/sandyard-{listed}.service/main"),
                                       oomd(when, "Killed /user.slice/user-1000.slice/user@1000.service/app.slice/x.scope due to memory pressure")]
                result = self.is_so(world, "failed", f"not planned: pretend-4 ended by {cause}")
                self.assertEqual(result["figures"]["ends_by_the_memory_guard"], int(cause == "memory-guard"))
                self.assertEqual("unplanned_memory_end" in result, cause == "memory-guard")

    def test_a_signal_after_an_order_came_from_sandyard(self) -> None:
        """So it was on a slow disk: order taken, yard killed, and systemd wrote `code=killed`."""
        for kind in ("work", "slow-disk"):
            with self.subTest(kind):
                world = World(kind)
                world.signal_seen = True
                self.is_so(world, "passed")
        world = World()
        world.signal_seen = True
        world.watch_change = lambda line: None if line["what"] == "order" else line
        self.is_so(world, "failed", "ended by killed-signal, expected")

    def test_the_observer_sees_an_end_later_than_the_watch(self) -> None:
        world = World()
        world.quiet_ends = True
        world.ends[0] = ("checkpoint", 2, 10.1, "clean", 11.0)
        # The run goes on as soon as the watch has seen the end.
        world.facts_change = lambda f: {**f, "to_ns": at(10.15)} if f.get("name") == "checkpoint" else f
        self.is_so(world, "passed")

    def test_the_start_of_the_tenth_yard_is_a_row_of_its_own(self) -> None:
        for tenth, verdict in ((900, "pass"), (1900, "pass"), (1901, "fail"), (300, "pass")):
            with self.subTest(tenth):
                world = World()
                world.starts_ms = {10: tenth, 5: 9000}
                result = self.is_so(world, "passed")
                self.assertEqual((result["tenth_start"]["verdict"], result["tenth_start"]["slower_ms"]), (verdict, tenth - 900))
                self.assertIn(f"start of the tenth yard: {verdict.upper()}, first 900 ms, tenth {tenth} ms", "\n".join(judge_runs.words(result)))
        world = World()
        world.facts_change = lambda f: None if f["what"] == "started" and f["yard"] == "pretend-7" else f
        self.assertEqual(self.judge(world)["tenth_start"]["verdict"], "invalid")

    def test_an_end_before_the_guard_is_a_kind_of_its_own(self) -> None:
        for kind, index in (("work", 1), ("slow-disk", 0)):
            with self.subTest(kind):
                world = World(kind)
                event, yard, second, _, back = world.ends[index]
                world.ends[index] = (event, yard, second, "before-memory-guard", back)
                result = self.is_so(world, "passed")
                row = next(row for row in result["ends"] if row["event"] == event)
                self.assertEqual((row["cause"], row["says"]), ("before-memory-guard", "before-memory-guard"))
                # In the made-up run it is one page for each yard number every 100 ms, and three outside.
                looks = int(min(second, 20) * 10)
                self.assertAlmostEqual(row["pages_scanned_outside"], 3 * looks, delta=3)
                self.assertAlmostEqual(row["pages_scanned_in_it"], 11 * 10 * min(20, second - (1 + yard * 0.2)), delta=22)
                self.assertAlmostEqual(row["pages_scanned_in_all_yards"], 55 * looks, delta=55)
                self.assertEqual(row["yards_waited_most_percent"], 45.0)
                # And each yard waited one percent of the time for each yard number, and this one the most.
                self.assertEqual(row["it_waited_percent"], 11)
                self.assertEqual(list(row["others_waited_percent"].items()),
                                 [(f"pretend-{n}", n) for n in range(10, 0, -1) if n != yard])
                self.assertIn("it waited 11.0% of the time, the others: pretend-10 10.0", "\n".join(judge_runs.words(result)))
                self.assertEqual((result["figures"]["ends_before_the_memory_guard"], result["figures"]["ends_by_the_memory_guard"]), (1, 0))
        # Its name alone is not enough: nobody had waited for so long, or not the yards.
        for change in ({"guard_sees_s": 4.7}, {"yards_wait": 44.0}):
            with self.subTest(change):
                vars(world).update({"guard_sees_s": 5.1, "yards_wait": 45.0, **change})
                self.is_so(world, "failed", "ended by exited-nonzero")
        vars(world).update({"guard_sees_s": 5.1, "yards_wait": 45.0})
        real = world.watch_change
        world.watch_change = lambda line: {**line, "guard_sees": 10.0} if line["what"] == "memory" else real(line)
        self.is_so(world, "failed", "ended by exited-nonzero")
        # Both were there at once. Then the word of Sandyard decides which it was, and any other word is wrong.
        world = World()
        world.watch_change = lambda line: {**line, "guard_sees": 60.0, "yards_wait": 60.0} if line["what"] == "memory" else line
        world.most = {5: 11}
        for says, verdict in (("for-computer", "passed"), ("before-memory-guard", "passed"), ("own-limit", "failed")):
            with self.subTest(says):
                world.says["for-computer"] = {"memory_cause": says}
                world.order_why["for-computer"] = {"before-memory-guard": 2}.get(says, 1)
                self.is_so(world, verdict)
        # The order itself has a reason too, and `sandyard log` must say the same.
        world.says["for-computer"], world.order_why["for-computer"] = {"memory_cause": "for-computer"}, 2
        self.is_so(world, "failed", "ended by for-computer, but its order says before-memory-guard")

    def test_a_yard_that_ended_because_the_disk_had_much_to_write(self) -> None:
        def world(waits: float = 25, dirty: int = 3000, files: int = 5000, since: float = 21.5, until: float = 25.0) -> World:
            made = World("slow-disk")

            def stuck(line: dict) -> dict:
                if line["what"] != "memory":
                    return line
                second = (line["mono_ns"] - at(0)) / S
                there = min(max(second, since), until) - since
                return {**line, "available": 4000, "dirty": dirty if since <= second <= until else 10, "files": files,
                        "user_us": round(there * waits * 10_000)}

            made.watch_change = stuck
            return made

        self.assertEqual(self.is_so(world(), "passed")["ends"][0]["cause"], "for-computer")
        # The programs did not wait enough, the disk had less to write, what is not written are pages for the swap,
        # it was not for two seconds, and it was over long before.
        for change in ({"waits": 18}, {"dirty": 2800}, {"files": 2800}, {"since": 22.6}, {"since": 18.0, "until": 23.0}):
            with self.subTest(change):
                self.is_so(world(**change), "failed", "ended by exited-nonzero")

    def test_a_yard_that_kept_a_part_of_its_memory_long_after_the_order(self) -> None:
        world = World()

        def later(line: dict) -> dict:
            second = (line["mono_ns"] - at(0)) / S
            if line["what"] == "memory" and 16 <= second < 20:  # It ends at 20.0, and nothing is short any more.
                return {**line, "available": 500 if second < 17 else 7000}
            if line["what"] == "order" and line["why"] == 1:
                return {**line, "mono_ns": at(ordered)}
            return line

        world.watch_change = later
        for ordered, verdict in ((17.0, "passed"), (19.0, "failed")):
            with self.subTest(ordered):
                self.is_so(world, verdict)

    def test_a_stall_is_written_down_with_what_the_computer_did(self) -> None:
        world = World()
        world.marks["no-fsync"] = {"write_durations_ns": {300: 2_500_000_000}}
        world.yard_silent = (4, 30.0, 32.4)
        stall = lambda: [one for one in self.judge(world)["stalls"]]
        (one,) = stall()
        self.assertEqual((one["marker"], one["took_s"], one["what"], one["yards_still"], one["page_silent_s"]), ("no_fsync", 2.5, "its write", 1, 2.0))
        # Evidence from before these looks says so.
        self.assertEqual((one["disk_wrote_mib_s"], one["held_up_at"], one["watch_still_s"]), (None, None, None))
        world.disk = lambda second: {"written_kib": round(second * 40 * 1024), "read_kib": 0, "busy_ms": round(second * 500), "flushes": round(second * 4),
                                     "dirty": 300, "writeback": 100, "markers": {"no-fsync": "a_place"} if 30 < second < 32 else {"fsync": "another"}}
        (one,) = stall()
        self.assertEqual((one["disk_wrote_mib_s"], one["disk_busy_percent"], round(one["flushes_s"]), one["not_written_mib"]), (40.0, 50.0, 4, 400))
        self.assertEqual((one["held_up_at"], one["watch_still_s"], one["disk_read_mib_s"]), ("a_place", 0.2, 0.0))
        self.assertIn("held_up_at a_place", "\n".join(judge_runs.words(self.judge(world))))
        # Just below a second is none.
        world.marks["no-fsync"] = {"write_durations_ns": {300: 990_000_000}}
        self.assertEqual(stall(), [])

    def test_a_yard_that_needed_seconds_to_end(self) -> None:
        """On a busy disk its last process ended seconds after it had lost its memory, when nothing was short any more."""
        world = World()
        real = world.watch_change
        def earlier(line: dict) -> dict:
            second = (line["mono_ns"] - at(0)) / S
            if line["what"] == "memory" and 25 <= second < 32:
                return {**line, "held": {unit: 0 if unit.startswith("sandyard-run8x") else 400 for unit in line["held"]}}
            if line["what"] == "memory" and 24.5 <= second < 25:
                return {**line, "held": {unit: 1200 if unit.startswith("sandyard-run8x") else 690 for unit in line["held"]}}
            if line["what"] == "order" and line["why"] == 0:
                return {**line, "mono_ns": at(25)}
            return real(line)
        world.watch_change = earlier
        self.is_so(world, "passed")

    def test_sandyard_ends_only_the_greediest_and_never_one_within_its_part(self) -> None:
        def holds(world: World, **mib: int) -> World:
            """These yards hold so much, whatever else happens."""
            world.watch_change = lambda line: line if line["what"] != "memory" else {
                **line, "held": {unit: next((much for yard, much in mib.items() if f"-{yard}x" in unit), has) for unit, has in line["held"].items()}}
            return world

        self.is_so(holds(World(), run8=1200, run3=1100), "passed")
        for its, words in ((400, "it held at most 400 MiB and was within its part of 768 MiB"), (900, "another one held 1300 MiB and it 900")):
            with self.subTest(its):
                self.is_so(holds(World(), run8=its, run3=1300), "failed", f"greedy: pretend-8 ended by for-other-yards, but {words}")
        # The planted one ends for the computer too, and only when it is above its part.
        self.is_so(holds(World(), run5=700), "failed", "outside: pretend-5 ended by for-computer, but it held at most 700")

        # What counts is the last look before the order (31.8 s) and the one with it (31.9 s), not what was before and after.
        def then(greedy: dict[float, int], other: dict[float, int]) -> World:
            world = World()
            def change(line: dict) -> dict:
                if line["what"] != "memory":
                    return line
                its = [next((much for since, much in reversed(steps.items()) if line["mono_ns"] >= at(since)), None) for steps in (greedy, other)]
                return {**line, "held": {unit: (its[0] if "run8x1" in unit else its[1] if "run7x1" in unit else None) or has for unit, has in line["held"].items()}}
            world.watch_change = change
            return world

        self.is_so(then({26: 1200, 30.7: 400}, {30.7: 1300}), "failed", "but it held at most 400 MiB")
        self.is_so(then({26: 1200, 30.7: 900}, {30.7: 1300}), "failed", "but another one held 1300 MiB and it 900")
        self.is_so(then({26: 1250}, {30.4: 1300, 30.7: 600}), "passed")
        self.is_so(then({26: 1250, 31.9: 5}, {}), "passed")  # It has given its memory back already.
        not_known = "greedy: NOT KNOWN whether pretend-8 was the right one, ended by for-other-yards: "
        self.is_so(then({26: 700, 31.9: 1200}, {}), "invalid", not_known + "it held 700 to 1200 MiB at its order, its part is 768 MiB, and another one held up to 690")
        self.is_so(then({26: 1200}, {30.7: 1100, 31.9: 1300}), "invalid", not_known + "it held 1200 to 1200 MiB")
        # An earlier order for the same yard, which was taken back, says nothing about this one. Nor does a look long after it.
        world = then({26: 1200, 30.7: 400}, {30.7: 1300})
        change = world.watch_change
        world.watch_change = lambda line: change(line) if line["what"] != "offline" else {
            "mono_ns": at(28), "what": "order", "yard": 5007, "number": 1, "state": 1, "why": 0}
        self.is_so(world, "failed", "but it held at most 400 MiB")
        late = then({26: 1200}, {32.15: 5000})
        change_late = late.watch_change
        late.watch_change = lambda line: None if line["what"] == "memory" and at(31.85) < line["mono_ns"] < at(32.15) else change_late(line)
        self.is_so(late, "passed")
        world = then({26: 1200}, {30.7: 1100, 31.9: 1300})
        world.outside_code = -9
        self.is_so(world, "failed", "exit code -9", not_known)  # What has failed stays failed.
        world = World()
        world.watch_change = lambda line: {**line, "held": {unit: has for unit, has in line["held"].items() if "run8" not in unit}} if (
            line["what"] == "memory" and at(31.5) < line["mono_ns"] < at(31.95)) else line
        self.is_so(world, "invalid", not_known + "nobody saw what it held just before its order")
        # In a burst the kernel may take any yard. Sandyard may not, and then the building stops.
        world = holds(World("bursts"), run7=690, run2=3000)
        world.instead = {1: 7}
        self.assertEqual(self.is_so(world, "failed", "burst: pretend-7 ended by for-other-yards, but it held")["unplanned_memory_end"]["yard"], "pretend-7")

    def test_an_end_before_the_guard_needs_yards_that_wait_for_memory(self) -> None:
        def world() -> World:
            made = World()
            made.ends[1] = ("outside", 5, 20.0, "before-memory-guard", 21.5)
            return made

        # Sandyard has two reasons for this one: some yard waited for long, or none did.
        for why in (2, 3):
            last = world()
            last.order_why["before-memory-guard"] = why
            self.is_so(last, "passed")
        # Linux searched for memory in the programs outside.
        outside = world()
        outside.watch_change = lambda line: {**line, "user_scanned": line["slice_scanned"] * 9} if line["what"] == "memory" else line
        self.is_so(outside, "failed", "pretend-5 ended by before-memory-guard, but Linux searched")
        # Of those that waited for a fifth of the time the one that was searched most ends, then the others. So it does not
        # matter who waited more. Near that number, and where the numbers of the search are close, nobody knows.
        for why, its, other, much, verdict in ((2, 30, 27, 20, "failed"), (2, 30, 27, 5, "passed"), (2, 30, 5, 20, "passed"), (2, 5, 30, 5, "failed"),
                                               (2, 21, 20, 20, "invalid"), (2, 21, 20, 5, "invalid"), (2, 21, 5, 5, "passed"), (2, 30, 27, 11, "invalid"), (2, 14, 5, 20, "failed"), (2, 17, 5, 20, "invalid"),
                                               (3, 18, 5, 20, "failed"), (3, 18, 19, 5, "passed")):
            with self.subTest(why=why, its=its, other=other, much=much):
                two = world()
                two.order_why["before-memory-guard"], two.waited, two.most = why, {**{n: 1 for n in range(1, 11)}, 5: its, 8: other}, {8: much}
                self.is_so(two, verdict, *{"failed": ["but it was not its turn"], "invalid": ["NOT KNOWN whether pretend-5"], "passed": []}[verdict])
        nothing = world()
        nothing.most = {5: 0}
        self.is_so(nothing, "failed", "Linux searched no page in it")
        # A yard in which Linux searched nothing cannot be chosen, however long it waited.
        for much, verdict in ((0, "passed"), (5, "failed")):
            with self.subTest(searched_in_the_one_that_waits=much):
                waits = world()
                waits.order_why["before-memory-guard"], waits.waited, waits.most = 3, {**{n: 1 for n in range(1, 11)}, 5: 5, 8: 32}, {8: much}
                self.is_so(waits, verdict, *(["but it was not its turn"] if much else []))

        def gone(most: dict[int, int], jump: int = 0) -> World:
            """The yard has gone already when its order is seen. `jump`: so much more was searched in all yards by then."""
            made = world()
            made.guard_sees_s, made.waited, made.most = 6.1, {**{n: 1 for n in range(1, 11)}, 5: 30, 8: 30}, most
            made.watch_change = lambda line: {**line, "mono_ns": at(20)} if line["what"] == "order" and line["yard"] == 5004 else {
                **line, "slice_scanned": line["slice_scanned"] + jump, "user_scanned": line["user_scanned"] + jump} if (
                line["what"] == "memory" and line["mono_ns"] >= at(20)) else line
            return made

        self.is_so(gone({}), "passed")
        self.is_so(gone({8: 20}), "failed", "but it was not its turn")
        self.is_so(gone({8: 20}, jump=5000), "invalid", "NOT KNOWN whether pretend-5")
        self.is_so(gone({n: 0 for n in range(1, 11)}), "invalid", "NOT KNOWN whether pretend-5")
        close = world()
        close.watch_change = lambda line: {**line, "user_scanned": line["slice_scanned"] * 2 - 20} if line["what"] == "memory" else line
        self.is_so(close, "invalid", "NOT KNOWN whether pretend-5")

    def test_another_yard_than_the_planned_one(self) -> None:
        world = World()
        world.instead = {2: 3}
        result = self.is_so(world, "failed", "greedy: pretend-3 ended (for-other-yards), and another one was meant")
        # Also inside a window it is an end for memory that nobody planned, and then the building stops.
        self.assertEqual((result["unplanned_memory_end"]["yard"], result["unplanned_memory_end"]["yards"]), ("pretend-3", 1))
        world.extra = [(6, 32.4, "for-other-yards")]
        self.assertIn("STOP: pretend-3 ended by for-other-yards although nobody planned it. Together 2 yards", "\n".join(judge_runs.words(self.judge(world))))
        # In a burst it may be another one, and in a run as planned nobody stops anything.
        world = World("bursts")
        world.instead = {0: 7}
        self.assertNotIn("unplanned_memory_end", self.judge(world))
        self.assertNotIn("unplanned_memory_end", self.judge(World()))

    def test_two_yards_for_one_shortage(self) -> None:
        for kind, second, event in (("work", 32.3, "greedy"), ("bursts", 10.5, "burst"), ("slow-disk", 25.3, "slow-disk")):
            with self.subTest(kind):
                world = World(kind)
                world.extra = [(6, second, "for-other-yards")]
                self.is_so(world, "failed", f"{event}: 2 yards ended and not 1")

    def test_nobody_ended_where_one_had_to(self) -> None:
        for kind in ("work", "bursts", "slow-disk"):
            with self.subTest(kind):
                world = World(kind)
                world.instead = {len(world.ends) - 1: 0}
                self.is_so(world, "failed", f"{world.ends[-1][0]}: 0 yards ended and not 1")

    def test_the_wrong_cause(self) -> None:
        for wrong in ("shared-limit", "own-limit", "memory-guard", "before-memory-guard", "exited-nonzero"):
            with self.subTest(wrong):
                world = World()
                world.ends[2] = ("greedy", 8, 32.0, wrong, 33.5)
                world.facts_change = lambda f: {**f, "causes": ["for-other-yards"]} if f.get("name") == "greedy" else f
                self.is_so(world, "failed", f"greedy: pretend-8 ended by {wrong}, expected for-other-yards")

    def test_sandyard_says_something_else(self) -> None:
        world = World()
        world.says["for-other-yards"] = {"memory_cause": "own-limit"}
        self.is_so(world, "failed", "pretend-8 ended by for-other-yards, and Sandyard says own-limit")
        world.says["for-other-yards"] = {"reason": "exited", "memory_cause": None}
        self.is_so(world, "failed", "pretend-8 ended by for-other-yards, and Sandyard says exited")
        world.says["for-other-yards"] = {"reason": None, "error": "refused"}
        self.is_so(world, "invalid", "what Sandyard says about the end of pretend-8: refused")
        world.says["for-other-yards"] = {"reason": None}
        self.is_so(world, "failed", "pretend-8 ended by for-other-yards, and Sandyard says no reason")

    def test_the_ends_by_the_guard_are_counted_apart(self) -> None:
        world = World()
        world.extra = [(4, 40.0, "memory-guard")]
        world.says["memory-guard"] = {"reason": None, "memory_cause": None}
        result = self.is_so(world, "failed", "not planned: pretend-4 ended by memory-guard")
        figures = result["figures"]
        self.assertEqual((figures["ends_by_the_watch"], figures["ends_by_the_memory_guard"], figures["ends_by_the_kernel"]), (2, 1, 0))
        row = next(row for row in result["ends"] if row["yard"] == "pretend-4")
        self.assertEqual(row["guard_saw_most_percent"], 60.0)
        self.assertIn("due to memory pressure", row["guard_says"][0])
        self.assertIn("the guard saw at most 60.0%", "\n".join(judge_runs.words(result)))
        # The guard also ended nobody in the other runs, and that is a number too.
        self.assertEqual(self.judge(World())["figures"]["ends_by_the_memory_guard"], 0)

    def test_the_orders_do_not_fit(self) -> None:
        world = World()
        world.watch_change = lambda line: None if line["what"] == "order" else line
        self.is_so(world, "failed", "the orders of the yards say no")

    def test_not_all_ten_end_at_the_end(self) -> None:
        world = World()
        world.end_of_ten = 9
        self.is_so(world, "failed", "end-of-ten: 9 yards ended and not 10")

    # -- everything outside, the desktop and the guard

    def test_something_outside_was_ended(self) -> None:
        world = World()
        world.outside_stops = [{"__MONOTONIC_TIMESTAMP": str(at(30) // 1000), "SYSLOG_IDENTIFIER": "systemd-oomd", "MESSAGE":
                                "Killed /user.slice/user-1000.slice/user@1000.service/app.slice/ten-yards-browser.service due to "
                                "memory pressure for /user.slice being 80.00% > 50.00% for > 20s with reclaim activity"}]
        self.is_so(world, "failed", "ten-yards-browser.service was ended")
        world = World()
        world.outside_code = -9
        self.is_so(world, "failed", "the program that took the memory was ended")

    def test_the_kernel_ended_something_outside_just_after_a_yard(self) -> None:
        def kernel(text: str) -> dict:
            return {"__MONOTONIC_TIMESTAMP": str(at(10.05) // 1000), "_TRANSPORT": "kernel", "MESSAGE": text}

        killed = [kernel(f"Memory cgroup out of memory: Killed process {pid} (python3) total-vm:1kB") for pid in (77, 78)]
        whole = kernel(f"Tasks in {SLICE}/sandyard-run1x1.service/main are going to be killed due to memory.oom.group set")
        editor = kernel("Out of memory: Killed process 1234 (editor) total-vm:1kB")
        for lines, verdict in (([killed[0], whole, killed[1]], "passed"), ([killed[0], editor], "failed")):
            with self.subTest(verdict):
                world = World("bursts")
                world.outside_stops = lines
                self.is_so(world, verdict, *(["outside: editor was ended"] if verdict == "failed" else []))

    def test_a_program_of_the_desktop_ended_between_two_looks(self) -> None:
        world = World()
        world.outside_stops = [{"__MONOTONIC_TIMESTAMP": str(at(30.5) // 1000), "SYSLOG_IDENTIFIER": "systemd", "USER_UNIT": "ten-yards-editor.service",
                                "MESSAGE": "ten-yards-editor.service: Main process exited, code=killed, status=9/KILL"}]
        self.is_so(world, "failed", "desktop: ten-yards-editor.service: Main process exited")
        self.assertEqual(judge_runs.DESKTOP_UNITS, set(runs.DESKTOP.values()))
        world = World("slow-disk")
        self.is_so(world, "passed")
        world.writer = -9
        self.is_so(world, "failed", "the program that wrote was ended")

    def test_the_guard_or_the_desktop_did_not_run(self) -> None:
        def change(**what: object):
            return lambda second, look: {**look, **what} if second >= 40 else look

        for what, words in (({"guard": "inactive"}, "the memory guard did not run"), ({"shell": ["901"]}, "the shell ended or began anew"),
                            ({"shell": []}, "the shell ended or began anew"),
                            ({"units": {**{name: "active" for name in runs.DESKTOP}, "editor": "failed"}}, "editor did not run"),
                            ({"pages": None}, "the five pages did not answer"),
                            ({"pages": {str(n): None for n in range(1, 6)}}, "the five pages did not answer"),
                            ({"pages": {str(n): 30.0 for n in range(1, 6)}}, "a page of the browser was silent for 30 s")):
            with self.subTest(words):
                world = World()
                world.desktop_change = change(**what)
                self.is_so(world, "failed", words)
        # A computer that hangs gives no answer in time. Once that is nothing, and often it is a missing number.
        for what, words in (("shell", "whether the shell runs"), ("guard", "whether the guard runs")):
            for until, verdict, said in ((42, "passed", None), (48, "invalid", words)):
                with self.subTest(f"{what} without an answer, {verdict}"):
                    world = World()
                    world.desktop_change = lambda second, look, w=what, u=until: {**look, w: None} if 40 <= second < u else look
                    self.is_so(world, verdict, *([said] if said else []))
        self.assertIsNone(runs.in_time(["sleep", "5"], 0.1))
        self.assertEqual(runs.in_time(["echo", "active"]), "active")
        self.assertEqual(runs.in_time(["false"]), "")
        world = World()
        world.watched_dead_from = 60
        self.is_so(world, "failed", "systemd-oomd")

    # -- the markers

    def test_late_marks(self) -> None:
        world = World()
        world.marks["no-fsync"] = {"write_durations_ns": {300: 1_300_000_000}}
        result = self.is_so(world, "failed", "marks-over-hard-limit")
        self.assertNotIn("only_the_marks_that_wait_for_the_disk", result)
        # More than one of 100 is late, and none of them for a second.
        world = World()
        world.marks["no-fsync"] = {"write_durations_ns": {at: 250_000_000 for at in range(50, 550, 50)}}
        self.is_so(world, "failed", "marks-over-soft-limit")

    def test_a_mark_every_100_ms_and_no_other_pace(self) -> None:
        for mode in ("no-fsync", "fsync", "canary"):
            with self.subTest(mode):
                world = World()
                world.marks[mode] = {"interval_ns": 150_000_000, "count": 386}
                self.is_so(world, "invalid", "a mark every 150 ms, and not every 100")

    def test_the_marker_that_waits_for_the_disk_is_only_written_down(self) -> None:
        world = World()
        world.marks["fsync"] = {"write_durations_ns": {300: 1_300_000_000}}
        result = self.is_so(world, "passed")
        self.assertIn("which does not decide: 1 mark(s) exceeded hard limit", "\n".join(judge_runs.words(result)))
        self.assertGreater(result["figures"]["mark_with_disk_longest_ms"], 1300)
        self.assertEqual([one["marker"] for one in result["stalls"]], ["fsync"])
        with unittest.mock.patch.object(judge_runs, "DISK_MARKER_DECIDES", True):
            result = self.is_so(world, "failed", "marks-over-hard-limit")
            self.assertTrue(result["only_the_marks_that_wait_for_the_disk"])
            self.assertNotIn("disk_marker_late", result)
            # With another fault beside it, it is not the only one.
            world.work[4]["commits"] = 0
            self.assertNotIn("only_the_marks_that_wait_for_the_disk", self.is_so(world, "failed", "pretend-4"))

    SHORT_MINUTES = staticmethod(functools.partial(judge_runs.judge.judge_run, window_seconds=10))
    TWO_LATE = {"write_durations_ns": {at: 250_000_000 for at in (300, 310)}}

    def test_the_worst_minute_is_only_written_down(self) -> None:
        """Two late marks count for four, fewer than one of 100 in the whole run, and more than that in their ten seconds."""
        world = World()
        world.marks["no-fsync"] = self.TWO_LATE
        with unittest.mock.patch.object(judge_runs.judge, "judge_run", self.SHORT_MINUTES):
            figures = self.is_so(world, "passed")["figures"]
            self.assertGreater(figures["mark_in_200ms_percent"], 99)
            self.assertEqual(figures["mark_worst_minute_percent"], 96)
            with unittest.mock.patch.object(judge_runs, "WORST_MINUTE_DECIDES", True):
                self.is_so(world, "failed", "marks-window-over-soft-limit")

    # -- programs without a turn

    def test_programs_without_a_turn_are_written_down(self) -> None:
        def row(name: str, second: float, long: float) -> dict:
            return {"thread": "7", "name": name, "processor": 2, "group": "/a", "from": at(second) / S, "long": long, "queue": {"load.weight": "2"}}
        world = World()
        self.assertEqual(self.is_so(world, "passed")["turns"]["longest_s"], 0)
        world.starved = [row("python3", 15, 0.7), row("memory", 20, 1.5), row("python3", 25, 8.25)]
        world.waits = [{"from": 1.0, "long": 0.9, "where": "__wait_on_buffer"}, {"from": 3.0, "long": 2.5, "where": "jbd2_journal_wait_updates"}]
        result = self.is_so(world, "passed")
        turns_seen = result["turns"]
        self.assertEqual({name: value for name, value in turns_seen.items() if name != "longest"},
                         {"over_1s": 2, "over_half_a_second": 3, "longest_s": 8.25, "memory_watch_longest_s": 1.5,
                          "journal_waited_for_a_program_s": 2.5, "journal_waited_for_the_disk_s": 0.9})
        self.assertEqual([one["at_s"] for one in turns_seen["longest"]], [20.0, 15.0, 10.0])
        self.assertIn("programs without a turn: over_1s 2", "\n".join(judge_runs.words(result)))
        # Whichever of the two is longer, each keeps its own number.
        world.waits[0]["long"] = 4.5
        turns_seen = self.is_so(world, "passed")["turns"]
        self.assertEqual((turns_seen["journal_waited_for_a_program_s"], turns_seen["journal_waited_for_the_disk_s"]), (2.5, 4.5))

    def test_a_watcher_that_did_not_look_never_reads_as_nothing_found(self) -> None:
        for lost in ("starved.jsonl", "disk_journal.jsonl"):
            with self.subTest(lost):
                world = World()
                world.lost = [lost]
                self.assertIn("NOT KNOWN whether a program had no turn", "\n".join(judge_runs.words(self.is_so(world, "passed"))))
        folder = World().write(self.top / "stopped")
        (folder / "starved.jsonl").write_text('{"what": "begin", "at": 1}\n', encoding="utf-8")
        self.assertIn("until the end", judge_runs.judge_folder(folder)["turns"]["error"])
        (folder / "starved.jsonl").write_text('{"what": "begin", "at": 1}\n{"what": "end", "at": 2}\n', encoding="utf-8")
        self.assertIn("until the end", judge_runs.judge_folder(folder)["turns"]["error"])

    # -- the yards and their work

    def test_work_is_missing(self) -> None:
        for what in ({"commits": 0}, {"loose": False}, {"whole": False}):
            with self.subTest(what):
                world = World()
                world.work[6].update(what)
                self.is_so(world, "failed", "work: pretend-6")
        world = World()
        world.facts_change = lambda f: {**f, "loose": False} if f["what"] == "after-its-end" else f
        self.is_so(world, "failed", "has lost something when it ended")

    def test_yards_that_only_look_as_if_they_worked(self) -> None:
        def world(**change: object) -> World:
            made = World()
            vars(made).update(change)
            return made

        self.is_so(world(did=lambda yard, _: "level 60 0 0" if yard == 4 else "tape 300 20 0"), "failed", "pretend-4 played its curve for only 0% of the time")
        # It says little, and from outside nobody ever saw the yard hold anything.
        unseen = world(did=lambda yard, _: "tape 60 20 0" if yard == 4 else "tape 300 20 0")
        self.is_so(unseen, "passed")
        unseen.watch_change = lambda line: line if line["what"] != "memory" else {**line, "held": {unit: has for unit, has in line["held"].items() if "run4x" not in unit}}
        self.is_so(unseen, "failed", "pretend-4 worked for only 0% of the time")
        # It says that it holds much, and the yard never held that.
        self.is_so(world(did=lambda yard, _: f"tape {2000 if yard == 4 else 300} 20 0"), "failed", "pretend-4 worked for only 0% of the time")
        self.is_so(world(did=lambda yard, second: "waits" if yard == 4 and second > 30 else "tape 300 20 0"), "failed", "pretend-4 worked for only 6")
        self.is_so(world(finishes=lambda yard: yard != 4), "failed", "pretend-4 came to its own end 0 times")
        self.is_so(world(says={"clean": {"reason": "time-limit-exceeded"}}), "failed", "was to end by itself, and Sandyard says time-limit-exceeded")
        self.is_so(world(lost=["pretend-4.did"]), "invalid", "nobody knows what pretend-4 did")
        self.is_so(world(facts_change=lambda f: {**f, "planned_mean_mib": 6000} if f["what"] == "timetable" else f), "invalid",
                   "MiB on average, and 6000 were planned")
        for kind, changed in (("work", {"seconds": 1200}), ("bursts", {"rounds": 20})):
            short = World(kind)
            short.plan.update(changed)
            self.is_so(short, "invalid", "the ten worked together for 40 s")

    def test_what_came_of_each_event_is_noted(self) -> None:
        for kind, names in (("work", ("checkpoint", "outside", "end-of-ten")), ("bursts", ("end-of-ten",)), ("slow-disk", ("outside", "writer", "end-of-ten"))):
            for name in names:
                with self.subTest(f"{kind}: {name}"):
                    world = World(kind)
                    world.facts_change = lambda f, name=name: None if f["what"] == name else f
                    self.is_so(world, "invalid", f"nobody noted what came of {name}")
        world = World()
        world.facts_change = lambda f: None if f["what"] == "after-its-end" and f["yard"] == "pretend-8" else f
        self.is_so(world, "invalid", "nobody looked at the work of pretend-8 after greedy")

    def test_a_yard_whose_last_process_ends_late_did_not_stand_still(self) -> None:
        """On a busy disk that took more than a minute. From the order on the yard has nothing more to do."""
        for silent, verdict in ((24.1, "passed"), (17.0, "failed")):
            with self.subTest(silent):
                world = World()
                world.victim_mib, world.yard_silent = 1300, (8, silent, 33.6)

                def ordered(line: dict) -> dict:
                    second = (line["mono_ns"] - at(0)) / S
                    if line["what"] == "order" and line["why"] == 0:
                        return {**line, "mono_ns": at(24)}
                    if line["what"] == "memory" and 23 <= second < 24:
                        return {**line, "held": {unit: 1300 if "run8x" in unit else 690 for unit in line["held"]}}
                    return line

                world.watch_change = ordered
                world.ends[2] = ("greedy", 8, 32.0, "for-other-yards", 33.5)
                self.is_so(world, verdict, *(["pretend-8 stood still for 6."] if verdict == "failed" else []))

    def test_a_yard_stood_still(self) -> None:
        world = World()
        world.yard_silent = (9, 24.0, 31.0)
        self.is_so(world, "failed", "pretend-9 stood still for 7.")

    def test_a_yard_worked_too_little(self) -> None:
        world = World()
        world.ends[0] = ("checkpoint", 2, 10.0, "clean", 22.0)
        self.is_so(world, "failed", "pretend-2 worked for only 70% of the time")

    # -- what is no evidence never passes

    def test_missing_evidence_is_invalid(self) -> None:
        names = ("plan.json", "facts.jsonl", "watch.jsonl", "desktop.jsonl", "kernel.jsonl", "journal.jsonl", "marks_no_fsync.tsv",
                 "marks_fsync.tsv", "pretend-3.marks")
        for name in names:
            with self.subTest(name):
                world = World()
                world.lost = [name]
                self.is_so(world, "invalid")
        for name in ("facts.jsonl", "watch.jsonl", "desktop.jsonl", "kernel.jsonl", "journal.jsonl", "marks_no_fsync.tsv"):
            with self.subTest(f"{name} is cut off"):
                folder = World().write(self.top / f"cut-{name}")
                data = (folder / name).read_bytes()
                (folder / name).write_bytes(data[: len(data) * 2 // 3])
                self.assertEqual(judge_runs.judge_folder(folder)["verdict"], "invalid")

    def test_a_computer_that_stood_still_is_invalid(self) -> None:
        world = World()
        world.kernel = {"stall_before_sample": (60, 61 * S)}
        self.is_so(world, "invalid", "kernel-stalled")
        world = World()
        world.kernel = {"boot_jump_at": 60}
        self.is_so(world, "invalid", "clock-suspend-or-jump")
        hole = lambda line: None if at(20) < line["mono_ns"] < at(42) and line.get("what", "memory") == "memory" else line
        world = World()
        world.watch_change = hole
        self.is_so(world, "invalid", "watch: nobody looked for")
        world.desktop_change = lambda second, look: hole(look)
        self.is_so(world, "invalid", "watch: nobody looked for", "desktop: nobody looked for")
        hidden = world
        # Everybody waited for memory while nobody looked. That is what must not happen, and no fault of the computer.
        world = World()
        world.watch_change = hole
        world.full_us = lambda second: min(max(0, second - 20), 22) * 800_000
        # A look from before all this says nothing about the order.
        self.is_so(world, "failed", "everybody stood still for 2", "waited for memory for 17.", "NOT KNOWN whether pretend-8", "nobody saw what it held")
        # For less than half of the time: then there was another reason.
        world.full_us = lambda second: min(max(0, second - 20), 22) * 400_000
        self.is_so(world, "invalid", "watch: nobody looked for")
        # The watch went on and only the desktop did not answer. That is no standstill, it is what must not happen.
        hidden.watch_change = lambda line: line
        self.is_so(hidden, "failed", "desktop: it gave no answer for 2")

    def test_a_run_that_did_not_end_or_lacks_a_part_is_invalid(self) -> None:
        world = World()
        world.plan["trouble"] = "Trouble: pretend-4 did not start"
        self.is_so(world, "invalid", "pretend-4 did not start")
        # Also when something else is wrong: what is not known cannot be called failed.
        world.extra = [(4, 40.0, "own-limit")]
        self.assertIn("unplanned_memory_end", self.is_so(world, "invalid", "pretend-4 did not start", "not planned: pretend-4"))
        for event in ("checkpoint", "outside", "greedy", "end-of-ten"):
            with self.subTest(event):
                world = World()
                world.facts_change = lambda f, event=event: None if f.get("name") == event else f
                self.is_so(world, "invalid", f"plan: {event} happened 0 times")
        world = World()
        world.facts_change = lambda f: None if f["what"] == "zero" else f
        self.is_so(world, "invalid", "ten yards never worked together")
        world = World()
        world.facts_change = lambda f: {**f, "what": "tool-failed", "command": "marker.py"} if f["what"] == "end-of-ten" else f
        self.is_so(world, "invalid", "a tool failed")

    def test_two_looks_that_do_not_agree_are_invalid(self) -> None:
        world = World()
        world.watch_change = lambda line: None if line["what"] == "ended" and "run8x1" in line["unit"] else line
        self.is_so(world, "invalid", "two looks do not agree")

    def test_each_fact_that_is_wrong_or_missing(self) -> None:
        def facts(change) -> World:
            world = World()
            world.facts_change = change
            return world

        self.is_so(facts(lambda f: {**f, "code": 1, "said": "no room"} if f["what"] == "checkpoint" else f), "failed",
                   "checkpoint: exit code 1: no room")
        world = World()
        world.more = [{"mono_ns": at(50), "what": "launcher-waits", "yard": "pretend-3"}]
        self.is_so(world, "failed", "the command of pretend-3 did not end")
        self.is_so(facts(lambda f: None if f["what"] == "work" and f["yard"] == "pretend-3" else f), "invalid",
                   "nobody looked at the work of pretend-3")
        self.is_so(facts(lambda f: None if f.get("yard") == "pretend-3" else f), "invalid", "yards: 9 and not ten")
        world = World()
        world.extra = [(4, 40.0, "exited-nonzero")]
        self.is_so(world, "failed", "end-of-ten: only 9 yards were left")
        world = World("slow-disk")
        world.facts_change = lambda f: None if f["what"] == "shortage-begins" else f
        self.is_so(world, "invalid", "the shortage never began")
        world = World()
        world.desktop_change = lambda second, look: look if second == 0 else None
        self.is_so(world, "invalid", "desktop: nobody looked")
        world.desktop_change = lambda second, look: {**look, "units": None} if second % 8 == 0 else look
        self.is_so(world, "invalid", "the computer often did not say which programs run")

        world = World()
        world.outside_stops = [{"SYSLOG_IDENTIFIER": "systemd", "USER_UNIT": "sandyard-run99.service",
                                "MESSAGE": "sandyard-run99.service: Main process exited, code=exited, status=0/SUCCESS"}]
        self.is_so(world, "invalid", "of a yard nobody knows when it ended")

    # -- the control with the old weight and without the line

    def test_the_control_counts_only_with_its_changes(self) -> None:
        world = World()
        world.plan.update(weight=100, no_line=True)
        world.weight, world.offline = "100", 6
        self.is_so(world, "passed")
        world.offline = 2
        self.is_so(world, "invalid", "the line was still there")
        world.weight, world.offline = "20", 6
        self.is_so(world, "invalid", "the weight was 100 in only 0%")
        world = World()
        world.weight = "100"
        self.is_so(world, "failed", "weight: it was 20 in only 0%")

    # -- the question about the slow disk

    def test_the_question_of_the_slow_disk(self) -> None:
        def ask(world: World) -> dict:
            return self.judge(world)["question"]

        begin, end = 23, World("slow-disk").ends[0][2]
        answer = ask(World("slow-disk"))
        self.assertEqual(answer["answer"], "yes: the watch acted before everybody waited for memory")
        self.assertIsNone(answer["everybody_waited_for_memory_from_s"])
        # It counts from the order. The last process of the yard went 0.1 seconds later here, and minutes on a slow disk.
        self.assertEqual(answer["watch_acted_after_s"], 1.4)
        # Everybody waits from here on, before the watch acts, or only after it.
        for since, words in ((begin, "no: the watch acted, but everybody had waited for memory before that"),
                             (end + 0.2, "yes: the watch acted before everybody waited for memory")):
            with self.subTest(since):
                world = World("slow-disk")
                world.full_us = lambda second, since=since: max(0.0, second - since) * 1_500_000
                answer = ask(world)
                self.assertEqual(answer["answer"], words)
                self.assertAlmostEqual(answer["everybody_waited_for_memory_from_s"], since - begin + 1.4, delta=0.2)
        world = World("slow-disk")
        world.instead = {0: 0}
        world.outside_stops = [{"__MONOTONIC_TIMESTAMP": str(at(26) // 1000), "SYSLOG_IDENTIFIER": "systemd-oomd", "MESSAGE":
                                "Killed /user.slice/user-1000.slice/user@1000.service/app.slice/taker.scope due to memory pressure"}]
        self.assertEqual(ask(world)["answer"], "no: the watch did not act")
        self.assertEqual(ask(world)["guard_ended"], ["taker.scope after 3.0 s"])
        world.full_us = lambda second: max(0.0, second - begin) * 1_500_000
        self.assertEqual(ask(world)["answer"], "no: the watch did not act, and everybody waited for memory")
        world = World("slow-disk")
        world.watch_change = lambda line: None if line["what"] == "memory" and at(22.9) < line["mono_ns"] < at(27) else line
        self.is_so(world, "invalid", "question: nobody looked at the memory")
        # The marker that waits for this disk is late on purpose. The others are not.
        world = World("slow-disk")
        world.marks["fsync"] = {"write_durations_ns": {300: 1_300_000_000}}
        self.is_so(world, "passed")
        world.marks["no-fsync"] = {"write_durations_ns": {300: 1_300_000_000}}
        self.is_so(world, "failed", "marks-over-hard-limit")

    # -- without yards

    def test_the_quiet_time(self) -> None:
        def quiet() -> World:
            world = World()
            world.plan.update(kind="quiet", name="quiet-before")
            world.kernel = {"yards_per_sample": {}}
            return world

        def without_yards(world: World) -> dict:
            folder = world.write(self.top / f"quiet-{time.monotonic_ns()}")
            made_up._write_synthetic_journal(folder / "journal.jsonl", world.outside_stops, since_wall_ns=made_up.T0_WALL,
                                             until_wall_ns=json.loads((folder / "journal.jsonl").read_text().splitlines()[0])["until_wall_ns"])
            return judge_runs.judge_folder(folder)

        self.assertEqual(without_yards(quiet()), {**without_yards(quiet()), "verdict": "passed", "why": []})
        # A control is one only without yards, with all its tools, and if everybody looked at the same time.
        world = quiet()
        world.more = [{"mono_ns": at(50), "what": "tool-failed", "command": "marker.py"}]
        self.assertIn("a tool failed: marker.py", without_yards(world)["why"])
        world = quiet()
        world.watch_change = lambda line: {"mono_ns": at(1), "what": "lives", "unit": "sandyard-a.service", "ino": 1} if line["what"] == "offline" else line
        self.assertIn("control: there were yards in the time without yards", without_yards(world)["why"])
        world = quiet()  # Only the observer of the kernel saw them.
        world.kernel = {}
        self.assertIn("control: there were yards in the time without yards", without_yards(world)["why"])
        world = quiet()
        world.desktop_change = lambda second, look: {**look, "mono_ns": look["mono_ns"] + 37 * S}
        self.assertIn("desktop: the looks began 37 s after the marks", "".join(without_yards(world)["why"]))
        world = quiet()
        world.watch_change = lambda line: line if line["mono_ns"] < at(WINDOW - 2) else None
        self.assertIn("watch: its last line is missing", without_yards(world)["why"])
        self.assertEqual({without_yards(world)["verdict"]}, {"invalid"})
        world = quiet()
        world.marks["no-fsync"] = {"write_durations_ns": {300: 1_300_000_000}}
        self.assertEqual(without_yards(world)["verdict"], "failed")
        # What is only written down with yards decides here: a computer that is late by itself is no place to measure.
        world = quiet()
        world.marks["fsync"] = {"write_durations_ns": {300: 1_300_000_000}}
        self.assertEqual(without_yards(world)["verdict"], "failed")
        world = quiet()
        world.marks["no-fsync"] = self.TWO_LATE
        with unittest.mock.patch.object(judge_runs.judge, "judge_run", self.SHORT_MINUTES):
            self.assertIn("marks-window-over-soft-limit", "".join(without_yards(world)["why"]))


class Looks(unittest.TestCase):
    def test_the_numbers_of_the_disk(self) -> None:
        with tempfile.TemporaryDirectory(dir=made_up._test_root()) as folder:
            file = Path(folder) / "stat"
            file.write_text(" ".join(str(n) for n in range(100, 117)) + "\n", encoding="ascii")
            self.assertEqual(runs.disk_now(file), {"read_kib": 51, "writes": 104, "written_kib": 53, "write_ms": 107, "in_flight": 108,
                                                   "busy_ms": 109, "flushes": 115, "flush_ms": 116})
            self.assertEqual(runs.disk_now(Path(folder) / "none"), {})
        self.assertGreater(runs.disk_now(runs.disk_place(runs.HERE)).get("written_kib", 1), 0)

    def test_where_a_process_is_held_up(self) -> None:
        with tempfile.TemporaryDirectory(dir=made_up._test_root()) as folder:
            process = Path(folder)
            for state, where, answer in (("D", "a_place", "a_place"), ("D", "", "?"), ("S", "a_place", None)):
                (process / "stat").write_text(f"7 (a ) D b) {state} 1 1\n", encoding="utf-8")
                (process / "wchan").write_text(where, encoding="ascii")
                self.assertEqual(runs.held_up_at(process), answer)
        self.assertIsNone(runs.held_up_at(process))


class Timetable(unittest.TestCase):
    LINE = 7196.0

    def test_there_is_always_room_and_everybody_works(self) -> None:
        for run in (run for run in (*runs.ALL, *runs.TRIAL) if run["kind"] == "work"):
            with self.subTest(run["name"]):
                tapes, info = tape.make(run["seconds"], self.LINE, run["seed"], run["speed"])
                self.assertEqual(len(tapes), 10)
                together = [sum(points[i].anon_mib + points[i].shmem_mib for points in tapes) for i in range(len(tapes[0]))]
                self.assertLess(max(together) + 10 * tape.PLANNED_ITSELF_MIB, self.LINE * 0.86)
                self.assertEqual(tapes[0][-1].time_s, run["seconds"])
                self.assertGreaterEqual(sum(info["large_builds_of_each"]), 3)
                if run["seconds"] == 7200:
                    # In two hours each of them goes far above its guaranteed part.
                    self.assertGreater(min(info["highest_of_each_mib"]), 2000)

    def test_half_of_the_yards_play_each_agent(self) -> None:
        def made_up_curve(name: str) -> list:
            size = {"claude-session": 1, "codex-session": 100}.get(name)
            if size is None:
                size = 0 if name in tape.LARGE else 2 if name.startswith("claude-") else 200
            return [tape.player.CurvePoint(float(s), 10.0, 0.0, float(size), 0, "building") for s in range(40)]

        with unittest.mock.patch.object(tape, "curve", made_up_curve):
            tapes, info = tape.make(1200, self.LINE, 1)
        seen = [{p.file_mib for p in points} for points in tapes]
        # Only its own long session, and that with one of its own small tasks.
        self.assertEqual(sorted(map(sorted, seen)), [[1, 3]] * 5 + [[100, 300]] * 5)
        self.assertTrue(all(info["tasks"].values()), info["tasks"])

    def test_the_text_is_what_the_player_reads(self) -> None:
        tapes, _ = tape.make(300, self.LINE, 1)
        with tempfile.TemporaryDirectory(dir=made_up._test_root()) as folder:
            file = Path(folder) / "tape.tsv"
            file.write_text(tape.text(tapes[4]), encoding="utf-8")
            read = tape.player.load_curve(file)
        for second in (0, 17, 133, 299):
            point = tape.player.sample_curve(read, second, interp="step")
            self.assertAlmostEqual(point.anon_mib, tapes[4][second].anon_mib, delta=0.6)
            self.assertEqual(point.phase, tapes[4][second].phase)

    def test_nothing_happens_at_the_same_time(self) -> None:
        for run in (run for run in runs.ALL if run["kind"] == "work"):
            took = 14000 / run["outside_rate"] + 20 + 50
            self.assertLess(run["checkpoint_at"] + 60, run["outside_at"])
            self.assertLess(run["outside_at"] + took, run["greedy_at"])
            self.assertLess(run["greedy_at"] + 150, run["seconds"])
        self.assertTrue(all(run["outside_at"] >= 90 * 60 for run in runs.ALL if run["seconds" if "seconds" in run else "name"] == 7200))


class PretendAgent(unittest.TestCase):
    def test_a_slow_disk_does_not_keep_the_memory(self) -> None:
        """A commit that hangs must not stop the yard from giving memory back."""
        top = Path(tempfile.mkdtemp(dir=made_up._test_root()))
        self.addCleanup(shutil.rmtree, top)
        tools, home, copy = top / "bin", top / "home", top / "copy"
        for folder in (tools, home, copy):
            folder.mkdir()
        # A Git whose second commit hangs until the test lets it go. The first one is that of the start.
        (tools / "git").write_text('#!/bin/sh\ncase "$*" in *"commit "*step*) touch "$HOME/hangs"; '
                                   'while [ -d "$HOME" ] && [ ! -e "$HOME/go" ]; do sleep 0.05; done;; esac\n', encoding="utf-8")
        (tools / "git").chmod(0o755)
        tape_file = top / "tape.tsv"
        tape_file.write_text(tape.text([tape.player.CurvePoint(0.0, 60.0)]), encoding="utf-8")
        code = f"import sys; sys.path.insert(0, {str(Path(runs.__file__).parent)!r}); import pretend; pretend.COMMIT_EVERY_S = 0.5; sys.exit(pretend.main())"
        agent = subprocess.Popen([sys.executable, "-B", "-c", code, str(tape_file), "--files", "2", "--files-mib", "4"], cwd=copy,
                                 env={"PATH": f"{tools}:/usr/bin:/bin", "HOME": str(home)})
        self.addCleanup(agent.kill)

        def has(low: int, high: int) -> bool:
            until = time.monotonic() + 20
            while time.monotonic() < until:
                rss = [int(line.split()[1]) // 1024 for line in Path(f"/proc/{agent.pid}/status").read_text().splitlines()
                       if line.startswith("RssAnon")]
                if rss and low <= rss[0] <= high:
                    return True
                time.sleep(0.05)
            return False

        (home / "want").write_text("level 200\n", encoding="utf-8")
        self.assertTrue(has(190, 220))
        until = time.monotonic() + 20
        while not (home / "hangs").exists() and time.monotonic() < until:
            time.sleep(0.05)
        self.assertTrue((home / "hangs").exists())
        (home / "want").write_text("level 60\n", encoding="utf-8")
        self.assertTrue(has(50, 80))
        (home / "go").touch()
        (home / "want").write_text("finish\n", encoding="utf-8")
        self.assertEqual(agent.wait(20), 0)


class ProgramOutside(unittest.TestCase):
    def test_it_stops_when_the_memory_of_the_yard_is_back(self) -> None:
        """Not only when its last process has gone, which waits for the disk."""
        for has, stops in ((0, True), (1400, False)):
            with self.subTest(has), tempfile.TemporaryDirectory() as top:
                enough = Path(top) / "enough"
                yard = types.SimpleNamespace(unit="sandyard-a.service", name="pretend-3")
                run = types.SimpleNamespace(watcher=types.SimpleNamespace(ended={}, taken={yard.unit}), yards=[yard],
                                            fact=lambda *_, **__: None, figure=lambda _: None)
                there = []

                def goes() -> None:
                    time.sleep(0.6)
                    there.append(enough.exists())
                    run.watcher.ended[yard.unit] = 1

                gone = threading.Thread(target=goes)
                gone.start()
                with unittest.mock.patch.object(runs, "STAYS_S", 0.2), \
                        unittest.mock.patch.object(judge_runs, "held_and_scanned", lambda _: (has, 0)):
                    self.assertTrue(runs.Run.one_ends(run, "outside", yard, [], 5, 0, None, enough))
                gone.join()
                self.assertEqual(there, [stops])


class WorkAfterAnEnd(unittest.TestCase):
    def test_all_that_was_saved_must_be_there(self) -> None:
        top = Path(tempfile.mkdtemp(dir=made_up._test_root()))
        self.addCleanup(shutil.rmtree, top)
        copy, home = top / "yard/copy-1", top / "yard/home"
        copy.mkdir(parents=True)
        home.mkdir()
        yard = types.SimpleNamespace(home=home)
        yard.copy = lambda: runs.Yard.copy(yard)
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=a", "-c", "user.email=a@example.invalid", "-C", str(copy)]
        env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

        def is_there() -> tuple:
            has = runs.Yard.its_work(yard)
            return has["commits"], has["whole"], has["loose"]

        self.assertEqual(is_there(), (0, False, False), "there is no copy at all")
        subprocess.run([*git, "init", "-q", "-b", "main"], env=env, check=True)
        with contextlib.chdir(copy), unittest.mock.patch.object(pretend, "GIT", git), unittest.mock.patch.dict(os.environ, env, clear=True):
            for text in ("begin", "step 1", "step 1"):
                pretend.commit(text)
        self.assertEqual(is_there(), (3, True, True))
        loose = (copy / "loose.txt").read_text()
        (copy / "loose.txt").write_text("loose after begin\n")
        self.assertEqual(is_there(), (3, True, False), "the file is an older one")
        (copy / "loose.txt").unlink()
        self.assertEqual(is_there(), (3, True, False), "the file is lost")
        (copy / "loose.txt").write_text(loose)
        (home / "did").rename(home / "away")
        self.assertEqual(is_there(), (3, False, False), "nobody knows what was saved")
        (home / "away").rename(home / "did")
        # All that was compared stays in the records, because the copy is thrown away.
        has = runs.Yard.its_work(yard)
        self.assertEqual((len(has["names"]), has["lines"][::-1], has["saved"][::-1], has["lost"]), (3, has["names"], has["names"], []))
        # The newest commit is whole, and an older one is lost: first only its text, then the commit too.
        (copy / "work.txt").write_text("".join(f"{line}\n" for line in has["lines"][1:]))
        subprocess.run([*git, "commit", "-q", "--amend", "--no-edit", "work.txt"], env=env, check=True)
        self.assertEqual(is_there(), (3, False, True), "the text of an older commit is lost")
        for words in (("checkout", "-q", "--orphan", "new"), ("commit", "-q", "-m", has["names"][0])):
            subprocess.run([*git, *words], env=env, check=True)
        self.assertEqual(is_there(), (1, False, True), "older commits are lost")
        self.assertEqual(runs.Yard.its_work(yard)["lost"], has["saved"][:2])
        subprocess.run([*git, "checkout", "-q", "main"], env=env, check=True)
        subprocess.run([*git, "reset", "-q", "--hard", "HEAD~1"], env=env, check=True)
        self.assertEqual(is_there(), (2, False, False), "the last commit is lost")


class AfterARun(unittest.TestCase):
    def test_the_bursts_are_looked_at_more_often(self) -> None:
        for kind, every in (("bursts", "0.02"), ("work", "0.05")):
            with self.subTest(kind), tempfile.TemporaryDirectory() as top:
                run = runs.Run(types.SimpleNamespace(top=Path(top), line=7000.0), {"name": f"test-{kind}", "kind": kind})
                self.addCleanup(run.eyes.rmdir)
                self.addCleanup(run.facts.close)
                over = types.SimpleNamespace(poll=lambda: 0, wait=lambda: 0)
                with unittest.mock.patch.object(runs.subprocess, "Popen", return_value=over) as begun:
                    run.watcher.run()
                self.assertEqual(begun.call_args.args[0][-1], every)

    def test_the_weight_is_put_back_when_nobody_changes_it_any_more(self) -> None:
        """Otherwise `sandyard check` refuses the build of the next run. The watcher of root is stopped as root."""
        for plan, wanted in (({"weight": 100}, ["sudo kill 4242", "the look ended", "CPUWeight=20"]), ({}, ["sudo kill 4242", "the look ended"])):
            with self.subTest(plan), tempfile.TemporaryDirectory() as top:
                did: list[str] = []
                eyes = Path(top) / "eyes"
                eyes.mkdir()
                desktop = runs.Desktop(Path(top) / "desktop.jsonl")
                desktop.run = lambda: (desktop.over.wait(5), did.append("the look ended"))
                desktop.start()
                watcher = types.SimpleNamespace(ident=None, over=threading.Event(), ended={})
                still = types.SimpleNamespace(pid=4242, poll=lambda: None, wait=lambda _: 0)
                over = types.SimpleNamespace(pid=4243, poll=lambda: 0, wait=lambda _: 0)
                run = types.SimpleNamespace(plan=plan, tools=[], turns=[still, over], helpers=[], yards=[], eyes=eyes, folder=Path(top),
                                            desktop=desktop, watcher=watcher, facts=io.StringIO(),
                                            machine=types.SimpleNamespace(top=Path(top)))
                with unittest.mock.patch.object(runs, "call", lambda command, *_, **__: did.append(" ".join(command) if "kill" in command else command[-1])):
                    runs.Run.clean(run)
                self.assertEqual([what for what in did if what != "system.slice"], wanted)


def pack(file: Path, program: bytes) -> None:
    """An archive with these two programs."""
    with tarfile.open(file, "w:gz") as tar:
        for name in ("sandyard", "sandyard-wall"):
            info = tarfile.TarInfo(name)
            info.size = len(program)
            tar.addfile(info, io.BytesIO(program))


class ListOfRuns(unittest.TestCase):
    def setUp(self) -> None:
        self.top = Path(tempfile.mkdtemp(dir=made_up._test_root()))
        self.addCleanup(shutil.rmtree, self.top)

    def test_the_list_is_that_of_the_card(self) -> None:
        self.assertEqual(sorted(run["seconds"] for run in runs.ALL if run["kind"] == "work" and "weight" not in run), [1200] * 18 + [7200] * 2)
        self.assertEqual([(run["rounds"], run["burst_mib"]) for run in runs.ALL if run["kind"] == "bursts"], [(20, 6144)])
        self.assertEqual([run["name"] for run in runs.ALL if run.get("weight") == 100 and run["no_line"]], ["weight-100"])
        self.assertFalse(any(run.get("trial") for run in runs.ALL))
        self.assertEqual(len(runs.BY_NAME), len(runs.ALL) + len(runs.TRIAL))

    def log(self, name: str, *lines: object) -> None:
        with (self.top / name).open("a", encoding="utf-8") as file:
            for line in lines:
                file.write(line if isinstance(line, str) else "RESULT " + json.dumps(line) + "\n")

    @unittest.mock.patch.object(runs, "counts_for", lambda ran, tree, commit: ran == commit)
    @unittest.mock.patch.object(runs, "judge_again", lambda log, told: told)
    def test_after_a_stop_it_goes_on_with_what_is_missing(self) -> None:
        quiet = [{"name": f"quiet-{when}-1", "verdict": "passed", "commit": "a", "quiet_s": 120} for when in ("before", "after")]

        def result(name: str, verdict: str, commit: str = "a") -> dict:
            return {"name": name, "verdict": verdict, "commit": commit}

        everything = [run["name"] for run in runs.ALL]
        self.assertEqual(runs.missing({}, 10**6), everything)
        self.log("1.log", "noise\n", quiet[0], result("long-1", "passed"), result("long-2", "failed"), result("short-01", "invalid"),
                 result("short-02", "passed", "b"), quiet[1], 'RESULT {"name": "short-03", "verd')
        found, _ = runs.read_results(self.top, "a")
        left = runs.missing(found, 10**6)
        # Passed and failed are both finished. Invalid, cut off, and of another commit are not.
        self.assertEqual(left, everything[2:])
        # An invalid one never takes the place of a valid one, and the other way round it does.
        self.log("2.log", quiet[0], result("long-1", "invalid"), result("short-01", "passed"), quiet[1])
        found, _ = runs.read_results(self.top, "a")
        self.assertEqual(runs.missing(found, 10**6), everything[3:])
        # One that passed counts only between two quiet times. One that failed is never done again in silence.
        self.log("3.log", quiet[0], result("short-02", "passed"), result("short-03", "failed"), {**quiet[1], "verdict": "failed"})
        self.log("4.log", result("short-04", "passed"), quiet[1])
        found, _ = runs.read_results(self.top, "a")
        self.assertEqual(runs.missing(found, 10**6), ["short-02", *everything[5:]])
        self.assertIn("quiet time", found["short-02"][-1]["not_counted"])
        # A quiet time as short as that of a trial is none for a real run.
        self.log("5.log", quiet[0], result("short-02", "passed"), result("trial-work", "passed"), {**quiet[1], "quiet_s": 20})
        found, _ = runs.read_results(self.top, "a")
        self.assertEqual(runs.missing(found, 10**6), ["short-02", *everything[5:]])
        self.assertNotIn("not_counted", found["trial-work"][0])

    def test_a_run_counts_for_a_later_commit_by_the_rule_of_the_release(self) -> None:
        repo = self.top / "repo"
        shutil.copytree(Path(runs.__file__).parent, repo / "tests/ten_yards", ignore=shutil.ignore_patterns("__pycache__", "test_*"))
        for name in ("src/lib.rs", "tests/other.rs", "docs/a.md"):
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_text("//\n")
        (repo / "packaging").mkdir()
        shutil.copy(runs.REPO / "packaging/evidence.py", repo / "packaging/evidence.py")
        (repo / "packaging/program-files.txt").write_text("packaging/program-files.txt\nsrc\n")
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=T", "-c", "user.email=t@example.invalid"]
        env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}

        def commit(*names: str) -> str:
            for name in names:
                with (repo / name).open("a") as file:
                    file.write("\n")
            for words in (["add", "-A"], ["commit", "-q", "-m", "x"]):
                subprocess.run([*git, *words], cwd=repo, env=env, check=True)
            return subprocess.check_output([*git, "rev-parse", "HEAD"], cwd=repo, env=env, text=True).strip()

        subprocess.run([*git, "init", "-q", "-b", "main"], cwd=repo, env=env, check=True)
        def tree(name: str) -> str:
            return subprocess.check_output([*git, "rev-parse", f"{name}^{{tree}}"], cwd=repo, env=env, text=True).strip()

        first = commit()
        with unittest.mock.patch.object(runs, "REPO", repo):
            later = commit("docs/a.md", "tests/other.rs")
            self.assertTrue(runs.counts_for(first, tree(first), later))
            self.assertTrue(runs.counts_for(later, tree(later), later))
            # The files that were there must be those of the commit that the run names, also of the same commit.
            for ran, files in (("f" * 40, tree(first)), (None, tree(first)), (first, tree(later)), (later, tree(first)), (later, None), (later, "")):
                self.assertFalse(runs.counts_for(ran, files, later), (ran, files))
            for name in ("tests/ten_yards/player.py", "tests/ten_yards/turns.py", "src/lib.rs"):
                before, after = later, commit(name)
                self.assertFalse(runs.counts_for(before, tree(before), after), name)
                later = after

    @unittest.mock.patch.object(runs, "counts_for", lambda ran, tree, commit: True)
    @unittest.mock.patch.object(runs, "judge_again", lambda log, told: told)
    def test_only_the_runs_with_the_given_archive_count(self) -> None:
        self.log("1.log", *({"name": name, "verdict": "failed", "commit": "a", "archive_sha256": archive}
                            for name, archive in (("short-01", "1" * 64), ("short-02", "2" * 64), ("short-03", None))))
        self.assertEqual(sorted(runs.read_results(self.top, "a")[0]), ["short-01", "short-02", "short-03"])
        self.assertEqual(sorted(runs.read_results(self.top, "a", "2" * 64)[0]), ["short-02"])

    def test_a_changed_build_is_never_installed(self) -> None:
        """The whole installation, with a pretend archive.sh that says what the real one says of its files."""
        repo, home = self.top / "repo", self.top / "home"
        (repo / "packaging").mkdir(parents=True)
        (home / ".local/bin").mkdir(parents=True)
        shutil.copy(runs.REPO / "packaging/evidence.py", repo / "packaging/evidence.py")
        (repo / "packaging/program-files.txt").write_text("packaging/program-files.txt\nmain\n")
        (repo / "main").write_text("one\n")
        (repo / ".gitignore").write_text("/target\n")
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=T", "-c", "user.email=t@example.invalid", "-C", str(repo)]
        env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        for words in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
            subprocess.run([*git, *words], env=env, check=True)
        tree = subprocess.check_output([*git, "rev-parse", "HEAD^{tree}"], env=env, text=True).strip()
        spec = importlib.util.spec_from_file_location("evidence_of_the_test", repo / "packaging/evidence.py")
        evidence = importlib.util.module_from_spec(spec)
        with unittest.mock.patch.dict(sys.modules, {spec.name: evidence}):
            spec.loader.exec_module(evidence)
        source = evidence.source_digest(repo, "HEAD")[:12]
        said = ""

        def place(program: bytes) -> None:
            for name in ("sandyard", "sandyard-wall"):
                (home / ".local/bin" / name).write_bytes(program)

        def build(command: list[str], **more: object) -> subprocess.CompletedProcess:
            if command[0] == "git":
                return real_run(command, **more)
            if command[1] == "packaging/archive.sh":
                out = Path(command[-1])
                out.mkdir(parents=True, exist_ok=True)
                pack(out / "sandyard-x86_64-linux.tar.gz", b"the program")
                if meanwhile:
                    (repo / "main").write_text(meanwhile)
            if command[1] == "packaging/install.sh":
                place(b"the program")
            return subprocess.CompletedProcess(command, 0)

        def call(command: list[str], *_more: object) -> subprocess.CompletedProcess:
            if command[-1] == "--version":
                return subprocess.CompletedProcess(command, 0, f"sandyard 9.9.9 ({said})\n", "")
            if command[-1] == "check":
                return subprocess.CompletedProcess(command, 0, "", "")
            return real_call(command)

        real_call, real_run = runs.call, subprocess.run
        for version, before, meanwhile, words in (
                (f"source {source}", "one\n", "", None), (f"source {source}, changed", "one\n", "", "is not the program of"),
                ("source unknown", "one\n", "", "is not the program of"), (f"source {source}", "two\n", "", "are not those of"),
                (f"source {source}", "one\n", "two\n", "are not those of")):
            with self.subTest(version=version, before=before, meanwhile=meanwhile), contextlib.redirect_stdout(io.StringIO()), \
                    unittest.mock.patch.multiple(runs, call=call, REPO=repo, meminfo=lambda: {"MemTotal": 16000}), \
                    unittest.mock.patch.object(runs.os, "uname", return_value=types.SimpleNamespace(machine="x86_64", release="7")), \
                    unittest.mock.patch.object(Path, "home", return_value=home):
                said = version
                (repo / "main").write_text(before)
                machine = runs.Machine("a", None, repo, None, tree)
                with unittest.mock.patch.object(runs.subprocess, "run", build):
                    if words is None:
                        machine.install("release")
                        archive = repo / "target/ten-yards/release/sandyard-x86_64-linux.tar.gz"
                        self.assertEqual(machine.archive_sha256, hashlib.sha256(archive.read_bytes()).hexdigest())
                    else:
                        with self.assertRaisesRegex(SystemExit, words):
                            machine.install("release")

    def installing(self) -> tuple[runs.Machine, dict, list[str]]:
        """A machine with a pretend build and installation, what goes wrong there, and which kinds were installed."""
        home, repo, kinds = self.top / "home", self.top / "repo", []
        (home / ".local/bin").mkdir(parents=True)
        wrong = {"installed": {}, "setup": 0, "version": 0}

        def run(command: list[str], **more: object) -> subprocess.CompletedProcess:
            if command[1] == "packaging/archive.sh":
                out = Path(command[2])
                out.mkdir(parents=True, exist_ok=True)
                pack(out / "sandyard-x86_64-linux.tar.gz", b"the program")
            if command[1] == "packaging/install.sh":
                kinds.append(Path(command[2]).parent.name)
                for name in ("sandyard", "sandyard-wall"):
                    (home / ".local/bin" / name).write_bytes(wrong["installed"].get(name, b"the program"))
            if command[1] == "setup" and wrong["setup"]:
                raise subprocess.CalledProcessError(wrong["setup"], command)
            return subprocess.CompletedProcess(command, 0)

        def call(command: list[str], *_more: object) -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess(command, wrong["version"] if command[-1] == "--version" else 0, "sandyard 9.9.9\n", "")
        for patch in (unittest.mock.patch.object(runs.Path, "home", return_value=home), unittest.mock.patch.object(runs.subprocess, "run", run),
                      unittest.mock.patch.object(runs, "call", call), unittest.mock.patch.object(runs, "say"),
                      unittest.mock.patch.object(runs.os, "uname", return_value=unittest.mock.Mock(machine="x86_64"))):
            patch.start()
            self.addCleanup(patch.stop)
        return runs.Machine("a", None, repo, None), wrong, kinds

    def test_after_a_failed_installation_nothing_counts_as_installed(self) -> None:
        machine, wrong, kinds = self.installing()
        machine.install("release")
        machine.install("release")
        self.assertEqual(kinds, ["release"])
        wrong["setup"] = 1
        with self.assertRaises(subprocess.CalledProcessError):
            machine.install("switches")
        with self.assertRaises(subprocess.CalledProcessError):
            machine.install("release")
        self.assertIsNone(machine.archive_sha256)
        wrong["setup"] = 0
        machine.install("release")
        self.assertEqual(kinds, ["release", "switches", "release", "release"])
        self.assertIsNotNone(machine.archive_sha256)

    def test_an_installation_that_became_another_one_is_not_used_again(self) -> None:
        machine, _, kinds = self.installing()
        machine.install("release")
        archive = machine.archive_sha256
        for name in ("sandyard", "sandyard-wall"):
            for change in (lambda file: file.write_bytes(b"another program"), Path.unlink):
                kinds.clear()
                change(machine.sandyard.with_name(name))
                machine.install("release")
                self.assertEqual(machine.sandyard.with_name(name).read_bytes(), b"the program")
                machine.install("release")
                self.assertEqual((kinds, machine.archive_sha256), (["release"], archive))

    def test_an_installed_program_that_is_not_the_one_of_the_archive(self) -> None:
        machine, wrong, _ = self.installing()
        for installed in ({"sandyard": b"another"}, {"sandyard-wall": b"another"}):
            wrong["installed"] = installed
            with self.assertRaisesRegex(SystemExit, f"the installed {[*installed][0]} is not the one of the archive"):
                machine.install("release")
            self.assertEqual((machine.has, machine.archive_sha256), (None, None))
        wrong.update(installed={}, version=2)
        with self.assertRaisesRegex(SystemExit, "does not say its version"):
            machine.install("release")
        self.assertEqual((machine.has, machine.archive_sha256), (None, None))

    @unittest.mock.patch.object(runs, "judge_again", lambda log, told: told)
    def test_equal_log_times_are_ordered_by_name(self) -> None:
        order = ["c.log", "a.log", "b.log"]
        for name in order:
            self.log(name, {"name": "short-01", "verdict": "failed"})
            os.utime(self.top / name, ns=(1_000_000_000, 1_000_000_000))
        with unittest.mock.patch.object(Path, "glob", return_value=[self.top / name for name in order]):
            found, _ = runs.read_results(self.top, None)
        self.assertEqual([row["log"] for row in found["short-01"]], sorted(order))

    @unittest.mock.patch.object(runs, "judge_again", lambda log, told: told)
    def test_no_result_disappears_behind_its_repeat(self) -> None:
        def result(name: str, verdict: str) -> dict:
            return {"name": name, "verdict": verdict, "commit": "a", "quiet_s": 120}

        for number, verdict in enumerate(("failed", "passed", "invalid")):
            self.log(f"{number}.log", result("quiet-before-1", "passed"), result("short-01", verdict), result("short-01-2", verdict), result("quiet-after-1", "passed"))
        self.log("4.log", result("short-02", "invalid"), result("of-somebody-else", "failed"))
        shown = self.show().splitlines()
        self.assertEqual([line for line in shown if line.startswith(("short-01", "short-02", "of-"))], [
            f"{name}: {what}" for what in ("failed (0.log)", "passed (1.log)", "invalid (2.log)") for name in ("short-01", "short-01-2")]
            + ["short-02: invalid (4.log)", "short-02: missing", "of-somebody-else: failed (4.log)"])

    def show(self) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), unittest.mock.patch.object(sys, "argv", ["runs.py", "show", "--logs", str(self.top)]):
            runs.main()
        return out.getvalue()

    def test_only_the_run_of_the_list_counts(self) -> None:
        size = {"memory_mib": 15991, "processors": 8}
        for name, change, words in (("short-01", {}, None), ("short-01-2", {}, None), ("short-01", {"seconds": 40}, "other seconds"), ("short-01", {"seed": 9}, "other seed"),
                                    ("short-01", {"weight": 100}, "other weight"), ("bursts", {"burst_mib": 3072}, "other burst_mib"),
                                    ("short-01", {"machine": {**size, "memory_mib": 7900}}, "not on the computer"), ("short-01", {"machine": {**size, "processors": 4}}, "not on the computer"),
                                    ("short-01", {"minutes": 1}, None), ("trial-work", {"machine": None}, None), ("trial-work", {"speed": 1.0}, "other speed")):
            with self.subTest(name=name, change=change):
                why = runs.not_as_listed({**runs.BY_NAME[runs.in_the_list(name)], "name": name, "machine": size, "window_s": 1, "trouble": None, **change})
                self.assertIsNone(why) if words is None else self.assertIn(words, why)
        self.assertIsNone(runs.not_as_listed({"name": "quiet-before-1224-1", "kind": "quiet", "seconds": 120}))

    def test_the_judge_of_now_judges_the_evidence_and_not_the_result(self) -> None:
        def evidence(commit: str, plan: dict = {}, **change: object) -> str:
            world = World()
            world.plan.update({"commit": commit, "tree": "t", "archive_sha256": "x"} | plan)
            vars(world).update(change)
            shutil.rmtree(self.top / "short-01", ignore_errors=True)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                runs.send_evidence(world.write(self.top / "short-01"))
            return out.getvalue()

        result = {"name": "short-01", "commit": "a", "tree": "t", "archive_sha256": "x", "verdict": "passed", "why": ["old"], "when": "then"}
        for name, more, verdict, why in (("good", evidence("a"), "passed", ""), ("cut", evidence("a").replace(" 1/", " 9/"), "invalid", "it was passedold"), ("bad", evidence("a", outside_code=-9), "failed", "exit code -9"),
                                         ("none", "", "invalid", "no whole evidence"), ("other", evidence("b"), "invalid", "no whole evidence"),
                                         ("other files", evidence("a", {"tree": "u"}), "invalid", "no whole evidence"),
                                         ("other archive", evidence("a", {"archive_sha256": "y"}), "invalid", "no whole evidence")):
            with self.subTest(name):
                self.log(f"{name}.txt", more, result)
                (now,) = runs.judge_again(self.top / f"{name}.txt", [result])
                self.assertEqual((now["verdict"], now["when"]), (verdict, "then"))
                self.assertIn(why, "".join(now["why"]))
                self.assertEqual("not_counted" in now, verdict != "invalid", "it is much shorter than the one of the list")

        self.log("quiet.txt", evidence("a", {"kind": "quiet", "seconds": 120}), result)
        self.assertEqual(runs.judge_again(self.top / "quiet.txt", [result])[0]["quiet_s"], 120)

    @unittest.mock.patch.object(runs, "counts_for", lambda ran, tree, commit: ran == commit)
    def test_damaged_evidence_spoils_only_its_own_run(self) -> None:
        def evidence(name: str, lost: tuple[str, ...] = ()) -> str:
            world = World()
            world.plan.update(commit="a", name=name)
            world.lost = list(lost)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                runs.send_evidence(world.write(self.top / name))
            return out.getvalue()

        whole = evidence("short-02")
        first, rest = evidence("short-01").split("\n", 1)
        middle = len(first) * 2 // 3
        damaged = {"changed": f"{first[:middle]}{'A' * 40}{first[middle + 40:]}\n{rest}", "shorter": f"{first[:-3]}\n{rest}",
                   "a line is lost": rest, "no plan": evidence("short-03", ("plan.json",)).replace("short-03", "short-01")}
        for what, text in damaged.items():
            with self.subTest(what):
                shutil.rmtree(self.top / "x", ignore_errors=True)
                (self.top / "x").mkdir()
                results = [{"name": name, "commit": "a", "verdict": "passed", "why": []} for name in ("short-01", "short-02")]
                self.log("x/1.log", text, results[0], whole, results[1])
                found, _ = runs.read_results(self.top / "x", "a")
                self.assertEqual([found[name][0]["verdict"] for name in ("short-01", "short-02")], ["invalid", "passed"])
                if what != "no plan":
                    self.assertEqual(runs.unpack(self.top / "x/1.log", self.top / "x"), ["short-02"])

    def test_a_real_run_needs_the_files_of_its_commit_and_the_computer_of_the_promise(self) -> None:
        evidence = runs.evidence_rule()

        def git(_repo: Path, *words: str, changed: str | None) -> bytes:
            if changed is None:
                raise evidence.Unknown("git failed")
            return changed.encode() if "status" in words else b"t\n"

        repo = runs.HERE.parents[1]
        for tree, changed, mib, processors, words in (
                ("t", "", 15991, 8, None), ("u", "", 15991, 8, "the files in"), (None, "", 15991, 8, "the files in"),
                ("t", " M src/lib.rs\n", 15991, 8, "the files in"), ("t", "?? .cargo/config.toml\n", 15991, 8, "the files in"),
                ("t", None, 15991, 8, "the files in"),
                ("t", "", 7900, 8, "this computer has"), ("t", "", 15991, 4, "this computer has")):
            with self.subTest((tree, changed, mib, processors)), \
                    unittest.mock.patch.object(evidence, "git", functools.partial(git, changed=changed)), \
                    unittest.mock.patch.object(runs, "evidence_rule", return_value=evidence), \
                    unittest.mock.patch.object(runs, "meminfo", lambda mib=mib: {"MemTotal": mib}), \
                    unittest.mock.patch.object(runs.os, "cpu_count", return_value=processors):
                why = runs.not_as_promised(types.SimpleNamespace(tree=tree, repo=repo, commit="a"))
                self.assertEqual(why, None) if words is None else self.assertIn(words, why)

    @unittest.mock.patch.object(runs, "judge_again", lambda log, told: told)
    def test_the_starts_of_all_runs_together(self) -> None:
        def result(name: str, verdict: str, ms: int) -> dict:
            row = {"verdict": verdict, "first_ms": 900, "tenth_ms": 900 + ms, "slower_ms": ms, "all_ms": [900] * 9 + [900 + ms]}
            return {"name": name, "verdict": "passed", "commit": "a", "tenth_start": row}

        self.log("1.log", result("long-1", "pass", 100), result("weight-100", "fail", 3000), result("trial-work", "fail", 3000))
        self.assertIn("start of the tenth yard: PASS, 1 of 1 runs", self.show())
        self.log("2.log", result("short-01", "fail", 1001))
        self.assertIn("start of the tenth yard: FAIL, 1 of 2 runs", self.show())

    def test_a_part_is_given_up_when_the_desktop_is_gone(self) -> None:
        begun: list[str] = []

        class Run:
            def __init__(self, machine: object, plan: dict) -> None:
                self.name = plan["name"]

            def go(self) -> dict:
                begun.append(self.name)
                return {"name": self.name, "verdict": "passed", "unplanned_memory_end": None if self.name.startswith("quiet") else unplanned}

        stop = {"yard": "pretend-1"}
        for gone, unplanned, begins, code in (([], None, ["long-1", "short-01"], 0), (["shell"], None, ["long-1"], 1), ([], stop, ["long-1"], 5)):
            begun.clear()
            with self.subTest(gone=gone, unplanned=unplanned), contextlib.redirect_stdout(io.StringIO()) as out, unittest.mock.patch.multiple(
                    runs, Run=Run, Machine=unittest.mock.Mock(), call=unittest.mock.Mock(), say=print,
                    desktop_gone=lambda gone=gone: gone, not_as_promised=lambda _: None, meminfo=lambda: {"MemTotal": 16000}), \
                    unittest.mock.patch.object(runs.controls, "why_not_disposable_vm", return_value=None), \
                    unittest.mock.patch.object(runs.observe, "stay_in_memory", return_value=True), \
                    unittest.mock.patch.object(runs.subprocess, "run"), unittest.mock.patch.object(runs.signal, "signal"), \
                    unittest.mock.patch.object(runs.time, "sleep"):
                runs.Machine.return_value = unittest.mock.Mock(shared=1.0, line=1.0, part=1.0)
                args = unittest.mock.Mock(runs=["long-1", "short-01"], commit="a", downloads=None)
                self.assertEqual(runs.do(args), code)
            self.assertEqual([name for name in begun if not name.startswith("quiet")], begins)
            self.assertEqual("Not begun: short-01" in out.getvalue(), bool(gone))

    def test_a_trial_that_names_the_files_is_not_begun_on_others(self) -> None:
        """A trial may run anywhere. But whoever names the files of the program wants them compared."""
        for name, tree, code in (("trial-work", "t", 3), ("long-1", None, 3), ("trial-work", None, "begun")):
            with self.subTest(name=name, tree=tree), contextlib.redirect_stderr(io.StringIO()), unittest.mock.patch.multiple(
                    runs, not_as_promised=lambda _: "other files"), \
                    unittest.mock.patch.object(runs.controls, "why_not_disposable_vm", return_value=None), \
                    unittest.mock.patch.object(runs.signal, "signal", side_effect=InterruptedError("begun")):
                try:
                    came = runs.do(unittest.mock.Mock(runs=[name], tree=tree))
                except InterruptedError as error:
                    came = str(error)
                self.assertEqual(came, code)

    def test_a_part_never_takes_longer_than_its_time(self) -> None:
        found: dict[str, list[dict]] = {}
        parts = 0
        while names := runs.missing(found, 180):
            parts += 1
            self.assertLessEqual(runs.MINUTES_AROUND + sum(runs.BY_NAME[name]["minutes"] for name in names), 180)
            found.update({name: [{"verdict": "passed"}] for name in names})
        self.assertEqual(len(found), len(runs.ALL))
        self.assertLessEqual(parts, 6)

    def test_the_evidence_comes_back_out_of_the_log(self) -> None:
        folder = self.top / "short-07"
        folder.mkdir()
        content = {"plan.json": b"{}", "kernel.jsonl": bytes(range(256)) * 200}
        for name, data in content.items():
            (folder / name).write_bytes(data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            print("something else")
            runs.send_evidence(folder)
        self.log("x.log", out.getvalue())
        self.assertEqual(runs.unpack(self.top / "x.log", self.top / "back"), ["short-07"])
        for name, data in content.items():
            self.assertEqual((self.top / "back/short-07" / name).read_bytes(), data)
        # A part that is missing is no evidence.
        lines = out.getvalue().splitlines(keepends=True)
        self.log("y.log", "".join(line for line in lines if not re.match(r"EVIDENCE short-07 1/", line)))
        self.assertEqual(runs.unpack(self.top / "y.log", self.top / "again"), [])

    def test_what_the_log_says_is_found(self) -> None:
        out = {"schema_version": 1, "data": {"run_id": "x", "reason": "memory-limit-exceeded", "exit_code": 125}, "error": None}
        self.assertEqual(runs.what_it_says(json.dumps(out)), {"reason": "memory-limit-exceeded", "memory_cause": None})
        out["data"]["memory_cause"] = "for-computer"  # type: ignore[index]
        self.assertEqual(runs.what_it_says(json.dumps(out))["memory_cause"], "for-computer")
        for bad in ("", "[]", '{"schema_version": 1, "data": null}', '{"reason": "command-exited"}'):
            said = runs.what_it_says(bad, "refused")
            self.assertEqual((said["reason"], said["error"]), (None, "refused"))

    def test_it_starts_nowhere_but_in_a_throwaway_machine(self) -> None:
        self.assertIsNotNone(runs.controls.why_not_disposable_vm(False, "kvm"))
        self.assertIsNotNone(runs.controls.why_not_disposable_vm(True, None))


class TurnsOnAProcessor(unittest.TestCase):
    """The watchers of programs that are ready and get no turn, with made-up numbers."""

    ROW = {"thread": "7", "name": "python3"}

    def test_only_a_wait_without_a_new_turn_counts(self) -> None:
        look = turns.Turns()
        self.assertEqual(look.look(10.0, {("7", "41"): self.ROW}), [])
        self.assertEqual(look.look(10.2, {("7", "41"): self.ROW}), [])
        self.assertEqual(look.look(12.5, {("7", "42"): self.ROW}), [{**self.ROW, "from": 10.0, "long": 2.5}])
        self.assertEqual(look.look(12.7, {}), [], "0.2 seconds are an ordinary wait")

    def test_what_was_noted_for_a_wait_stays_with_it(self) -> None:
        look = turns.Turns()
        look.look(10.0, {("7", "41"): self.ROW})
        next(iter(look.since.values()))["queue"] = {"load.weight": "2"}
        look.look(11.5, {("7", "41"): self.ROW})
        self.assertEqual(look.look(12.0, {})[0]["queue"], {"load.weight": "2"})
        self.assertNotIn("queue", self.ROW)

    def test_the_numbers_are_of_this_group_on_this_processor(self) -> None:
        def part(processor: int, group: str, weight: int) -> str:
            return f"cfs_rq[{processor}]:{group}\n  .avg_vruntime : 5.5\n  .throttled : 0\n  .se->vruntime : 99.25\n  .se->load.weight : {weight}\n"
        dump = "\n" + "\n".join((part(1, "/a", 7), part(2, "/a/b", 8), part(2, "/a", 2), part(2, "/", 9)))
        self.assertEqual(turns.queue_of(dump, 2, "/a"), {"load.weight": "2", "vruntime": "99.25", "avg_vruntime": "5.5", "throttled": "0"})
        self.assertEqual(turns.queue_of(dump, 3, "/a"), {})

    def test_the_last_line_says_that_it_looked_until_the_end(self) -> None:
        with tempfile.TemporaryDirectory(dir=made_up._test_root()) as folder:
            for stop, last in ((None, "end"), (SystemExit, "end"), (KeyboardInterrupt, "end"), (ValueError, "begin")):
                with self.subTest(stop), contextlib.suppress(SystemExit, KeyboardInterrupt, ValueError):
                    with turns.Lines(Path(folder) / "out"):
                        if stop:
                            raise stop
                lines = judge_runs.read_lines(Path(folder) / "out")
                self.assertEqual((lines[0]["what"], lines[-1]["what"]), ("begin", last))

    def test_a_name_with_brackets_and_spaces(self) -> None:
        line = "7 (a) R (b) " + " ".join(["S", *(str(number) for number in range(4, 53))])
        self.assertEqual(turns.state(line), ("a) R (b", "S", 39))

    def test_the_thread_never_sleeps_in_step_with_the_limit(self) -> None:
        naps = [turns.nap() for _ in range(200)]
        self.assertGreater(max(naps) - min(naps), 0.05)
        self.assertTrue(all(0.05 <= one <= 0.15 for one in naps))

    def test_it_refuses_a_computer_that_somebody_uses(self) -> None:
        for given, machine in ((["two-processors"], "kvm"), (["--throwaway-machine", "two-processors"], None)):
            with (unittest.mock.patch.object(sys, "argv", ["turns.py", *given]), contextlib.redirect_stderr(io.StringIO()),
                  unittest.mock.patch.object(turns.controls, "detect_vm", lambda machine=machine: machine), unittest.mock.patch.object(turns.os, "geteuid", lambda: 0),
                  unittest.mock.patch.object(turns, "two_processors", lambda seconds: self.fail("it has started"))):
                with self.assertRaises(SystemExit) as end:
                    turns.main()
                self.assertEqual(end.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
