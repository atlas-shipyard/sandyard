#!/usr/bin/env python3
"""Tests of tests/release/measure.py with made-up records. Nothing here measures or starts a yard."""

from __future__ import annotations

import contextlib
import copy
import errno
import gzip
import hashlib
import importlib.util
import io
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().with_name("measure.py")
SPEC = importlib.util.spec_from_file_location("sandyard_measure", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
measure = importlib.util.module_from_spec(SPEC)
sys.modules["sandyard_measure"] = measure
SPEC.loader.exec_module(measure)

MS, MIB = measure.MS, measure.MIB
SECOND = 10**9
CPUS = 8
T0 = 1_800_000_000 * SECOND
NEW = {"commit": "a" * 40, "archive_sha256": "1" * 64, "sandyard_sha256": "2" * 64, "wall_sha256": "3" * 64}
OLD = {"commit": "b" * 40, "archive_sha256": "4" * 64, "sandyard_sha256": "5" * 64, "wall_sha256": "6" * 64}
DEBIAN = {"system": "debian-13-server", "source_tree": "c" * 40, "versions": {"new": NEW}, "problems": []}
UBUNTU = {"system": "ubuntu-24.04", "source_tree": "c" * 40, "versions": {"new": NEW, "old": OLD}, "problems": []}


def advance(look: dict, seconds: float, *, busy: int = 0, steal: int = 0, foreign: int = 0, **pressure: int) -> dict:
    """The look after so many seconds. busy, steal and foreign are millionths of all processors."""
    ns = int(seconds * SECOND)
    new = copy.deepcopy(look)
    new["time_ns"] += ns
    total = CPUS * ns // measure.TICK_NS
    taken, used = (-(-total * part // 10**6) for part in (steal, busy))  # rounded up, so one millionth is seen
    new["ticks"]["total"] += total
    new["ticks"]["steal"] += taken
    new["ticks"]["idle"] += total - taken - used
    new["foreign_us"] += CPUS * ns // 1000 * foreign // 10**6
    for name, millionths in pressure.items():
        new["pressure_us"][name] += ns // 1000 * millionths // 10**6
    return new


def first_look(time_ns: int) -> dict:
    return {"time_ns": time_ns, "cpus": CPUS, "load": "0.10 0.20 0.30 1/200 999", "foreign_us": 5_000_000,
            "own": "/system.slice/job.service", "uid": 7,
            "ours_us": dict.fromkeys([*measure.OURS, measure.MEASURING, measure.KERNEL, measure.ENDED], 5000),
            "groups": {"system.slice": 9_000_000, "system.slice/cron.service": 1_000_000},
            "pressure_us": {"cpu": 1000, "io": 2000, "memory": 3000},
            "ticks": {"total": 10**8, "idle": 9 * 10**7, "steal": 1000}}


def looks(begin_ns: int, seconds: float, before: dict | None = None, during: dict | None = None) -> list[dict]:
    a = first_look(begin_ns)
    b = advance(a, 10, **(before or {}))
    # What a series of Sandyard makes itself: much load and pressure. It must not count.
    c = advance(b, seconds, **{"busy": 400_000, "cpu": 300_000, "io": 500_000, "memory": 100_000, **(during or {})})
    return [a, b, c]


def decimal(ns: int) -> str:
    return f"{ns // SECOND}.{ns % SECOND:09}"


def start_rows(added: list[int], salt: int) -> list[list[str]]:
    rows = []
    for n, ns in enumerate(added, 1):
        direct = MS + salt * 1000 + n  # all different, as real times are
        rows.append([str(n), *(decimal(t) for t in (direct, direct + MS, direct + ns, direct + ns + 100 * MS))])
    return rows


def memory_rows(values: list[int]) -> list[list[str]]:
    return [[str(n), str(value)] for n, value in enumerate(values, 1)]


def record(kind: str, block: int, wanted: dict, values: dict[str, list[int]], *, begin: int | None = None,
           before: dict | None = None, during: dict | None = None, run: str = "run-1") -> dict:
    begin = T0 + block * 1000 * SECOND + (500 * SECOND if kind == "memory" else 0) if begin is None else begin
    series = []
    for place, version in enumerate(measure.order(block, "old" in wanted["versions"])):
        length = 12 if kind == "start" else 140
        rows = (start_rows(values[version], block * 100 + place * 50 + begin % 1000) if kind == "start"
                else memory_rows(values[version]))
        series.append({"version": version, "identity": wanted["versions"][version], "samples": rows, "error": None, "planted": None,
                       "looks": looks(begin + place * 200 * SECOND, length, before, during)})
    return {"format": measure.FORMAT, "run": run, "trial": False, "system": wanted["system"],
            "pretty": "A system", "kernel": "6.1", "arch": "x86_64", "virtual": "none", "kvm": False,
            "memory_bytes": 12 << 30, "source_tree": wanted["source_tree"], "kind": kind, "block": block, "series": series}


def whole(kind: str, wanted: dict, **values: list[int]) -> list[dict]:
    """All blocks of one kind from 100 or 20 values for each version."""
    size = measure.SAMPLES[kind]
    return [record(kind, block, wanted, {v: x[(block - 1) * size:block * size] for v, x in values.items()})
            for block in range(1, measure.BLOCKS + 1)]


def logged(records: list[dict]) -> list[dict]:
    """All lines of the runs that measured these blocks, one run after the other."""
    runs: dict[str, list[dict]] = {}
    for one in records:
        runs.setdefault(one["run"], []).append(one)
    result = []
    for run, blocks in runs.items():
        blocks.sort(key=lambda one: measure.span(one)[0])
        same = {"format": measure.FORMAT, "run": run, "trial": all(one.get("trial") for one in blocks)}
        plan = list(dict.fromkeys(f"{one['kind']}:{one['block']}" for one in blocks))
        begin, end = measure.span(blocks[0])[0] - SECOND, max(measure.span(one)[1] for one in blocks) + 10 * SECOND
        lines = [{**same, "kind": "begin", "time_ns": begin, "plan": plan, "tries": 3}, *blocks,
                 {**same, "kind": "end", "time_ns": end, "error": None}]
        result += [{**one, "number": number} for number, one in enumerate(lines)]
    return result


def verdicts(lines: list[dict], wanted: dict, watched: list[dict] | None = None, **more) -> dict[str, dict]:
    records, damaged = measure.from_log("\n".join(measure.to_line(one) for one in lines))
    return measure.judge(records, damaged, wanted, [watched] if watched else [], **more)[0]


def verdict(kind: str, records: list[dict], wanted: dict, watched: list[dict] | None = None) -> dict:
    """The verdict on one kind. Good blocks of the other kind stand beside it, as a full run has both."""
    if records and all(one["kind"] == kind for one in records):
        other, good = {"start": ("memory", GOOD_MEMORY), "memory": ("start", GOOD_START)}[kind]
        same = {name: records[-1][name] for name in ("virtual", "trial")}
        records = [*records, *({**one, **same} for one in whole(other, wanted, **{name: list(good) for name in wanted["versions"]}))]
    return verdicts(logged(records), wanted, watched)[kind]


GOOD_START = [200 * MS] * 100
GOOD_MEMORY = [42 * MIB] * 20


class Limits(unittest.TestCase):
    def check(self, kind: str, wanted: dict, expected: str, word: str | None = None, **values: list[int]) -> None:
        for name in values:
            random.Random(7).shuffle(values[name])  # the judge has to sort
        result = verdict(kind, whole(kind, wanted, **values), wanted)
        self.assertEqual(result["verdict"], expected, result)
        self.assertEqual(len(result["exceeded"]), 0 if word is None else 1, result)
        if word:
            self.assertIn(word, result["exceeded"][0])

    def test_the_sizes_are_those_of_a_full_measurement(self) -> None:
        self.assertEqual((measure.BLOCKS * measure.SAMPLES["start"], measure.BLOCKS * measure.SAMPLES["memory"]), (100, 20))
        self.assertEqual((measure.START_MEDIAN_NS, measure.START_P95_NS, measure.START_GROWTH_NS),
                         (400_000_000, 500_000_000, 50_000_000))
        self.assertEqual((measure.MEMORY_MEDIAN, measure.MEMORY_GROWTH), (47_185_920, 3_145_728))

    def test_start_median(self) -> None:
        self.check("start", DEBIAN, "passed", new=[400 * MS] * 50 + [450 * MS] * 50)
        self.check("start", DEBIAN, "failed", "median", new=[400 * MS] * 49 + [400 * MS + 1] + [450 * MS] * 50)

    def test_start_95th(self) -> None:
        self.check("start", DEBIAN, "passed", new=[300 * MS] * 94 + [500 * MS] + [900 * MS] * 5)
        self.check("start", DEBIAN, "failed", "95th", new=[300 * MS] * 94 + [500 * MS + 1] + [900 * MS] * 5)

    def test_start_growth(self) -> None:
        self.check("start", UBUNTU, "passed", old=[200 * MS] * 100, new=[250 * MS] * 100)
        self.check("start", UBUNTU, "failed", "growth", old=[200 * MS] * 100, new=[250 * MS + 1] * 100)

    def test_a_small_growth_does_not_hide_an_absolute_limit(self) -> None:
        self.check("start", UBUNTU, "failed", "median of", old=[399 * MS] * 100, new=[400 * MS + 1] * 100)
        self.check("memory", UBUNTU, "failed", "median of", old=[44 * MIB] * 20, new=[45 * MIB + 1] * 20)

    def test_memory_median(self) -> None:
        self.check("memory", DEBIAN, "passed", new=[45 * MIB] * 11 + [60 * MIB] * 9)
        # The two middle readings count, so one byte in one of them is over the limit.
        self.check("memory", DEBIAN, "failed", "median", new=[45 * MIB] * 10 + [45 * MIB + 1] * 10)
        self.check("memory", DEBIAN, "passed", new=[44 * MIB] * 10 + [46 * MIB] * 10)

    def test_memory_growth(self) -> None:
        self.check("memory", UBUNTU, "passed", old=[40 * MIB] * 20, new=[43 * MIB] * 20)
        self.check("memory", UBUNTU, "failed", "growth", old=[40 * MIB] * 20, new=[43 * MIB] * 10 + [43 * MIB + 1] * 10)

    def test_the_direct_time_is_taken_off(self) -> None:
        series = record("start", 1, DEBIAN, {"new": [7 * MS] * 20})["series"][0]
        self.assertEqual(measure.values_of("start", series), [7 * MS] * 20)
        series["samples"][3][1:] = ["0.300000000", "0.300000000", "0.290000000", "0.400000000"]
        self.assertEqual(measure.values_of("start", series)[3], -10 * MS)


class NeverAPass(unittest.TestCase):
    def refused(self, records: list[dict], word: str, kind: str = "start", wanted: dict = DEBIAN,
                watched: list[dict] | None = None) -> None:
        result = verdict(kind, records, wanted, watched)
        self.assertEqual(result["verdict"], "no result", result)
        self.assertTrue(any(word in problem for problem in result["problems"]), (word, result["problems"]))
        self.assertEqual((result["numbers"], result["exceeded"]), ([], []))

    def setUp(self) -> None:
        self.start = whole("start", DEBIAN, new=GOOD_START)
        self.memory = whole("memory", DEBIAN, new=GOOD_MEMORY)
        self.assertEqual(verdict("start", self.start, DEBIAN)["verdict"], "passed")
        self.assertEqual(verdict("memory", self.memory, DEBIAN)["verdict"], "passed")

    def test_nothing_or_a_missing_block(self) -> None:
        self.refused([], "block 1 is missing")
        self.refused(self.start[:4], "block 5 is missing")
        self.refused(self.memory[1:], "block 1 is missing", "memory")
        # The other kind does not fill the gap.
        self.refused(self.memory, "block 1 is missing")

    def test_a_short_or_repeated_or_reordered_series(self) -> None:
        for kind, records in (("start", self.start), ("memory", self.memory)):
            rows = records[2]["series"][0]["samples"]
            good = list(rows)
            for bad in (good[:-1], good + [good[-1]], good[:-1] + [good[0]], good[::-1], [], None):
                records[2]["series"][0]["samples"] = bad
                self.refused(records, "", kind)
                self.assertEqual(verdict(kind, records, DEBIAN)["verdict"], "no result")

    def test_the_same_times_twice(self) -> None:
        self.start[3]["series"][0]["samples"] = self.start[1]["series"][0]["samples"]
        self.refused(self.start, "same sample is there twice")

    def test_a_block_twice_or_under_another_number(self) -> None:
        self.refused(self.start + [self.start[0]], "overlap in time")
        self.memory[4] = {**self.memory[0], "block": 5}
        self.refused(self.memory, "overlap in time", "memory")

    def test_an_unreadable_sample(self) -> None:
        good = self.start[1]["series"][0]["samples"][4]
        for bad in ("", "0.2", "x.000000001", "-0.000000001", "0.0000000001", "1e3", None, 0.25):
            self.start[1]["series"][0]["samples"][4] = [*good[:3], bad, good[4]]
            self.refused(self.start, "")
        for bad in ("0", "-5", "many", None):
            self.memory[1]["series"][0]["samples"][1][1] = bad
            self.refused(self.memory, "", "memory")

    def test_a_clock_that_was_changed(self) -> None:
        row = self.start[1]["series"][0]["samples"][4]
        row[3], row[4] = "9.000000000", "0.400000000"
        self.refused(self.start, "did not start between")

    def test_yards_that_were_not_idle_long_enough(self) -> None:
        series = self.memory[2]["series"][0]
        series["looks"] = looks(series["looks"][0]["time_ns"], 119)
        self.refused(self.memory, "not idle for 30 seconds", "memory")

    def test_a_failed_run_is_not_replaced(self) -> None:
        failed = copy.deepcopy(self.start[0])
        failed["series"][0].update(samples=[], error="exit 101")
        later = record("start", 1, DEBIAN, {"new": GOOD_START[:20]}, begin=T0 + 9000 * SECOND, run="run-2")
        self.refused([failed, *self.start[1:], later], "a run failed: exit 101")

    def test_a_trial(self) -> None:
        for one in self.start:
            one["trial"] = True
        self.refused(self.start, "it is a trial")
        # A short trial says nothing else, and with a part of a trial nothing is left.
        self.assertEqual(verdict("start", self.start[:1], DEBIAN)["problems"], ["it is a trial, which proves nothing"])
        for one in self.start[1:]:
            one["trial"] = False
        self.refused(self.start, "only a part of it is a trial")
        # Without the word it could have been one.
        self.start[0]["trial"] = False
        del self.start[1]["trial"]
        self.refused(self.start, "not exactly its fields: ['trial']")

    def test_another_candidate(self) -> None:
        for key in NEW:
            records = copy.deepcopy(self.start)
            records[2]["series"][0]["identity"][key] = "9" * len(NEW[key])
            self.refused(records, "another candidate")
        self.start[2]["source_tree"] = "d" * 40
        self.refused(self.start, "other files")

    def test_an_archive_that_does_not_fit(self) -> None:
        wanted = {**DEBIAN, "problems": ["the archive was not built from commit x"]}
        self.refused(self.start, "was not built from", wanted=wanted)

    def test_another_system_or_computer(self) -> None:
        records = copy.deepcopy(self.start)
        records[0]["system"] = "debian-13-desktop"
        self.refused(records, "measured on debian-13-desktop")
        records = copy.deepcopy(self.start)
        records[0]["kernel"] = "6.2"
        self.refused(records, "different computers")
        self.start[0]["kvm"] = True
        self.refused(self.start, "the machine had KVM")

    def test_versions_not_in_turns(self) -> None:
        records = whole("start", UBUNTU, new=GOOD_START, old=GOOD_START)
        self.assertEqual(verdict("start", records, UBUNTU)["verdict"], "passed")
        self.assertEqual([[s["version"] for s in r["series"]] for r in records[:2]], [["old", "new"], ["new", "old"]])
        turned = copy.deepcopy(records)
        turned[0]["series"].reverse()
        self.refused(turned, "in turns", wanted=UBUNTU)
        alone = copy.deepcopy(records)
        alone[0]["series"].pop()
        self.refused(alone, "in turns", wanted=UBUNTU)
        swapped = copy.deepcopy(records)
        for series in swapped[0]["series"]:
            series["version"] = {"new": "old", "old": "new"}[series["version"]]
        self.refused(swapped, "another candidate", wanted=UBUNTU)

    def test_a_damaged_line(self) -> None:
        given = logged(self.start + self.memory)
        lines = [measure.to_line(one) for one in given]
        records, damaged = measure.from_log("=== step 1\n" + "\n".join(lines) + "\nthe end\n")
        self.assertEqual((records, damaged), (given, []))
        for bad in (lines[1][:-40], lines[1].replace("0.2", "0.1", 1), "x" + lines[1], measure.PREFIX):
            records, damaged = measure.from_log("\n".join([bad, *lines]))
            self.assertEqual((len(records), len(damaged)), (12, 1), bad)
            for result in measure.judge(records, damaged, DEBIAN, [])[0].values():
                self.assertEqual(result["verdict"], "no result")

    def test_records_of_nonsense(self) -> None:
        for bad in ({}, [], 7, None, "start", {"kind": "start"}, {"kind": "other"}, {"kind": ["start"]},
                    {**self.start[0], "series": []}, {**self.start[0], "block": 6}, {**self.start[0], "block": "1"},
                    {**self.start[0], "virtual": None}):
            for result in verdicts([*logged(self.start + self.memory), bad], DEBIAN).values():
                self.assertEqual(result["verdict"], "no result", bad)
                self.assertIn("line 13 of a log holds a damaged record", result["problems"][0])


class Quiet(unittest.TestCase):
    def test_the_look_before_at_each_limit(self) -> None:
        limits = {"busy": measure.BEFORE_BUSY, "cpu": measure.BEFORE_PRESSURE, "io": measure.BEFORE_PRESSURE,
                  "memory": measure.BEFORE_PRESSURE}
        for name, thousandths in limits.items():
            self.assertEqual(measure.disturbance(looks(T0, 12, {name: thousandths * 1000})), [], name)
            reasons = measure.disturbance(looks(T0, 12, {name: thousandths * 1000 + 1}))
            self.assertEqual(len(reasons), 1, (name, reasons))
            self.assertIn("before the series", reasons[0])

    def test_the_series_at_each_limit(self) -> None:
        for name, thousandths, word in (("steal", measure.DURING_STEAL, "taken away"),
                                        ("foreign", measure.DURING_FOREIGN, "other programs")):
            self.assertEqual(measure.disturbance(looks(T0, 12, None, {name: thousandths * 1000})), [], name)
            reasons = measure.disturbance(looks(T0, 12, None, {name: thousandths * 1000 + 1}))
            self.assertEqual(len(reasons), 1, (name, reasons))
            self.assertIn(word, reasons[0])

    def test_a_short_look_before_is_not_quiet(self) -> None:
        a = first_look(T0)
        b = advance(a, 9.9)
        self.assertIn("too short", measure.disturbance([a, b, advance(b, 12)])[0])

    def test_what_sandyard_uses_itself_is_no_disturbance(self) -> None:
        everything = {"busy": 990_000, "cpu": 10**6, "io": 10**6, "memory": 10**6}
        self.assertEqual(measure.disturbance(looks(T0, 12, None, everything)), [])

    def test_counters_that_go_backwards(self) -> None:
        a, b, c = looks(T0, 12)
        with self.assertRaises(measure.Unreadable):
            measure.disturbance([a, c, b])
        with self.assertRaises(measure.Unreadable):
            measure.disturbance([a, a, c])
        for name in ("total", "idle", "steal"):
            late = copy.deepcopy(c)
            late["ticks"][name] = b["ticks"][name] - 1
            with self.assertRaises(measure.Unreadable, msg=name):
                measure.disturbance([a, b, late])
        # Two readings one after the other may differ by a hair, but not by more.
        late = copy.deepcopy(c)
        late["foreign_us"] = b["foreign_us"] - measure.HAIR_US
        self.assertEqual(measure.disturbance([a, b, late]), [])
        late["foreign_us"] -= 1
        with self.assertRaises(measure.Unreadable):
            measure.disturbance([a, b, late])

    def test_looks_that_do_not_belong_together(self) -> None:
        a, b, c = looks(T0, 12)
        for change in ({"cpus": 9}, {"uid": 8}, {"own": "/other"},
                       {"ticks": {**c["ticks"], "idle": c["ticks"]["idle"] + 5000}}):
            with self.assertRaises(measure.Unreadable, msg=str(change)):
                measure.disturbance([a, b, {**c, **change}])

    def test_a_clock_that_was_set(self) -> None:
        a, b, c = looks(T0, 12)
        for seconds in (-5, 5, 5000):
            late = {**c, "time_ns": c["time_ns"] + seconds * SECOND}
            self.assertEqual(measure.disturbance([a, b, late]), ["the clock was changed during the series"])
            early = {**a, "time_ns": a["time_ns"] - seconds * SECOND}
            self.assertIn("the clock was changed before the series", measure.disturbance([early, b, c]))

    def test_a_disturbed_block_is_no_result_and_never_a_failure(self) -> None:
        for added in (200 * MS, 5000 * MS):  # good or terrible: the same answer
            records = whole("start", DEBIAN, new=[added] * 100)
            records[2] = record("start", 3, DEBIAN, {"new": [added] * 20}, during={"steal": 500_000})
            result = verdict("start", records, DEBIAN)
            self.assertEqual(result["verdict"], "no result")
            self.assertEqual(result["problems"], ["block 3 was disturbed each time"])

    def test_only_its_own_block_is_measured_again(self) -> None:
        records = whole("start", DEBIAN, new=GOOD_START)
        records[2] = record("start", 3, DEBIAN, {"new": [900 * MS] * 20}, during={"foreign": 500_000})
        again = record("start", 3, DEBIAN, {"new": GOOD_START[:20]}, begin=T0 + 9000 * SECOND + 7, run="run-2")
        result = verdict("start", [*records, again], DEBIAN)
        self.assertEqual(result["verdict"], "passed", result)
        # What was left out stays visible, with its values.
        self.assertTrue(any("900.0 ms" in line and "DISTURBED" in line for line in result["blocks"]), result["blocks"])

    def test_a_quiet_block_cannot_be_replaced(self) -> None:
        for first in (900 * MS, 200 * MS):
            records = whole("start", DEBIAN, new=GOOD_START)
            records[2] = record("start", 3, DEBIAN, {"new": [first] * 20})
            for how in ({}, {"foreign": 500_000}):
                again = record("start", 3, DEBIAN, {"new": GOOD_START[:20]}, begin=T0 + 9000 * SECOND + 7, during=how, run="run-2")
                result = verdict("start", [*records, again], DEBIAN)
                self.assertEqual(result["verdict"], "no result")
                self.assertIn("block 3 was measured again after a quiet series", result["problems"])

    def test_the_values_never_change_what_counts_as_disturbed(self) -> None:
        chance = random.Random(1)
        for during in ({}, {"steal": 6_000}, {"foreign": 21_000}):
            answers = set()
            for _ in range(20):
                values = {"new": [chance.randrange(1, 9 * SECOND) for _ in range(20)]}
                answers.add(tuple(measure.why_disturbed(record("start", 1, DEBIAN, values, during=during), [])))
            self.assertEqual(len(answers), 1)
            self.assertEqual(answers == {()}, not during)

    def test_measuring_again_depends_only_on_the_looks(self) -> None:
        def tries(steals: list[int], added: int) -> tuple[bool, int]:
            left, printed = list(steals), []

            def run_series(kind: str, version: str) -> dict:
                during = {"steal": left.pop(0)}
                return record(kind, 1, DEBIAN, {"new": [added] * 20}, during=during)["series"][0]
            good = measure.measure_block({"kind": "start", "block": 1}, False, run_series, printed.append)
            return good, len(printed)

        for added in (MS, 200 * MS, 8000 * MS):
            self.assertEqual(tries([0], added), (True, 1))
            self.assertEqual(tries([500_000, 0], added), (True, 2))
            self.assertEqual(tries([500_000] * 3, added), (False, 3))

    def test_a_failed_run_ends_the_measuring_after_its_record(self) -> None:
        printed: list[dict] = []
        broken = {**record("start", 1, DEBIAN, {"new": GOOD_START[:20]})["series"][0], "error": "exit 101"}
        with self.assertRaisesRegex(SystemExit, "exit 101"):
            measure.measure_block({"kind": "start", "block": 1}, False, lambda *_: broken, printed.append)
        self.assertEqual(len(printed), 1)


def host(begin_ns: int, seconds: int, foreign: int = 0, step: int = 2, names: tuple[str, ...] = ("vm-1.scope",)) -> list[dict]:
    """Looks at a computer with 32 processors. foreign is in millionths of all of them."""
    return [{"time_ns": begin_ns + n * SECOND, "cpus": 32, "load": "1.00 1.00 1.00 1/9 9",
             "pressure_us": {"cpu": n, "io": n, "memory": n},
             "cpu_us": n * 4_000_000 + n * 32 * foreign, "machines": {name: n * 4_000_000 // len(names) for name in names}}
            for n in range(0, seconds, step)]


class AroundTheMachine(unittest.TestCase):
    def setUp(self) -> None:
        self.records = whole("start", DEBIAN, new=GOOD_START)
        for one in self.records:
            one["virtual"] = "kvm"
        self.begin = T0 + 900 * SECOND

    def result(self, watched: list[dict]) -> dict:
        return verdict("start", self.records, DEBIAN, watched)

    def test_at_the_limit_and_over_it(self) -> None:
        limit = measure.HOST_FOREIGN * 1000
        self.assertEqual(self.result(host(self.begin, 5200, limit))["verdict"], "passed")
        result = self.result(host(self.begin, 5200, limit + 1))
        self.assertEqual(result["verdict"], "no result")
        self.assertIn("of the computer around the machine", result["blocks"][0])

    def test_without_a_watch_or_with_a_gap(self) -> None:
        for watched in ([], host(self.begin, 3000), host(self.begin, 5000, step=11),
                        [one for one in host(self.begin, 5000) if not 1101 < (one["time_ns"] - T0) // SECOND < 1115 + 900]):
            result = self.result(watched)
            self.assertEqual(result["verdict"], "no result")
            self.assertTrue(any("not watched" in line for line in result["blocks"]), result)

    def test_another_machine_or_none(self) -> None:
        for names in (("vm-1.scope", "vm-2.scope"), ()):
            watched = host(self.begin, 5000)
            for one in watched[60:70]:
                one["machines"] = dict.fromkeys(names, 0)
            result = self.result(watched)
            self.assertEqual(result["verdict"], "no result")
            self.assertTrue(any("not exactly this one machine" in line for line in result["blocks"]), result)

    def test_an_unreadable_look_is_named(self) -> None:
        good = host(self.begin, 10)
        text = "\n".join(json.dumps(one) for one in good)
        self.assertEqual(measure.read_watch(text), (good, []))
        for bad in ('{"time_ns": 5}', "[]", "7", '{"time', "", "[" * 100_000, json.dumps(good[-1])):
            found, problems = measure.read_watch(f"{text}\n{bad}\n")
            self.assertEqual((found, len(problems)), (good, 1), bad[:20])
        self.assertEqual(measure.read_watch(""), ([], ["a watch is empty"]))


class Groups(unittest.TestCase):
    """Made-up control groups. The numbers of a group hold those of the groups in it."""

    MANAGER = "user.slice/user-7.slice/user@7.service"

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "cpu.stat").write_text("usage_usec 0\n")
        for name in measure.OURS:
            self.use(name, 1000)
        self.use("system.slice/job.service", 1000)

    def use(self, name: str, us: int) -> None:
        """This group uses so much, and with it all groups above it."""
        group = self.root / name.replace("MANAGER", self.MANAGER)
        while True:
            group.mkdir(parents=True, exist_ok=True)
            (group / "cpu.stat").write_text(f"usage_usec {measure.usage(group) + us}\nuser_usec 1\n")
            if group == self.root:
                return
            group = group.parent

    def end(self, name: str) -> None:
        shutil.rmtree(self.root / name.replace("MANAGER", self.MANAGER))

    def count(self, own: str = "/system.slice/job.service") -> tuple[dict[str, int], int]:
        return measure.our_usage(7, own, self.root)

    def test_the_list_is_fixed_and_each_name_has_a_reason(self) -> None:
        # Change this list only before a measurement, and only for something that Sandyard causes.
        self.assertEqual(sorted(measure.OURS), [
            "MANAGER/app.slice/app-sandyard\\x2doffline.slice", "MANAGER/app.slice/dbus-broker.service",
            "MANAGER/app.slice/dbus.service", "MANAGER/init.scope", "MANAGER/sandyard.slice",
            "MANAGER/session.slice/dbus-broker.service", "MANAGER/session.slice/dbus.service", "init.scope",
            "system.slice/dbus-broker.service", "system.slice/dbus.service", "system.slice/systemd-journald.service"])
        for name, reason in measure.OURS.items():
            self.assertGreater(len(reason.split()), 3, name)

    def test_what_sandyard_causes_is_named_and_not_foreign(self) -> None:
        self.assertEqual(self.count()[1], 0)
        for name in [*measure.OURS, "system.slice/job.service"]:
            self.use(name, 70_000)
        (self.root / "cpu.stat").write_text(f"usage_usec {measure.usage(self.root) + 300}\n")
        ours, foreign = self.count()
        self.assertEqual(foreign, 0)
        self.assertEqual(ours, {**dict.fromkeys(measure.OURS, 71_000), measure.MEASURING: 71_000,
                                measure.ENDED: 0, measure.KERNEL: 300})
        # The slice of the yards ends with its last yard.
        self.end("MANAGER/sandyard.slice")
        ours, foreign = self.count()
        self.assertEqual((foreign, ours["MANAGER/sandyard.slice"], ours[measure.ENDED]), (0, 0, 71_000))

    def test_everything_else_is_foreign_wherever_it_runs(self) -> None:
        places = ["system.slice/planted.service", "MANAGER/app.slice/planted.service", "MANAGER/session.slice/shell.service",
                  "MANAGER/background.slice/a.service", "MANAGER/planted.slice/planted.service", "other.slice/a.service",
                  "user.slice/user-7.slice/session-3.scope", "user.slice/user-8.slice/user@8.service/sandyard.slice",
                  # Names that only look like ours.
                  "MANAGER/app.slice/sandyard.slice", "MANAGER/app.slice/app-sandyard\\x2dofflines.slice", "sandyard.slice"]
        for number, name in enumerate(places, 1):
            self.use(name, 10_000)
            self.assertEqual(self.count()[1], number * 10_000, name)
        # Also after its end.
        self.end("MANAGER/app.slice/planted.service")
        self.end("system.slice/planted.service")
        self.assertEqual(self.count()[1], len(places) * 10_000)

    def test_started_from_a_login(self) -> None:
        own = "user.slice/user-7.slice/session-3.scope"
        self.use(own, 5000)
        ours, foreign = self.count("/" + own)
        self.assertEqual((ours[measure.MEASURING], foreign), (5000, 1000))  # now the job is foreign
        for bad in ("/", "/user.slice", "/user.slice/user-7.slice", f"/{self.MANAGER}", f"/{self.MANAGER}/init.scope"):
            with self.assertRaises(RuntimeError):
                self.count(bad)

    def test_the_report_names_both(self) -> None:
        def seen() -> dict:
            return {"groups": measure.group_usage(7, self.root), "own": "/system.slice/job.service", "uid": 7,
                    "ours_us": self.count()[0]}
        a = seen()
        self.use("MANAGER/app.slice/planted.service", 7000)
        self.use("MANAGER/init.scope", 9000)
        b = seen()
        self.assertEqual(measure.used_most(measure.others(a, 7), measure.others(b, 7), 6),
                         f"{self.MANAGER}/app.slice/planted.service 7 ms")
        self.assertEqual(measure.used_most(a["ours_us"], b["ours_us"], 20), "init.scope 9 ms")

    def test_a_real_look_has_all_that_the_rule_needs(self) -> None:
        with mock.patch.object(measure, "our_usage", return_value=({}, 0)):
            a = measure.look()
            b = measure.look()
        self.assertEqual(set(a), set(first_look(0)))
        self.assertGreaterEqual(b["time_ns"], a["time_ns"])


class Watching(unittest.TestCase):
    """The watch on the computer around the machine, with made-up control groups."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.units = self.root / f"user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service/app.slice"
        for group in (self.root, self.units / "vm-1.scope", self.units / "vm-2.scope"):
            group.mkdir(parents=True, exist_ok=True)
            (group / "cpu.stat").write_text("usage_usec 5000\n")

    def looks(self, **patched) -> list[dict]:
        with mock.patch.object(measure, "CGROUPS", self.root):
            before = measure.host_look(["vm-*.scope"])
            with mock.patch.object(Path, patched["name"], autospec=True, side_effect=patched["how"]):
                return [before, measure.host_look(["vm-*.scope"])]

    def test_a_machine_that_ends_between_the_two_readings(self) -> None:
        def listed(folder: Path):
            found = [folder / name for name in os.listdir(folder)]
            shutil.rmtree(self.units / "vm-2.scope")
            return iter(found)

        real = Path.read_text

        def read(file: Path, *words, **more) -> str:
            if file.parent.name == "vm-2.scope":  # what the kernel says about a group that ended after open()
                raise OSError(errno.ENODEV, "No such device")
            return real(file, *words, **more)

        for name, how in (("read_text", read), ("iterdir", listed)):
            both = self.looks(name=name, how=how)
            self.assertEqual([one["machines"] for one in both], [{"vm-1.scope": 5000, "vm-2.scope": 5000}, {"vm-1.scope": 5000}])
            self.assertEqual(measure.read_watch("\n".join(map(json.dumps, both)))[1], [])

    def test_another_error_is_not_the_end_of_a_machine(self) -> None:
        real = Path.read_text

        def denied(file: Path, *words, **more) -> str:
            if file.parent.name == "vm-2.scope":
                raise PermissionError(errno.EACCES, "Permission denied")
            return real(file, *words, **more)
        with self.assertRaises(PermissionError):
            self.looks(name="read_text", how=denied)

    def test_it_ends_between_two_whole_lines(self) -> None:
        # The signal comes while the third line is being made.
        program = """if True:
            import importlib.util, json, os, signal, sys
            spec = importlib.util.spec_from_file_location("measure", sys.argv[1])
            measure = sys.modules["measure"] = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(measure)
            looks, wait = json.loads(sys.argv[3]), signal.sigtimedwait
            signal.sigtimedwait = lambda stops, seconds: wait(stops, 0)
            measure.time.sleep = lambda seconds: None
            def host_look(patterns):
                if len(looks) == 1:
                    os.kill(os.getpid(), getattr(signal, sys.argv[4]))
                return looks.pop(0)
            measure.host_look = host_look
            sys.exit(measure.main(["watch", "--machine", "x", "--out", sys.argv[2]]))
        """
        good = host(T0, 6)
        for name in ("SIGTERM", "SIGINT", "SIGHUP"):
            out = self.root / name
            done = subprocess.run([sys.executable, "-B", "-c", program, str(SCRIPT), str(out), json.dumps(good), name],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
            self.assertEqual((done.returncode, measure.read_watch(out.read_text())), (0, (good, [])), done.stdout)


class InPlace(unittest.TestCase):
    def test_the_wall_helper_of_the_system_counts(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            top = Path(folder)
            for name in ("sandyard", "sandyard-wall", "door"):
                (top / name).write_text(name.replace("door", "sandyard-wall"))
            run = mock.Mock(sha256=lambda path: hashlib.sha256(path.read_bytes()).hexdigest())
            run.door_helper_for_system.return_value = top / "door"
            bench = object.__new__(measure.Bench)
            bench.run, bench.os_id, bench.installed = run, "ubuntu", "new"
            bench.programs = {name: top / name for name in ("sandyard", "sandyard-wall")}
            bench.identities = {"new": {"sandyard_sha256": run.sha256(top / "sandyard"), "wall_sha256": run.sha256(top / "sandyard-wall")}}
            self.assertTrue(bench.in_place())
            for name in ("door", "sandyard-wall", "sandyard"):  # as if the other version were still there
                good = (top / name).read_text()
                (top / name).write_text("old")
                self.assertFalse(bench.in_place(), name)
                (top / name).write_text(good)

    def test_bench_install_uses_installer_for_archive(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            top = Path(folder)
            current = top / ".local/lib/sandyard/current"
            current.mkdir(parents=True)
            for name in ("sandyard", "sandyard-wall", "nono", "pixi"):
                (current / name).write_text(name)
            trial_inst = top / "trial/install.sh"
            archive = top / "trial/sandyard-aarch64-linux.tar.gz"
            run = mock.Mock()
            run.installer_for_archive.return_value = trial_inst
            bench = object.__new__(measure.Bench)
            bench.run, bench.os_id, bench.installed = run, "arch", None
            bench.versions = {"new": ("a" * 40, archive)}
            bench.programs = {"sandyard": top / "bin/sandyard", "sandyard-wall": top / "bin/sandyard-wall"}
            with (mock.patch.object(Path, "home", return_value=top),
                  mock.patch.object(measure, "ROOT", top)):
                bench.install("new")
            run.installer_for_archive.assert_called_once_with(archive)
            run.run.assert_called_once_with(["sh", str(trial_inst), str(archive)])

    def test_fix_archives_keeps_sha256_for_real_install_sh(self) -> None:
        arch = os.uname().machine
        machine = measure.ELF_MACHINES.get(arch)
        if machine is None:
            self.skipTest(f"unsupported architecture for install.sh: {arch}")
        real_installer = SCRIPT.parents[2] / "packaging" / "install.sh"
        nono_bytes, pixi_bytes = b"fake-nono\n", b"fake-pixi\n"
        nono_sum = hashlib.sha256(nono_bytes).hexdigest()
        pixi_sum = hashlib.sha256(pixi_bytes).hexdigest()

        def fake_elf(tag: bytes) -> bytes:
            return b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + machine.to_bytes(2, "little") + b"\x00" * 44 + tag

        def make_archive(path: Path, sandyard: bytes, wall: bytes) -> str:
            members = (
                ("LICENSE", b"MIT\n"),
                ("README.md", b"Sandyard\n"),
                ("THIRD-PARTY-LICENSES.txt", b"none\n"),
                ("nono-needed", f"0.83.0 {nono_sum}\n".encode()),
                ("pixi-needed", f"0.87.0 {pixi_sum}\n".encode()),
                ("sandyard", sandyard),
                ("sandyard-wall", wall),
            )
            with tarfile.open(path, "w:gz") as tar:
                for member, data in members:
                    info = tarfile.TarInfo(member)
                    info.size = len(data)
                    info.mtime = 1_700_000_000
                    info.mode = 0o755 if member in ("sandyard", "sandyard-wall") else 0o644
                    tar.addfile(info, io.BytesIO(data))
            return hashlib.sha256(path.read_bytes()).hexdigest()

        with tempfile.TemporaryDirectory() as folder:
            top = Path(folder)
            home = top / "home"
            seed = home / ".local/lib/sandyard/v.00000001"
            seed.mkdir(parents=True)
            (seed / ".sandyard").write_text("")
            (seed / "nono").write_bytes(nono_bytes)
            (seed / "pixi").write_bytes(pixi_bytes)
            (home / ".local/lib/sandyard/current").symlink_to("v.00000001")

            installer = real_installer
            if arch == "aarch64":
                installer = top / "install.sh"
                installer.write_bytes(
                    real_installer.read_bytes().replace(b"\narm64_supported=0\n", b"\narm64_supported=1\n", 1)
                )

            given = top / "given"
            given.mkdir()
            old_sandyard, old_wall = fake_elf(b"old-s"), fake_elf(b"old-w")
            new_sandyard, new_wall = fake_elf(b"new-s"), fake_elf(b"new-w")
            old_arc, new_arc = given / "old.tar.gz", given / "new.tar.gz"
            old_sum = make_archive(old_arc, old_sandyard, old_wall)
            new_sum = make_archive(new_arc, new_sandyard, new_wall)
            old_arc.with_name("old.tar.gz.sha256").write_text(f"{old_sum}  old.tar.gz\n")
            new_arc.with_name("new.tar.gz.sha256").write_text(f"{new_sum}  new.tar.gz\n")

            args = measure.argparse.Namespace(archive=new_arc, release=None, old_archive=old_arc)
            private = top / "private"
            private.mkdir()
            measure.fix_archives(args, private)

            # Removing the originals afterwards must not affect installation of the private copies.
            for path in (old_arc, new_arc, old_arc.with_name("old.tar.gz.sha256"), new_arc.with_name("new.tar.gz.sha256")):
                path.unlink()

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "XDG_DATA_HOME": str(top / "data"),
            }
            run = mock.Mock()
            run.installer_for_archive.return_value = installer
            run.run.side_effect = lambda cmd, **kw: subprocess.run(
                cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            )
            bench = object.__new__(measure.Bench)
            bench.run, bench.os_id, bench.installed = run, "arch", None
            bench.versions = {"old": ("b" * 40, args.old_archive), "new": ("a" * 40, args.archive)}
            bench.programs = {"sandyard": top / "bin/sandyard", "sandyard-wall": top / "bin/sandyard-wall"}
            with mock.patch.object(Path, "home", return_value=home), mock.patch.object(measure, "ROOT", top):
                bench.install("old")
                self.assertEqual(bench.installed, "old")
                self.assertEqual(bench.programs["sandyard"].read_bytes(), old_sandyard)
                self.assertEqual(bench.programs["sandyard-wall"].read_bytes(), old_wall)
                bench.install("new")
                self.assertEqual(bench.installed, "new")
                self.assertEqual(bench.programs["sandyard"].read_bytes(), new_sandyard)
                self.assertEqual(bench.programs["sandyard-wall"].read_bytes(), new_wall)

                # Missing or wrong .sha256 must still be refused by the real install.sh.
                for label, sum_text, expected_error in (
                    ("missing", None, "Cannot read "),
                    ("wrong", "0" * 64 + "  bad.tar.gz\n", "does not have the checksum in"),
                ):
                    case = top / label
                    case.mkdir()
                    bad_arc = case / "bad.tar.gz"
                    make_archive(bad_arc, new_sandyard, new_wall)
                    if sum_text is not None:
                        bad_arc.with_name("bad.tar.gz.sha256").write_text(sum_text)
                    bad_args = measure.argparse.Namespace(archive=bad_arc, release=None, old_archive=None)
                    bad_private = case / "private"
                    bad_private.mkdir()
                    measure.fix_archives(bad_args, bad_private)
                    bench.installed = None
                    bench.versions = {"new": ("a" * 40, bad_args.archive)}
                    with self.assertRaises(subprocess.CalledProcessError) as err:
                        bench.install("new")
                    self.assertEqual(err.exception.returncode, 1, err.exception.output)
                    self.assertIn(expected_error, err.exception.output)
                    self.assertIn(".sha256", err.exception.output)


class OfflineSlice(unittest.TestCase):
    """The offline service has a slice of its own in a measurement, whatever name a version gives it."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.runtime = Path(folder.name)
        self.setting = self.runtime / "systemd/user/sandyard-offline-.service.d/measure.conf"
        self.bench, self.asked = object.__new__(measure.Bench), []

    def answering(self, group: str):
        def run(words: list[str], **how) -> mock.Mock:
            self.asked.append((words[0], self.setting.is_file(), how["env"]["XDG_RUNTIME_DIR"]))
            return mock.Mock(stdout=f"0::/user.slice/user-7.slice/user@7.service/{group}\n")
        self.bench.run = mock.Mock(run=run)

    def test_the_setting_is_there_only_for_the_measurement(self) -> None:
        self.answering("app.slice/app-sandyard\\x2doffline.slice/sandyard-offline-0.service")
        with self.bench.offline_slice(self.runtime):
            self.assertEqual(self.setting.read_text(), "[Service]\nSlice=app-sandyard\\x2doffline.slice\n")
        self.assertFalse(self.setting.parent.exists())
        there = str(self.runtime)
        self.assertEqual(self.asked, [("systemctl", True, there), ("systemd-run", True, there), ("systemctl", False, there)])

    def test_a_folder_that_was_left_or_cannot_go_stops_nothing(self) -> None:
        self.answering("app.slice/app-sandyard\\x2doffline.slice/sandyard-offline-0.service")
        self.setting.parent.mkdir(parents=True)
        self.setting.write_text("left by a killed run")
        other = self.setting.with_name("other.conf")
        with self.bench.offline_slice(self.runtime):
            self.assertIn("Slice=", self.setting.read_text())
            other.write_text("")
        self.assertEqual(list(self.setting.parent.iterdir()), [other])
        self.assertEqual(self.asked[-1], ("systemctl", False, str(self.runtime)))
        self.assertEqual(len(self.asked), 3)

    def test_without_the_slice_nothing_is_measured(self) -> None:
        for group in ("app.slice/sandyard-offline-0.service", "app.slice/app-sandyard\\x2doffline.slice/other.service", ""):
            self.answering(group)
            with self.assertRaisesRegex(SystemExit, "does not run in its own slice"):
                with self.bench.offline_slice(self.runtime):
                    self.fail("measured")
            self.assertFalse(self.setting.parent.exists())

    def test_the_setting_holds_for_the_name_that_sandyard_gives(self) -> None:
        source = (SCRIPT.parents[2] / "src/offline.rs").read_text()
        self.assertIn('format!("sandyard-offline-{}.service", std::process::id())', source)
        self.assertIn(f"MANAGER/{measure.OFFLINE}", measure.OURS)


class Outputs(unittest.TestCase):
    def test_the_words_of_the_measuring_tests(self) -> None:
        root = SCRIPT.parents[2]
        head = "pair\tdirect_start\tdirect_whole\tstart\twhole_run"
        self.assertIn(head.replace("\t", "\\t"), (root / "tests/start_time.rs").read_text())
        rows = measure.read_table(f"{head}\n1\t0.001000000\t0.002000000\t0.200000000\t0.300000000\n")
        self.assertEqual(rows, [["1", "0.001000000", "0.002000000", "0.200000000", "0.300000000"]])
        for bad in ("", "pair\n1\n"):
            with self.assertRaises(measure.Unreadable):
                measure.read_table(bad)
        self.assertIn("run {i} memory.current = {bytes} bytes", (root / "tests/memory.rs").read_text())
        said = ("running 1 test\ntest measure_memory ... debian 13 run 1 memory.current = 44040192 bytes\n"
                "debian 13 run 2 memory.current = 44040193 bytes\ndebian 13 median 42.000 MiB, no baseline\n")
        self.assertEqual(measure.read_memory(said), [["1", "44040192"], ["2", "44040193"]])

    def test_systems(self) -> None:
        for args, name in ((("debian", "13", False), "debian-13-server"), (("debian", "13", True), "debian-13-desktop"),
                           (("ubuntu", "26.04", True), "ubuntu-26.04"), (("omarchy", "", True), "arch"),
                           (("ubuntu", "24.04", False, "aarch64"), "ubuntu-24.04")):
            self.assertEqual(measure.system_name(*args), name)
        for args in (("debian", "12", False), ("ubuntu", "25.10", False), ("fedora", "43", True),
                     ("debian", "13", False, "aarch64"), ("ubuntu", "26.04", False, "aarch64"),
                     ("ubuntu", "24.04", False, "riscv64")):
            with self.assertRaises(SystemExit):
                measure.system_name(*args)


class Files(unittest.TestCase):
    """The judge with real files and a real repository."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.top = Path(folder.name)
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=Test",
               "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "--git-dir=.git"]
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_DATE": "1700000000 +0000", "GIT_COMMITTER_DATE": "1700000000 +0000"}
        (self.top / "tests/release").mkdir(parents=True)
        shutil.copy(SCRIPT, self.top / "tests/release/measure.py")

        def commit(readme: str, *more: str) -> str:
            (self.top / "README.md").write_text(readme)
            for words in (["add", "README.md", "tests"], ["commit", "-q", *more, "-m", readme]):
                subprocess.run([*git, *words], cwd=self.top, env=env, check=True)
            return subprocess.check_output([*git, "rev-parse", "HEAD"], cwd=self.top, env=env, text=True).strip()
        subprocess.run([*git, "init", "-q", "--template="], cwd=self.top, env=env, check=True)
        self.old_commit = commit("before\n")
        self.same_tree = commit("one\n")  # other than self.commit, but with exactly its files
        self.commit = commit("one\n", "--allow-empty")
        self.tree = subprocess.check_output([*git, "rev-parse", "HEAD^{tree}"], cwd=self.top, env=env, text=True).strip()
        self.archive = self.pack("good.tar.gz", 1_700_000_000, b"one\n")
        self.old_archive = self.pack("old.tar.gz", 1_700_000_000, b"before\n", self.program(self.old_commit))
        (self.top / "target").mkdir()
        root = mock.patch.object(measure, "ROOT", self.top)
        root.start()
        self.addCleanup(root.stop)

    @staticmethod
    def program(commit: str) -> bytes:
        return b"sandyard (%s)" % commit[:12].encode()

    def pack(self, name: str, when: int, readme: bytes,
             sandyard: bytes | None = None, wall: bytes = b"wall") -> Path:
        path = self.top / name
        sandyard = self.program(self.commit) if sandyard is None else sandyard
        with tarfile.open(path, "w:gz") as tar:
            for member, data in (("README.md", readme), ("sandyard", sandyard), ("sandyard-wall", wall)):
                info = tarfile.TarInfo(member)
                info.size, info.mtime = len(data), when
                tar.addfile(info, io.BytesIO(data))
        return path

    def judge(self, *words: str, change=lambda records: records, lines=lambda lines: lines, archive: Path | None = None,
              watches: tuple = (), both: bool = False, old: tuple[str, Path] | None = None,
              system: str | None = None, arch: str | None = None) -> tuple[int, str]:
        """The judge on a good measurement. change gets its blocks, lines gets all that the runs print."""
        versions = {"new": (self.commit, archive or self.archive)}
        if both:
            versions["old"] = old or (self.old_commit, self.old_archive)
        wanted = {**(UBUNTU if both else DEBIAN), "source_tree": self.tree,
                  "versions": {name: {"commit": c, **measure.archive_identity(a)} for name, (c, a) in versions.items()}}
        wanted["system"] = system or wanted["system"]
        if arch is not None:
            wanted["arch"] = arch
        start, memory = ({name: list(good) for name in wanted["versions"]} for good in (GOOD_START, GOOD_MEMORY))
        records = whole("start", wanted, **start) + whole("memory", wanted, **memory)
        if arch is not None:
            records = [{**one, "arch": arch} for one in records]
        records = change(records)
        log = self.top / "log"
        log.write_text("begin\n" + "\n".join(one if isinstance(one, str) else measure.to_line(one)
                                             for one in lines(logged(records))) + "\n")
        for number, one in enumerate(watches):
            file = self.top / f"watch-{number}"
            file.write_text(one if isinstance(one, str) else "".join(json.dumps(look) + "\n" for look in one))
            words = ("--watch", str(file), *words)
        if both:
            words = ("--old-commit", versions["old"][0], "--old-archive", str(versions["old"][1]), *words)
        if arch is not None:
            words = ("--arch", arch, *words)
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            code = measure.main(["judge", "--system", wanted["system"], "--commit", self.commit, "--archive",
                                 str(archive or self.archive), *words, str(log)])
        return code, said.getvalue()


class CommandLine(Files):
    def test_pass_failure_and_no_result_have_their_own_exit_codes(self) -> None:
        out = self.top / "target/result.json"
        code, said = self.judge("--out", str(out))
        self.assertEqual(code, 0, said)
        self.assertIn(self.commit, said)
        self.assertRegex(said, r"start:1 new before \(10 s\): load 0\.10 .*; pressure cpu 0\.00%")
        self.assertRegex(said, r"start:1 new during \(12 s\): load .*; pressure cpu 30\.00%, io 50\.00%")
        whole_result = json.loads(out.read_text())
        self.assertEqual(len(whole_result["records"]), 12)
        self.assertEqual(whole_result["wanted"]["versions"]["new"]["archive_sha256"],
                         measure.archive_identity(self.archive)["archive_sha256"])

        def slow(records: list[dict]) -> list[dict]:
            for one in records[:5]:
                one["series"][0]["samples"] = start_rows([401 * MS] * 20, one["block"] * 100)
            return records
        code, said = self.judge(change=slow)
        self.assertEqual(code, 1, said)
        self.assertIn("OVER THE LIMIT: median of the added start time: 401.000 ms", said)
        code, said = self.judge(change=lambda records: records[:-1])
        self.assertEqual(code, 3, said)
        self.assertIn("block 5 is missing", said)

    def test_an_archive_of_another_commit(self) -> None:
        for name, when, readme in (("late.tar.gz", 1_700_000_001, b"one\n"), ("other.tar.gz", 1_700_000_000, b"two\n")):
            code, said = self.judge(archive=self.pack(name, when, readme))
            self.assertEqual(code, 3, said)
            self.assertIn("was not built from commit", said)

    def test_an_archive_from_changed_files_with_the_number_of_the_commit(self) -> None:
        """Up to 0.6.0 the program named its commit, with the same word behind it."""
        same = self.commit[:12].encode()
        code, said = self.judge(archive=self.pack("clean.tar.gz", 1_700_000_000, b"one\n", b"sandyard (%s)" % same))
        self.assertEqual(code, 0, said)
        for label in (b"%s, changed" % same, b"0123456789ab, changed", b"0123456789ab", b"commit unknown"):
            code, said = self.judge(archive=self.pack("changed.tar.gz", 1_700_000_000, b"one\n", b"sandyard (%s)" % label))
            self.assertEqual(code, 3, said)
            self.assertIn(f"the archive was not built from commit {self.commit}", said)

    def test_the_measured_archive_has_every_byte_of_the_release(self) -> None:
        program = self.program(self.commit)
        release = self.pack("release.tar.gz", 1_700_000_000, b"one\n")
        shutil.copyfile(self.archive, release)  # gzip writes the name and the time of the file into another one
        code, said = self.judge("--release", str(release))
        self.assertEqual(code, 0, said)
        self.assertEqual(said.count(f"  Note: {measure.RELEASE['the same']}\n"), 2, said)  # with each verdict
        # The program names the right commit in all of these, and only a comparison finds them.
        packed = self.top / "packed.tar.gz"
        packed.write_bytes(gzip.compress(gzip.decompress(self.archive.read_bytes()), 1, mtime=7))
        for archive, words in (
                (self.pack("wall.tar.gz", 1_700_000_000, b"one\n", program, b"another wall"), "other in: sandyard-wall"),
                (self.pack("program.tar.gz", 1_700_000_000, b"one\n", program + b"!"), "other in: sandyard"),
                (packed, "other in: the way it was packed")):
            with self.subTest(archive.name):
                code, said = self.judge(archive=archive)  # as before: it passes, and says what it did not look at
                self.assertEqual(code, 0, said)
                self.assertEqual(said.count(f"  Note: {measure.RELEASE['not compared']}\n"), 2, said)
                code, said = self.judge("--release", str(release), archive=archive)
                self.assertEqual(code, 3, said)
                self.assertRegex(said, f"(?m)the measured archive is not the one of the release, {words}$")
                with (mock.patch.object(measure, "load_run", side_effect=AssertionError("it goes on")),
                      contextlib.redirect_stderr(io.StringIO()) as refused):
                    code = measure.main(["measure", "--commit", self.commit, "--archive", str(archive), "--release", str(release),
                                         "--this-computer-may-be-changed"])
                self.assertEqual(code, 2)
                self.assertIn(words, refused.getvalue())
        link, second = self.top / "link", self.top / "second"
        link.symlink_to(self.archive)
        second.hardlink_to(self.archive)
        for same in (self.archive, link, second):
            code, said = self.judge("--release", str(same))
            self.assertEqual(code, 3, said)
            self.assertIn("the measured file itself", said)
            code, said = self.measure_command("--release", str(same))
            self.assertEqual(code, 2, said)
            self.assertIn("the measured file itself", said)
        code, said = self.judge("--release", str(self.top / "not-there"))
        self.assertEqual(code, 3, said)

    def measure_command(self, *words: str) -> tuple[int, str]:
        with (mock.patch.object(measure, "load_run", side_effect=AssertionError("it goes on")),
              contextlib.redirect_stderr(io.StringIO()) as said):
            code = measure.main(["measure", "--commit", self.commit, "--archive", str(self.archive), *words, "--this-computer-may-be-changed"])
        return code, said.getvalue()

    def test_the_result_says_if_the_archive_was_compared_with_the_release(self) -> None:
        release, out = self.top / "release.tar.gz", self.top / "target/result.json"
        shutil.copyfile(self.archive, release)
        for words, said_there in (((), "not compared"), (("--release", str(release)), "the same"),
                                  (("--release", str(self.old_archive)), "another")):
            code, said = self.judge("--out", str(out), *words)
            self.assertEqual(code, 3 if said_there == "another" else 0, said)
            result = json.loads(out.read_text())
            self.assertEqual([result["release"], *(one["release"] for one in result["results"].values())], [said_there] * 3)

    def test_one_reading_of_an_archive_serves_everything(self) -> None:
        """Another file comes to the same place just when the reading has ended."""
        release, good, wall = self.top / "release.tar.gz", self.archive.read_bytes(), self.pack("wall.tar.gz", 1_700_000_000, b"one\n", None, b"another wall")
        bad, real = wall.read_bytes(), measure.identities_of
        release.write_bytes(good)

        def swapped(versions: dict) -> dict:
            found = real(versions)
            wall.write_bytes(good)
            return found
        with mock.patch.object(measure, "identities_of", side_effect=swapped):
            code, said = self.judge("--release", str(release), archive=wall)
        self.assertEqual(code, 3, said)
        self.assertIn("other in: sandyard-wall", said)

        # The one that is measured and installed is the one that was compared.
        run, given = mock.Mock(), []
        run.detect_system.return_value = ("Ubuntu", "ubuntu", "24.04", "6.8", "x86_64")
        run._install_signal_handlers.side_effect = lambda: self.archive.write_bytes(bad)
        (self.top / "good.tar.gz.sha256").write_text("checksum")
        (self.top / "good.tar.gz.build-info").write_text("beside")
        (self.top / "install.sh").write_text("the installer")

        def bench(_run, _os_id, versions, _plant):
            archive = versions["new"][1]
            given.append((archive.name, archive.read_bytes(), *(archive.with_name(name).read_text() for name in ("good.tar.gz.sha256", "good.tar.gz.build-info", "install.sh"))))
            raise SystemExit("far enough")
        with (mock.patch.object(measure, "load_run", return_value=run), mock.patch.object(measure, "Bench", side_effect=bench),
              mock.patch.object(measure, "clean_tree", return_value="c" * 40),
              mock.patch.object(measure.subprocess, "run", return_value=mock.Mock(stdout="kvm\n")),
              contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, "far enough")):
            measure.main(["measure", "--commit", self.commit, "--archive", str(self.archive), "--release", str(release), "--this-computer-may-be-changed"])
        self.assertEqual(self.archive.read_bytes(), bad)
        self.assertEqual(given, [("good.tar.gz", good, "checksum", "beside", "the installer")])

    def test_only_a_regular_file_is_read_as_an_archive(self) -> None:
        pipe = self.top / "pipe"
        os.mkfifo(pipe)

        def waited(*_signal: object) -> None:
            raise TimeoutError("it waits for somebody who writes")
        before = signal.signal(signal.SIGALRM, waited)
        self.addCleanup(signal.signal, signal.SIGALRM, before)
        self.addCleanup(signal.alarm, 0)
        for words in (("--release", str(pipe)), ("--old-commit", self.old_commit, "--old-archive", str(pipe))):
            for command, wanted in ((self.judge, 3), (self.measure_command, 2)):
                with self.subTest(words=words, wanted=wanted):
                    signal.alarm(10)
                    code, said = command(*words)
                    self.assertEqual(code, wanted, said)
                    self.assertIn("is no regular file", said)
        log_pipe, watch_pipe, log = self.top / "log-pipe", self.top / "watch-pipe", self.top / "log"
        os.mkfifo(log_pipe)
        os.mkfifo(watch_pipe)
        log.write_text("begin\n")
        for words in ((str(log_pipe),), ("--watch", str(watch_pipe), str(log))):
            with self.subTest(words=words):
                signal.alarm(10)
                said = io.StringIO()
                with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                    code = measure.main(["judge", "--system", "arch", "--commit", self.commit, "--archive",
                                         str(self.archive), *words])
                self.assertEqual(code, 3, said.getvalue())
                self.assertIn("is no regular file", said.getvalue())

    def test_the_verdict_replaces_no_file_that_was_read(self) -> None:
        release, watch = self.top / "target/release.tar.gz", self.top / "target/watch"
        shutil.copyfile(self.archive, release)
        watch.write_text("")
        link, second = self.top / "target/link", self.top / "target/second"
        link.symlink_to(release)
        second.hardlink_to(release)
        for out, words in ((release, ("--release", str(release))), (link, ("--release", str(release))), (second, ("--release", str(release))),
                           (release, ("--old-commit", self.old_commit, "--old-archive", str(link))), (watch, ("--watch", str(watch)))):
            with self.subTest(out=out, words=words):
                before = out.read_bytes()
                with contextlib.redirect_stderr(io.StringIO()) as said, self.assertRaises(SystemExit) as end:
                    measure.main(["judge", "--system", "arch", "--commit", self.commit, "--archive", str(self.archive), "--out", str(out), *words, "log"])
                self.assertEqual((end.exception.code, out.read_bytes()), (2, before), said.getvalue())
                self.assertIn("which the judge reads", said.getvalue())
        self.assertTrue(link.is_symlink())

    def test_an_earlier_verdict_is_gone_when_a_call_gives_none(self) -> None:
        out, kept = self.top / "target/result.json", self.top / "target/kept.json"
        for words in (("--release", str(self.top / "not-there")), ("--watch", str(self.top / "not-there"))):
            self.assertEqual(self.judge("--out", str(out))[0], 0)
            code, said = self.judge("--out", str(out), *words)
            self.assertEqual((code, out.exists()), (3, False), said)
        self.assertEqual(self.judge("--out", str(kept))[0], 0)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.judge("--out", str(kept), "--old-commit", self.old_commit)  # half of a version before
        self.assertFalse(kept.exists())
        with contextlib.redirect_stderr(io.StringIO()) as said, self.assertRaises(SystemExit):
            measure.main(["judge", "--system", "arch", "--commit", self.commit, "--archive", str(self.archive), "--out", str(self.top / "target"), "log"])
        self.assertIn("is no regular file", said.getvalue())

    def test_a_git_setting_of_the_caller_leads_to_no_other_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            other = Path(folder) / "other"
            shutil.copytree(self.top, other, ignore=lambda _folder, names: {*names} - {"README.md", "tests", "release", "measure.py"})
            (self.top / "README.md").write_text("changed\n")
            with mock.patch.dict(os.environ, {"GIT_DIR": "/nonexistent", "GIT_WORK_TREE": str(other)}):
                self.assertEqual(measure.clean_tree(), "")
                self.assertIn(b"README.md", measure.git("diff", "--name-only"))

    def test_no_result_lies_beside_the_files_of_the_commit(self) -> None:
        with (contextlib.redirect_stderr(io.StringIO()) as said, mock.patch.object(measure, "watch", return_value=0),
              self.assertRaises(SystemExit) as end):
            measure.main(["watch", "--machine", "x", "--out", str(self.top / "watch.json")])
        self.assertEqual(end.exception.code, 2)
        self.assertIn("Put it under target/", said.getvalue())

    def test_the_folder_of_a_result_is_made(self) -> None:
        out = self.top / "target/not/there/result.json"
        self.assertEqual(self.judge("--out", str(out))[0], 0)
        self.assertTrue(out.exists())
        out = self.top / "target/nor/there/watch.json"
        with mock.patch.object(measure, "watch", side_effect=lambda _machine, out, _seconds: out.write_text("") or 0):
            self.assertEqual(measure.main(["watch", "--machine", "x", "--out", str(out)]), 0)

    def test_measuring_stops_before_the_build_with_an_archive_from_changed_files(self) -> None:
        changed = self.pack("changed.tar.gz", 1_700_000_000, b"one\n", b"sandyard (%s, changed)" % self.commit[:12].encode())
        run = mock.Mock()
        run.run.return_value = subprocess.CompletedProcess([], 1, "the build began")
        for archive, words in ((self.archive, "the build began"), (changed, "was not built from commit")):
            with self.assertRaisesRegex(SystemExit, words):
                measure.Bench(run, "debian", {"new": (self.commit, archive)})
        run.run.assert_called_once()

    def test_measuring_stops_when_the_files_become_others_during_the_build(self) -> None:
        run, trees = mock.Mock(), ["c" * 40, "d" * 40]
        run.detect_system.return_value = ("Ubuntu", "ubuntu", "24.04", "6.8", "x86_64")
        with (mock.patch.object(measure, "load_run", return_value=run), mock.patch.object(measure, "Bench") as bench,
              mock.patch.object(measure, "git", side_effect=lambda *words: b"c" * 40), mock.patch.object(measure, "clean_tree", side_effect=trees),
              mock.patch.object(measure.subprocess, "run", return_value=mock.Mock(stdout="kvm\n")),
              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as said):
            code = measure.main(["measure", "--commit", self.commit, "--archive", str(self.archive), "--this-computer-may-be-changed"])
        self.assertEqual((code, bench.call_count), (2, 1))
        self.assertIn("became others", said.getvalue())
        run.start_user_session.assert_not_called()

    def test_a_judge_that_was_changed_after_the_candidate(self) -> None:
        changed = self.top / "changed.py"
        changed.write_text(SCRIPT.read_text().replace("OURS = {", 'OURS = {\n    "system.slice/cron.service": "it saves a series",'))
        with mock.patch.object(measure, "__file__", str(changed)):
            code, said = self.judge()
        self.assertEqual(code, 3, said)
        self.assertIn("this judge is not the measure.py of commit", said)

    def test_a_program_is_planted_only_in_a_trial(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as said, self.assertRaises(SystemExit):
            measure.main(["measure", "--commit", self.commit, "--archive", "none", "--plant"])
        self.assertIn("only for a trial", said.getvalue())

    def test_without_a_version_before_only_the_fixed_limits_count_and_the_result_says_so(self) -> None:
        def added(start: int, memory: int):
            def change(records: list[dict]) -> list[dict]:
                for one in records:
                    rows = start_rows([start] * 20, one["block"] * 100) if one["kind"] == "start" else memory_rows([memory] * 4)
                    one["series"][0]["samples"] = rows
                return records
            return change
        out = self.top / "target/result.json"
        for system in measure.SYSTEMS:
            out.unlink(missing_ok=True)
            # Exactly at the limits, so with any version before it a growth could be too much.
            code, said = self.judge("--out", str(out), system=system, change=added(400 * MS, 45 * MIB))
            self.assertEqual(code, 0, said)
            self.assertEqual(said.count(f"  Note: {measure.NOT_COMPARED}\n"), 2, said)  # beside each verdict
            self.assertNotIn("growth", said)
            self.assertEqual(json.loads(out.read_text())["notes"], [measure.NOT_COMPARED])
            for start, memory, over in ((400 * MS + 1, 45 * MIB, "median of the added start time"),
                                        (400 * MS, 45 * MIB + 1, "median of the idle memory")):
                code, said = self.judge(system=system, change=added(start, memory))
                self.assertEqual(code, 1, said)
                self.assertIn(f"OVER THE LIMIT: {over}", said)

    def test_with_a_version_before_the_growth_counts_and_nothing_else_is_said(self) -> None:
        def grown(records: list[dict]) -> list[dict]:
            for one in records[:5]:
                new = next(series for series in one["series"] if series["version"] == "new")
                new["samples"] = start_rows([251 * MS] * 20, one["block"] * 100)
            return records
        for system in measure.SYSTEMS:
            code, said = self.judge(both=True, system=system)
            self.assertEqual(code, 0, said)
            self.assertEqual(said.count("growth of the median: 0.000"), 2, said)
            self.assertNotIn("nothing was compared", said)
            code, said = self.judge(both=True, system=system, change=grown)
            self.assertEqual(code, 1, said)
            self.assertIn("OVER THE LIMIT: growth of the median: 51.000 ms", said)

    def test_a_version_before_that_was_asked_for_is_never_left_out(self) -> None:
        broken, missing = self.top / "broken.tar.gz", self.top / "missing.tar.gz"
        broken.write_bytes(self.old_archive.read_bytes()[:-60])
        empty = self.top / "empty.tar.gz"
        empty.write_bytes(b"")
        for system in measure.SYSTEMS:
            # Only the new one was measured, and the judge is asked to compare.
            for archive, why in ((self.old_archive, "not the right versions in turns"), (missing, "cannot be read"),
                                 (broken, "cannot be read"), (empty, "cannot be read"), ("", "cannot be read")):
                code, said = self.judge("--old-commit", self.old_commit, "--old-archive", str(archive), system=system)
                self.assertEqual(code, 3, said)
                self.assertIn(why, said)
                self.assertNotIn("PASSED", said)
                self.assertNotIn("nothing was compared", said)
            # Both were measured, and the judge is asked about the new one alone.
            wanted = {**UBUNTU, "system": system}
            records = whole("start", wanted, new=GOOD_START, old=GOOD_START)
            result = verdict("start", records, {**wanted, "versions": {"new": NEW}})
            self.assertEqual(result["verdict"], "no result")
            self.assertIn("block 1 of run-1: not the right versions in turns", result["problems"])

    def test_half_of_a_version_before_is_refused(self) -> None:
        for command in (["judge", "--system", "ubuntu-24.04"], ["measure", "--this-computer-may-be-changed"]):
            for half in (["--old-commit", self.old_commit], ["--old-archive", str(self.old_archive)], ["--old-archive", ""],
                         ["--old-commit", "", "--old-archive", str(self.old_archive)]):
                with (mock.patch.object(measure, "load_run", side_effect=AssertionError("the work began")),
                      contextlib.redirect_stderr(io.StringIO()) as said, self.assertRaises(SystemExit) as stop):
                    measure.main([*command, "--commit", self.commit, "--archive", str(self.archive), *half,
                                  *(["log"] if command[0] == "judge" else [])])
                self.assertEqual(stop.exception.code, 2)
                self.assertRegex(said.getvalue(), "belong together|give the full name of the commit")

    def test_measuring_stops_at_a_version_before_that_is_missing_or_broken(self) -> None:
        broken = self.top / "broken.tar.gz"
        broken.write_bytes(self.old_archive.read_bytes()[:-60])
        run = mock.Mock()
        run.detect_system.return_value = ("Ubuntu", "ubuntu", "24.04", "6.8", "x86_64")
        missing = self.top / "missing.tar.gz"
        said, refused = io.StringIO(), io.StringIO()
        with (mock.patch.object(measure, "load_run", return_value=run),
              mock.patch.object(measure, "git", return_value=b"c" * 40), mock.patch.object(measure, "clean_tree", return_value="c" * 40),
              mock.patch.object(measure.subprocess, "run", return_value=mock.Mock(stdout="kvm\n")),
              contextlib.redirect_stdout(said), contextlib.redirect_stderr(refused)):
            code = measure.main(["measure", "--commit", self.commit, "--archive", str(self.archive), "--old-commit",
                                 self.old_commit, "--old-archive", str(missing), "--this-computer-may-be-changed"])
        self.assertEqual(code, 2)
        self.assertEqual(said.getvalue(), "")  # neither a line of a run nor that nothing is compared
        self.assertIn("cannot be read", refused.getvalue())
        run.start_user_session.assert_not_called()
        run.run.assert_not_called()
        said = io.StringIO()
        with (mock.patch.object(measure, "load_run", return_value=run),
              mock.patch.object(measure, "git", return_value=b"c" * 40), mock.patch.object(measure, "clean_tree", return_value="c" * 40),
              mock.patch.object(measure.subprocess, "run", return_value=mock.Mock(stdout="kvm\n")),
              contextlib.redirect_stdout(said), self.assertRaises((EOFError, tarfile.ReadError))):
            measure.main(["measure", "--commit", self.commit, "--archive", str(self.archive), "--old-commit",
                          self.old_commit, "--old-archive", str(broken), "--this-computer-may-be-changed"])
        self.assertEqual(said.getvalue(), "")
        run.start_user_session.assert_not_called()
        run.run.assert_not_called()

    def test_a_version_that_is_compared_with_itself_is_no_result(self) -> None:
        code, said = self.judge(both=True)
        self.assertEqual(code, 0, said)
        other = self.pack("other.tar.gz", 1_700_000_000, b"one\n\n", self.program(self.same_tree))
        for old, same in (((self.commit, self.archive), "archive"), ((self.commit, self.archive), "tree"),
                          ((self.old_commit, self.archive), "archive"), ((self.same_tree, other), "tree")):
            code, said = self.judge(both=True, old=old)
            self.assertEqual(code, 3, said)
            self.assertNotIn("PASSED", said)
            self.assertIn(f"the version before is the new one again: both have the same {same}\n", said)

    def test_measuring_refuses_a_version_against_itself_before_any_work(self) -> None:
        for commit, archive, same in ((self.commit, self.old_archive, "commit"), (self.old_commit, self.archive, "archive")):
            with (mock.patch.object(measure, "load_run", side_effect=AssertionError("the work began")),
                  contextlib.redirect_stderr(io.StringIO()) as said):
                code = measure.main(["measure", "--commit", self.commit, "--archive", str(self.archive), "--old-commit", commit,
                                     "--old-archive", str(archive), "--this-computer-may-be-changed"])
            self.assertEqual(code, 2)
            self.assertIn(f"both have the same {same}\n", said.getvalue())

    def test_measuring_refuses_an_ordinary_computer(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        done = subprocess.run([sys.executable, "-B", str(SCRIPT), "measure", "--commit", self.commit, "--archive", "none"],
                              env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn("Refusing to run on this computer", done.stdout)

    def test_parts(self) -> None:
        self.assertEqual(measure.part("memory:5"), "memory:5")
        for bad in ("memory:6", "start:0", "start", "other:1", "start:1x"):
            with self.assertRaises(measure.argparse.ArgumentTypeError):
                measure.part(bad)


class LaterCommit(Files):
    """Since 0.7.0 a build is named by what it is built from, so a measurement can count for a later commit too."""

    def setUp(self) -> None:
        super().setUp()
        self.first = self.commit_with({
            "packaging/program-files.txt": "src/a.rs\npackaging/program-files.txt\n", "src/a.rs": "a\n", "docs/a.md": "a\n",
            "tests/start_time.rs": "//\n", "tests/memory.rs": "//\n", "tests/other.rs": "//\n"})
        self.tree = measure.git("rev-parse", f"{self.first}^{{tree}}").decode().strip()
        self.name = measure.build_name(self.first)
        self.archive = self.pack("named.tar.gz", 1, b"one\n", b"sandyard (source %s)" % self.name[:12].encode())
        self.commit = self.first

    def commit_with(self, files: dict[str, str]) -> str:
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=Test",
               "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "--git-dir=.git"]
        for name, text in files.items():
            (self.top / name).parent.mkdir(parents=True, exist_ok=True)
            (self.top / name).write_text(text)
        for words in (["add", *files], ["commit", "-q", "-m", "later"]):
            subprocess.run([*git, *words], cwd=self.top, env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null"}, check=True)
        return measure.git("rev-parse", "HEAD").decode().strip()

    def judge(self, *words: str, **how) -> tuple[int, str]:
        real = measure.archive_identity
        # The records of a good measurement name the build, and not the commit.
        with mock.patch.object(measure, "archive_identity", lambda archive: real(archive) | {"commit": self.name}):
            return super().judge(*words, **how)

    def test_a_measurement_counts_until_the_program_or_what_measures_is_another_one(self) -> None:
        self.assertRegex(self.name, r"\A[0-9a-f]{40}\Z")
        self.assertNotEqual(self.name, self.first)
        code, said = self.judge()
        self.assertEqual(code, 0, said)
        # The README.md of the repository is a page. The one in the archive says always the same.
        self.commit = self.commit_with({"README.md": "two\n", "docs/a.md": "b\n", "tests/other.rs": "// b\n"})
        code, said = self.judge()
        self.assertEqual(code, 0, said)
        self.assertIn(f"The new version: built from {self.name}", said)
        for name in ("tests/start_time.rs", "tests/memory.rs"):
            self.commit = self.commit_with({name: "// b\n"})
            code, said = self.judge()
            self.assertEqual(code, 3, said)
            self.assertIn("the measuring programs come from other files than the candidate's", said)
            self.commit = self.commit_with({name: "//\n"})
            self.assertEqual(self.judge()[0], 0)
        self.commit = self.commit_with({"src/a.rs": "two\n"})
        code, said = self.judge()
        self.assertEqual(code, 3, said)
        self.assertIn(f"the archive was not built from commit {self.commit}", said)

    def test_an_archive_whose_program_names_another_source(self) -> None:
        for sandyard in (b"sandyard (source 0123456789ab)", b"sandyard (source unknown)",
                         b"sandyard (source %s)" % self.first[:12].encode(),
                         # What archive.sh writes for a build from files that somebody has changed.
                         b"sandyard (source %s, changed)" % self.name[:12].encode()):
            code, said = self.judge(archive=self.pack("other.tar.gz", 1, b"one\n", sandyard))
            self.assertEqual(code, 3, said)
            self.assertIn("was not built from commit", said)


NAN, INFINITY = float("nan"), float("inf")


def places(value, path: tuple = ()):
    """Every place in a record, with what stands there."""
    yield path, value
    inside = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for name, one in inside:
        yield from places(one, (*path, name))


def changed(value, path: tuple, how):
    """A copy in which how(the container, the last name) has worked at this place."""
    new = inner = copy.deepcopy(value)
    for name in path[:-1]:
        inner = inner[name]
    how(inner, path[-1])
    return new


def put(new):
    return lambda inner, name: inner.__setitem__(name, new)


class Damaged(Files):
    """A record that is damaged or not whole must never give a yes, and never the exit code of a limit."""

    def no_result(self, *words: str, says: str = "", **how) -> str:
        code, said = self.judge(*words, **how)
        self.assertEqual(code, 3, said)
        self.assertIn("NO RESULT", said)
        self.assertIn(says, said)
        return said

    def in_a_machine(self, records: list[dict]) -> list[dict]:
        for one in records:
            one["virtual"] = "kvm"
        return records

    def watch(self, **how) -> list[dict]:
        return host(T0 + 900 * SECOND, 5200, **how)

    def test_the_good_ones_pass(self) -> None:
        for both in (False, True):
            code, said = self.judge(change=self.in_a_machine, watches=(self.watch(),), both=both)
            self.assertEqual(code, 0, said)

    # 1. The look at the computer around the machine needs the machine after its last block.
    def test_the_machine_lives_until_the_last_look_around_it(self) -> None:
        self.whole_measurement(both=True)

    def test_the_new_version_is_measured_alone_and_judged(self) -> None:
        self.whole_measurement(both=False)

    def whole_measurement(self, both: bool) -> None:
        clock = [T0 + 100 * SECOND]
        wanted = {**UBUNTU, "source_tree": "c" * 40, "versions": {"new": NEW, "old": OLD} if both else {"new": NEW}}
        old = ["--old-commit", "b" * 40, "--old-archive", str(self.old_archive)] if both else []
        order = [["old", "new"], ["new", "old"]] if both else [["new"], ["new"]]

        class Bench:
            def __init__(self, *_) -> None:
                pass

            def offline_slice(self):
                return contextlib.nullcontext()

            def series(self, kind: str, version: str) -> dict:
                values = {name: (GOOD_START if kind == "start" else GOOD_MEMORY)[:measure.SAMPLES[kind]] for name in ("new", "old")}
                found = record(kind, 1, wanted, values, begin=clock[0])["series"][0]
                clock[0] = found["looks"][2]["time_ns"] + 1
                salted = start_rows(values["new"], clock[0] // SECOND % 10**6) if kind == "start" else found["samples"]
                return {**found, "version": version, "identity": wanted["versions"][version], "samples": salted}

        run = mock.Mock()
        run.detect_system.return_value = ("Ubuntu", "ubuntu", "24.04", "6.8", "x86_64")
        said = io.StringIO()
        with (mock.patch.object(measure, "load_run", return_value=run), mock.patch.object(measure, "Bench", Bench),
              mock.patch.object(measure, "git", return_value=b"c" * 40), mock.patch.object(measure, "clean_tree", return_value="c" * 40),
              mock.patch.object(measure.subprocess, "run", return_value=mock.Mock(stdout="kvm\n")),
              mock.patch.object(measure.time, "time_ns", side_effect=lambda: clock[0]),
              mock.patch.object(measure.time, "sleep", side_effect=lambda s: clock.__setitem__(0, clock[0] + int(s * SECOND))),
              contextlib.redirect_stdout(said)):
            code = measure.main(["measure", "--commit", "a" * 40, "--archive", str(self.archive), *old,
                                 "--this-computer-may-be-changed"])
        self.assertEqual(code, 0, said.getvalue())
        self.assertEqual(said.getvalue().count(measure.NOT_COMPARED), 0 if both else 1)
        records, damaged = measure.from_log(said.getvalue())
        self.assertEqual(damaged, [])
        blocks = [one for one in records if one["kind"] in measure.SAMPLES]
        self.assertEqual(len(blocks), 10)
        self.assertEqual([[series["version"] for series in one["series"]] for one in blocks[:2]], order)
        watched = host(T0, (clock[0] - T0) // SECOND + 60)
        for look in watched:
            if look["time_ns"] > clock[0]:  # the machine has ended
                look["machines"] = {}
        for one in blocks:
            begin, end = measure.span(one)
            window = [look for look in watched if begin - 7 * SECOND < look["time_ns"] < end + 7 * SECOND]
            self.assertEqual({len(look["machines"]) for look in window}, {1}, f"{one['kind']}:{one['block']}")
        if measure.FORMAT > 1:
            for kind, result in measure.judge(records, [], wanted, [watched])[0].items():
                self.assertEqual(result["verdict"], "passed", (kind, result))

    # 2. Only true whole numbers are counters.
    def test_a_counter_in_the_machine_that_is_no_whole_number(self) -> None:
        for bad in (NAN, INFINITY, -INFINITY, True, 5e6, 10**400):
            for path in (("foreign_us",), ("ticks", "steal"), ("pressure_us", "io"), ("cpus",), ("time_ns",), ("ticks", "total")):
                def change(records: list[dict]) -> list[dict]:
                    # A memory block, whose idle time is counted from these looks.
                    records[7] = changed(records[7], ("series", 0, "looks", 2, *path), put(bad))
                    return records
                if path == ("time_ns",):
                    self.no_result(lines=lambda lines: [changed(one, ("series", 0, "looks", 2, *path), put(bad))
                                                        if one.get("block") == 3 and one["kind"] == "memory" else one for one in lines])
                else:
                    self.no_result(change=change)

    def test_a_counter_around_the_machine_that_is_no_whole_number(self) -> None:
        for bad in (NAN, INFINITY, True, 5e6, 10**400):
            for path in (("cpu_us",), ("cpus",), ("machines", "vm-1.scope"), ("time_ns",), ("pressure_us", "cpu")):
                watched = [changed(one, path, put(bad)) if n == 700 else one for n, one in enumerate(self.watch(foreign=900_000))]
                self.no_result(change=self.in_a_machine, watches=(watched,))
        # With this number of processors, everything is little.
        watched = self.watch(foreign=900_000)
        for one in watched:
            one["cpus"] = INFINITY
        self.no_result(change=self.in_a_machine, watches=(watched,))

    # 3. One thing after the other, and no counter that goes back.
    def test_blocks_at_the_same_time(self) -> None:
        def moved(records: list[dict], begins: list[int]) -> list[dict]:
            for one, begin in zip(records, begins):
                shift = T0 + begin * SECOND - measure.span(one)[0]
                for series in one["series"]:
                    for look in series["looks"]:
                        look["time_ns"] += shift
            return records
        for begins in ([1000, 1001, 1002, 1003, 1004],  # five blocks beside each other
                       [n * 1000 + 510 for n in range(1, 6)]):  # each beside one of the other kind
            self.no_result(change=lambda records: moved(records, begins), says="overlap in time")

    def test_the_two_versions_at_the_same_time(self) -> None:
        def together(records: list[dict]) -> list[dict]:
            for series in records[1]["series"][1:]:
                for look in series["looks"]:
                    look["time_ns"] -= 195 * SECOND
            return records
        self.no_result(change=together, both=True, says="overlap in time")

    def test_two_runs_at_the_same_time(self) -> None:
        def two(records: list[dict]) -> list[dict]:
            for one in records[5:]:
                one["run"] = "run-2"
            return records
        self.no_result(change=two, says="run-1 and run-2 overlap in time")

    def test_counters_around_the_machine_that_go_backwards(self) -> None:
        for path in (("cpu_us",), ("pressure_us", "io"), ("time_ns",), ("cpus",)):
            watched = self.watch()
            back = {"time_ns": lambda n: n - 9 * SECOND, "cpus": lambda n: n // 2}.get(path[-1], lambda n: n // 1000)
            for n in range(700, len(watched)):  # as after a new start of this computer
                watched[n] = changed(watched[n], path, lambda inner, name: inner.__setitem__(name, back(inner[name])))
            self.no_result(change=self.in_a_machine, watches=(watched,), says="went backwards")

    def test_a_machine_that_ends_or_comes_back_disturbs_only_the_blocks_beside_it(self) -> None:
        def at(second: int, *, gone: bool = False, other: bool = False) -> list[dict]:
            """From this second on, its counter begins again. Or it is not there for one look, or another one is."""
            watched = self.watch()
            for one in watched:
                now = (one["time_ns"] - T0) // SECOND
                if gone or other:
                    if now == second:
                        one["machines"] = {} if gone else {**one["machines"], "vm-2.scope": 7}
                elif now >= second:
                    one["machines"]["vm-1.scope"] -= (second - 900) * 4_000_000
            return watched

        for how in ({}, {"gone": True}, {"other": True}):
            # Start 3 is measured from 3000 to 3022, memory 3 from 3500 to 3650. Between them nothing is lost.
            code, said = self.judge(change=self.in_a_machine, watches=(at(3200, **how),))
            self.assertEqual(code, 0, said)
            said = self.no_result(change=self.in_a_machine, watches=(at(3010, **how),), says="start: NO RESULT\n  block 3 was disturbed each time\n")
            self.assertIn("memory: PASSED\n", said)
            self.assertNotIn("cannot be read", said)
            self.assertIn("exactly this one machine" if how else "vm-1.scope ended, and another one with its name began", said)

    def test_two_watches_of_different_computers(self) -> None:
        watched = self.watch()
        cut = next(n for n, one in enumerate(watched) if one["time_ns"] == T0 + 3300 * SECOND)
        other = [{**one, "cpus": 16} for one in watched[cut:]]
        self.no_result(change=self.in_a_machine, watches=(watched[:cut], other), says="watches come from different computers")

    def test_two_watches_at_the_same_time(self) -> None:
        other = [{**one, "time_ns": one["time_ns"] + SECOND} for one in self.watch()]
        self.no_result(change=self.in_a_machine, watches=(self.watch(), other), says="two watches overlap")
        # One after the other is allowed.
        watched = self.watch()
        cut = next(n for n, one in enumerate(watched) if one["time_ns"] == T0 + 3300 * SECOND)
        code, said = self.judge(change=self.in_a_machine, watches=(watched[:cut], watched[cut:]))
        self.assertEqual(code, 0, said)

    def test_a_machine_that_used_more_than_the_whole_computer(self) -> None:
        watched = self.watch()
        for one in watched:
            one["cpu_us"] //= 2
        self.no_result(change=self.in_a_machine, watches=(watched,), says="more than the computer around it")

    # 4. Nothing is tried until it fits, and nothing is taken out.
    def again(self, block: int, number: int, wanted: dict, disturbed: bool, run: str) -> dict:
        return record("start", block, wanted, {"new": GOOD_START[:20]}, begin=T0 + (9000 + 100 * number) * SECOND + number,
                      during={"steal": 500_000} if disturbed else None, run=run)

    def test_more_than_three_tries(self) -> None:
        def tried(count: int):
            def change(records: list[dict]) -> list[dict]:
                wanted = {"system": records[0]["system"], "source_tree": self.tree, "versions": {"new": records[0]["series"][0]["identity"]}}
                records[2] = record("start", 3, wanted, {"new": GOOD_START[:20]}, during={"steal": 500_000})
                return records + [self.again(3, n, wanted, n < count, f"run-{n}") for n in range(2, count + 1)]
            return change
        code, said = self.judge(change=tried(3))
        self.assertEqual(code, 0, said)
        self.no_result(change=tried(4), says="block 3 was tried 4 times, at most 3")
        self.no_result(change=tried(11), says="block 3 was tried 11 times, at most 3")

    def test_a_block_that_was_taken_out_and_given_from_another_run(self) -> None:
        def another(records: list[dict]) -> list[dict]:
            wanted = {"system": records[0]["system"], "source_tree": self.tree, "versions": {"new": records[0]["series"][0]["identity"]}}
            return records + [self.again(3, 2, wanted, False, "run-2")]

        def without(lines: list[dict]) -> list[dict]:
            return [one for one in lines if not (one["run"] == "run-1" and one["kind"] == "start" and one["block"] == 3)]

        def numbered_again(lines: list[dict]) -> list[dict]:
            left = without(lines)
            for n, one in enumerate(one for one in left if one["run"] == "run-1"):
                one["number"] = n
            return left
        self.no_result(change=another, lines=without, says="a line was taken out")
        self.no_result(change=another, lines=numbered_again, says="should have measured start:3")

    def test_a_run_that_was_cut_off(self) -> None:
        def another(records: list[dict]) -> list[dict]:
            wanted = {"system": records[0]["system"], "source_tree": self.tree, "versions": {"new": records[0]["series"][0]["identity"]}}
            return records + [record("memory", 5, wanted, {"new": GOOD_MEMORY[:4]}, begin=T0 + 9000 * SECOND, run="run-2")]

        def cut(lines: list[dict]) -> list[dict]:
            return [one for one in lines if one["run"] == "run-2" or one["number"] < 10]
        why = "the time of the machine was over"
        self.no_result(change=another, lines=cut, says="run-1: its end is missing, and memory:5 with it")
        code, said = self.judge("--cut-off", f"run-1={why}", "--out", str(self.top / "target/cut.json"), change=another, lines=cut)
        self.assertEqual(code, 4, said)
        for kind in measure.SAMPLES:
            self.assertIn(f"\n{kind}: PASSED, BUT A RUN WAS CUT OFF AND A PERSON MUST LOOK AT THE REASON\n", said)
        self.assertEqual({one["verdict"] for one in json.loads((self.top / "target/cut.json").read_text())["results"].values()},
                         {"passed, but a run was cut off and a person must look at the reason"})
        self.assertEqual(said.count(f"run-1 WAS CUT OFF, as the one who judges says: {why}. Not measured in it: memory:5"), 2, said)
        self.assertIn("no watch shows how long its machine lived", said)
        # Nobody can call it cut off when a line in the middle is gone, or the end is there.
        self.no_result("--cut-off", f"run-1={why}", change=another, lines=lambda lines: [one for one in cut(lines) if one["number"] != 4])
        self.no_result("--cut-off", f"run-1={why}", says="run-1: it was not cut off")
        self.no_result("--cut-off", f"run-7={why}", says="no log has the run run-7")
        for bad in ("run-1", "run-1=", "run-1=x"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                measure.main(["judge", "--system", "arch", "--commit", self.commit, "--archive", "x", "--cut-off", bad, "log"])

    def test_the_watch_shows_how_long_a_cut_machine_lived(self) -> None:
        watched = self.watch()
        for one in watched[1000:]:
            one["machines"] = {}
        when = watched[950]["time_ns"]
        self.assertIn("saw a machine for 98 s after its last line, then it was gone", measure.alive_after([watched], when))
        self.assertIn("saw a machine for 6 s after its last line, then the watch ended", measure.alive_after([watched[:954]], when))

    def test_a_limit_that_is_exceeded_stays_one_beside_a_cut_run(self) -> None:
        def slow(records: list[dict]) -> list[dict]:
            for one in records[:5]:
                one["series"][0]["samples"] = start_rows([401 * MS] * 20, one["block"] * 100)
            return records
        code, said = self.judge("--cut-off", "run-1=the disk was full", change=slow, lines=lambda lines: lines[:-1])
        self.assertEqual(code, 1, said)

    def test_a_measurement_needs_one_run_that_planned_everything(self) -> None:
        def alone(records: list[dict]) -> list[dict]:
            for n, one in enumerate(sorted(records, key=lambda one: measure.span(one)[0])):
                one["run"] = f"run-{n}"
            return records
        self.no_result(change=alone, says="run-0: the first run did not plan every block")

        def early(records: list[dict]) -> list[dict]:  # one block first, and then all others
            records[0]["run"] = "run-0"
            return records
        self.no_result(change=early, says="run-0: the first run did not plan every block")

        def after_it(records: list[dict]) -> list[dict]:  # a block that the full run measured well
            wanted = {"system": records[0]["system"], "source_tree": self.tree, "versions": {"new": records[0]["series"][0]["identity"]}}
            return [*records, self.again(3, 2, wanted, False, "run-2")]
        self.no_result(change=after_it, says="block 3 was measured again after a quiet series")

    def test_lines_that_do_not_make_one_whole_run(self) -> None:
        for how in (lambda x: x[1:], lambda x: x[:-1], lambda x: [*x[:3], x[2], *x[3:]], lambda x: [x[0], x[2], x[1], *x[3:]],
                    lambda x: [*x, {**x[-1], "number": 12}], lambda x: [x[0], {**x[0], "number": 1}, *({**one, "number": n} for n, one in enumerate(x[1:], 2))],
                    lambda x: [{**x[0], "plan": x[0]["plan"][::-1]}, *x[1:]], lambda x: [{**x[0], "plan": [*x[0]["plan"], "start:1"]}, *x[1:]],
                    lambda x: [*x[:-1], {**x[-1], "error": "the disk was full"}], lambda x: [*x[:-1], {**x[-1], "time_ns": T0}],
                    lambda x: [{**x[0], "trial": True}, *x[1:]], lambda x: []):
            self.no_result(lines=how)

    def test_a_plan_that_names_a_block_twice(self) -> None:
        lines = logged([record("start", 1, DEBIAN, {"new": GOOD_START[:20]})])
        lines = [{**one, "trial": True} for one in lines]
        self.assertEqual(measure.check_runs(lines, {}, []), ([], []))
        lines[0]["plan"] *= 2
        self.assertIn("not those of its plan", measure.check_runs(lines, {}, [])[0][0])

    def test_a_run_with_more_tries_than_it_was_allowed(self) -> None:
        def change(records: list[dict]) -> list[dict]:
            wanted = {"system": records[0]["system"], "source_tree": self.tree, "versions": {"new": records[0]["series"][0]["identity"]}}
            early = record("start", 3, wanted, {"new": [1] * 20}, begin=T0 + 2900 * SECOND + 3, during={"steal": 500_000})
            return [*records, early]
        code, said = self.judge(change=change)
        self.assertEqual(code, 0, said)
        self.no_result(change=change, lines=lambda lines: [{**lines[0], "tries": 1}, *lines[1:]], says="more tries of a block than it was allowed")

    # 5. Every field counts.
    def test_fields_that_must_have_one_value(self) -> None:
        for name, bad, says in (("format", 7, "format is none of"), ("arch", "aarch64", "of the kind aarch64")):
            self.no_result(change=lambda records: [{**one, name: bad} for one in records], says=says)

        def planted(records: list[dict]) -> list[dict]:
            records[3]["series"][0]["planted"] = "systemd-run --user"
            return records
        self.no_result(change=planted, says="a foreign program was planted")

    def test_judge_knows_both_processors_and_refuses_numbers_of_the_other(self) -> None:
        def fake_elf(machine: int) -> bytes:
            return b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + machine.to_bytes(2, "little") + b"\x00" * 44 + self.program(self.commit)

        arm_archive = self.pack("arm.tar.gz", 1_700_000_000, b"one\n", fake_elf(183), fake_elf(183))
        x86_archive = self.pack("x86.tar.gz", 1_700_000_000, b"one\n", fake_elf(62), fake_elf(62))

        # Positive controls: each processor passes with its own records and archive.
        code, said = self.judge(system="ubuntu-24.04", arch="x86_64", archive=x86_archive)
        self.assertEqual(code, 0, said)
        self.assertIn("System: ubuntu-24.04 (x86_64)", said)
        code, said = self.judge(system="ubuntu-24.04", arch="aarch64", archive=arm_archive)
        self.assertEqual(code, 0, said)
        self.assertIn("System: ubuntu-24.04 (aarch64)", said)

        # Red checks: each processor refuses numbers from the other processor.
        self.no_result(
            system="ubuntu-24.04",
            arch="x86_64",
            archive=x86_archive,
            change=lambda records: [{**one, "arch": "aarch64"} for one in records],
            says="the processor is of the kind aarch64, not x86_64",
        )
        self.no_result(
            system="ubuntu-24.04",
            arch="aarch64",
            archive=arm_archive,
            change=lambda records: [{**one, "arch": "x86_64"} for one in records],
            says="the processor is of the kind x86_64, not aarch64",
        )
        # Mixed blocks from both processors are refused as different computers and wrong processor.
        self.no_result(
            system="ubuntu-24.04",
            arch="aarch64",
            archive=arm_archive,
            change=lambda records: [{**one, "arch": "x86_64"} if i == 0 else one for i, one in enumerate(records)],
            says="the processor is of the kind x86_64, not aarch64",
        )
        # ELF binary for the wrong processor inside the archive is also refused.
        self.no_result(
            system="ubuntu-24.04",
            arch="aarch64",
            archive=x86_archive,
            says="the archive binary sandyard is not built for aarch64",
        )
        self.no_result(
            system="ubuntu-24.04",
            arch="x86_64",
            archive=arm_archive,
            says="the archive binary sandyard is not built for x86_64",
        )
        # Unknown processor is refused on the command line.
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
            measure.main(["judge", "--system", "ubuntu-24.04", "--arch", "riscv64",
                          "--commit", self.commit, "--archive", str(x86_archive), "log"])
        self.assertEqual(stop.exception.code, 2)

    def test_blocks_of_different_computers(self) -> None:
        for name, other in (("memory_bytes", 64 << 30), ("virtual", "none"), ("pretty", "B"), ("kernel", "6.2"), ("kvm", True)):
            def change(records: list[dict]) -> list[dict]:
                self.in_a_machine(records)[6][name] = other
                return records
            self.no_result(change=change, watches=(self.watch(),), both=True, says="different computers")

        def one_series(records: list[dict]) -> list[dict]:  # the second version had fewer processors
            series = records[6]["series"][1]
            series["looks"] = [{**look, "cpus": CPUS // 2, "ticks": {name: n // 2 for name, n in look["ticks"].items()}}
                               for look in series["looks"]]
            return records
        self.no_result(change=one_series, both=True, says="different computers")

        def a_page(records: list[dict]) -> list[dict]:
            records[6]["memory_bytes"] += 4096  # as after another start of the same machine
            return records
        code, said = self.judge(change=a_page)
        self.assertEqual(code, 0, said)

    def test_a_reading_of_the_memory_that_is_no_text_of_digits(self) -> None:
        for bad in (True, 43e6, 43_000_000, "43000000.0", " 43000000", "4_3000000", "\u0664\u0663", "0", "+43000000"):
            def change(records: list[dict]) -> list[dict]:
                for one in records[5:]:
                    one["series"][0]["samples"] = [[row[0], bad] for row in one["series"][0]["samples"]]
                return records
            self.no_result(change=change)

    def test_every_field_is_held_against_the_description(self) -> None:
        nonsense = (NAN, INFINITY, True, 1.0, -1, 10**30, None, "", "\x1b[2J", "x\n", [], {}, [1], {"a": 1})
        lines = logged([record(kind, 1, UBUNTU, {name: values[:measure.SAMPLES[kind]] for name in ("new", "old")})
                        for kind, values in (("start", GOOD_START), ("memory", GOOD_MEMORY))])
        self.assertEqual({one["kind"] for one in lines}, set(measure.LINES))
        looked = 0
        for good in [*lines, host(T0, 2)[0]]:
            def fits(one) -> bool:
                if "machines" in good:
                    return not measure.read_watch(json.dumps(one))[1]
                return not measure.from_log(measure.to_line(one))[1]
            self.assertTrue(fits(good))
            for path, value in places(good):
                if path[:2] == ("series", 1) and len(path) > 2:
                    continue  # the second version has the same fields
                name = path[-1] if path else None
                for bad in nonsense if path else ():
                    allowed = (name in ("error", "planted") and bad is None or name in ("trial", "kvm") and bad is True
                               or name == "error" and bad == "x\n" or name == measure.KERNEL and bad == -1
                               or name in ("groups", "machines") and bad in ({}, {"a": 1}) or name == "samples" and bad == [])
                    self.assertEqual(fits(changed(good, path, put(bad))), allowed, (good.get("kind"), path, bad))
                    looked += 1
                if path and isinstance(name, str) and "groups" not in path[:-1] and "machines" not in path[:-1]:
                    self.assertFalse(fits(changed(good, path, lambda inner, name: inner.pop(name))), path)
                if isinstance(value, dict) and name not in ("groups", "machines"):
                    self.assertFalse(fits(changed(good, (*path, "more"), put(1))), path)
        self.assertGreater(looked, 1000)

    def test_a_field_that_stands_there_twice(self) -> None:
        good = logged([record("start", 1, DEBIAN, {"new": GOOD_START[:20]})])[1]
        text = measure.to_line(good).split(" ", 2)[2].replace('"kvm":false', '"kvm":true,"kvm":false')
        line = f"{measure.PREFIX} {hashlib.sha256(text.encode()).hexdigest()} {text}"
        self.assertEqual(json.loads(text), good)
        self.assertEqual(measure.from_log(line)[0], [])
        self.assertIn("not written like this", measure.from_log(line)[1][0])
        look = json.dumps(self.watch()[0])
        self.assertEqual(measure.read_watch(look)[1], [])
        self.assertIn("not written like this", measure.read_watch(look.replace('"cpus": 32', '"cpus": 9, "cpus": 32'))[1][0])

    # 6. Broken input is no result, and never "a limit is exceeded".
    def test_broken_input_has_the_code_for_no_result(self) -> None:
        for bad in ([], 7, None, "word", {"kind": []}, {"kind": "start"}):
            self.no_result(lines=lambda lines: [*lines, measure.to_line(bad)])
        far = json.dumps({**self.watch()[0], "time_ns": 10**30})
        for bad in (far, json.dumps({**self.watch()[0], "time_ns": "late"}) + "\n" + far, "[]\n", "7", "", "\x00\udcff" * 9, "[" * 100_000):
            file = self.top / "bad"
            file.write_bytes(bad.encode(errors="surrogateescape"))
            self.no_result("--watch", str(file))
        for when in (10**30, 10**19, 0, -5):
            self.no_result(change=lambda records: records, lines=lambda lines: [
                changed(one, ("series", 0, "looks", 0, "time_ns"), put(when)) if one["kind"] == "start" else one for one in lines])

    def test_files_that_are_not_there_or_no_archives(self) -> None:
        (self.top / "text").write_text("no archive\n")
        empty = self.top / "empty.tar.gz"
        with tarfile.open(empty, "w:gz"):
            pass
        self.no_result("--watch", str(self.top / "nowhere"))
        self.no_result(str(self.top / "nowhere"))
        self.no_result(str(self.top / "text"), says="holds no run")
        for archive, commit in ((self.top / "nowhere", self.commit), (self.top / "text", self.commit), (empty, self.commit),
                                (self.archive, "e" * 40)):
            with contextlib.redirect_stderr(io.StringIO()) as said:
                code = measure.main(["judge", "--system", "debian-13-server", "--commit", commit, "--archive", str(archive), "log"])
            self.assertEqual(code, 3, said.getvalue())
            self.assertIn("NO RESULT", said.getvalue())


class Printed(unittest.TestCase):
    """What run_measure prints around its blocks."""

    def measured(self, series) -> tuple[list[dict], BaseException | None]:
        run, said, failure = mock.Mock(), io.StringIO(), None
        run.detect_system.return_value = ("Debian", "debian", "13", "6.1", "x86_64")
        run.has_active_graphical_session.return_value = False
        with (mock.patch.object(measure, "load_run", return_value=run), mock.patch.object(measure, "Bench") as bench,
              mock.patch.object(measure, "git", return_value=b"c" * 40), mock.patch.object(measure, "clean_tree", return_value="c" * 40),
              mock.patch.object(measure.subprocess, "run", return_value=mock.Mock(stdout="kvm\n")),
              mock.patch.object(measure.time, "sleep"), contextlib.redirect_stdout(said)):
            bench.return_value.series = series
            try:
                measure.main(["measure", "--commit", "a" * 40, "--archive", str(SCRIPT), "--trial", "--this-computer-may-be-changed"])
            except BaseException as error:
                failure = error
        run.stop_user_session.assert_called_once()
        records, damaged = measure.from_log(said.getvalue())
        self.assertEqual(damaged, [])
        return records, failure

    def series(self, kind: str, version: str) -> dict:
        values = {"new": (GOOD_START if kind == "start" else GOOD_MEMORY)[:measure.SAMPLES[kind]]}
        return record(kind, 1, DEBIAN, values, begin=measure.time.time_ns())["series"][0]

    def test_a_trial_prints_its_begin_its_blocks_and_its_end(self) -> None:
        records, failure = self.measured(self.series)
        self.assertIsNone(failure)
        self.assertEqual([(one["number"], one["kind"]) for one in records], [(0, "begin"), (1, "start"), (2, "memory"), (3, "end")])
        self.assertEqual((records[0]["plan"], records[0]["tries"], records[3]["error"]), (["start:1", "memory:1"], 3, None))

    def test_a_failure_is_the_end_and_a_signal_is_none(self) -> None:
        def ends(error: BaseException) -> dict:
            def series(kind: str, version: str) -> dict:
                raise error
            records, failure = self.measured(series)
            self.assertIs(failure, error)
            return records[-1]
        self.assertEqual(ends(ValueError("caf\xe9 broke"))["error"], "caf? broke")
        self.assertEqual(ends(SystemExit("A run failed"))["error"], "A run failed")
        for signal in (SystemExit(143), KeyboardInterrupt()):
            self.assertEqual(ends(signal)["kind"], "begin")


if __name__ == "__main__":
    unittest.main()
