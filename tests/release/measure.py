#!/usr/bin/env python3
"""Measure the start time and the idle memory of an installed Sandyard, and judge the result.

  measure.py measure --commit C --archive A [--release R] [--old-commit C --old-archive A] [--part start:3] [--trial]
      On a disposable machine only: installs the archive, measures in blocks and prints one line of
      raw values for each block. With an old version, both are measured in turns. Without one, the
      new version is measured alone.
  measure.py watch --machine 'NAME-*.scope' --out FILE
      On the computer around a virtual machine: writes how busy everything else there was.
  measure.py judge --system NAME --commit C --archive A [--release R] [--old-commit C --old-archive A]
                   [--watch FILE] [--cut-off RUN=REASON] LOG...
      Anywhere in the repository: reads the lines from the logs and judges them.
      Exit code 0: every limit holds. 1: a limit is exceeded. 3: no result, also for broken input.
      4: every limit holds, but a run was cut off, and a person must look at the reason.
      Without an old version only the fixed limits count, and the result says that nothing was
      compared. Give the old version here exactly when it was measured, else there is no result.

--release R is the archive that is to be released, built or downloaded apart from the measured one. Every byte of the
two must be the same. Without it only the name in `sandyard` is looked at, and each verdict says so: `sandyard-wall`
names nothing. packaging/release.py compares the checksums with its own build in any case.

The measuring itself is in tests/start_time.rs and tests/memory.rs. A full measurement of one version
has 5 blocks of 20 pairs and 5 blocks of 4 idle yards. A disturbance costs only its own block: a later
run with --part fills in what the full run left disturbed or did not reach, and nothing else.

Whether a block was disturbed is decided by `disturbance` and `host_disturbance`. They get the
counters of the computer and never a measured value. What Sandyard itself uses never counts as a
disturbance, so a slow or hungry version cannot get rid of its own bad blocks.

The judge first holds every line against one strict description, `LINES` and `LOOK_AROUND`. One line
that does not fit, one that is missing, or two runs at the same time, and there is no result at all.
All this is for mistakes, bad luck and a reader who sees only the verdict, not against somebody who forges
the files: the checksum is no signature, and impossible values that were made on purpose are not looked for.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fnmatch
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = Path(__file__).resolve().parents[2] / "packaging" / "evidence.py"
CGROUPS = Path("/sys/fs/cgroup")
PREFIX = "sandyard-measurement"

BLOCKS = 5
SAMPLES = {"start": 20, "memory": 4}  # in each block, so 100 pairs and 20 idle yards
IDLE_NS = 30 * 10**9  # each reading of the memory comes after this time
MAX_TRIES = 3  # of one block in all machines together, when it was disturbed
EVERY_BLOCK = [f"{kind}:{n}" for kind in SAMPLES for n in range(1, BLOCKS + 1)]  # the plan of a full run
PASSED, PASSED_CUT_OFF = "passed", "passed, but a run was cut off and a person must look at the reason"
FORMAT = 2  # of the lines
ARCH = "x86_64"  # default processor architecture
ARCHES = ("x86_64", "aarch64")
ELF_MACHINES = {"x86_64": 62, "aarch64": 183}

MS = 10**6
MIB = 1 << 20
START_MEDIAN_NS, START_P95_NS, START_GROWTH_NS = 400 * MS, 500 * MS, 50 * MS
MEMORY_MEDIAN, MEMORY_GROWTH = 45 * MIB, 3 * MIB

# When a computer counts as quiet, in thousandths. They are fixed here, before any real measurement.
QUIET_NS = 10 * 10**9  # the look before each series, while nothing of Sandyard runs
SETTLE_LOOKS = 30
BEFORE_BUSY = 20  # of all processors together
BEFORE_PRESSURE = 20  # of the time, for each of processor, disk and memory
DURING_STEAL = 5  # processor time that the computer around this machine took away
DURING_FOREIGN = 20  # of all processors together, for programs that are not part of the measurement
HOST_FOREIGN = 50  # of all processors of the computer around this machine
HOST_BELOW = 10  # so much less than the machine alone the whole computer may seem to have used
HOST_GAP_NS = 10 * 10**9  # the longest time between two looks at that computer
HOST_MARGIN_NS = 5 * 10**9  # the clocks of the two can differ a little
AFTER_NS = HOST_MARGIN_NS + 5 * 10**9  # the machine lives on after its last block, for the look after the margin
CLOCK = 50  # so much the clock may differ from the ticks of the processors
TICK_NS = 10**7  # the unit in /proc/stat
HAIR_US = 100_000  # counters that belong together are read one after the other
MEMORY_HAIR = 16 * MIB  # two starts of the same machine differ by a page or so

# The slice of the offline service of 0.3, which has it from the `@` in its name. See Bench.offline_slice.
OFFLINE = "app.slice/app-sandyard\\x2doffline.slice"

# What belongs to the measured thing, with the reason. MANAGER is the systemd of the user. Everything
# that is not named here is a disturbance. The judge refuses when its own list is not that of the
# candidate, so a name cannot be added after a measurement to save a series.
OURS = {
    "init.scope": "the systemd of the computer; it makes and ends the control groups of each yard",
    "system.slice/systemd-journald.service": "it writes down that the services of a yard start and end",
    "system.slice/dbus.service": "it carries the messages between the two systemd and the login service",
    "system.slice/dbus-broker.service": "the same on systems with this message service",
    "MANAGER/init.scope": "the systemd of the user; Sandyard asks it to start and to end each yard",
    "MANAGER/sandyard.slice": "the yards with all that runs in them",
    f"MANAGER/{OFFLINE}": "Sandyard's own offline service, which each start uses",
    "MANAGER/app.slice/dbus.service": "it carries the orders of Sandyard to the systemd of the user",
    "MANAGER/app.slice/dbus-broker.service": "the same on systems with this message service",
    "MANAGER/session.slice/dbus.service": "the same where the service has this place",
    "MANAGER/session.slice/dbus-broker.service": "the same on systems with this message service",
}
# Three more parts have no fixed place.
MEASURING = "this program"  # with the test that it runs, and the sandyard commands that the test starts
KERNEL = "the kernel"  # work outside of every group; for whom it was cannot be told
ENDED = "ended slices of the user"  # sandyard.slice, which ends with its last yard

# Name: the values of ID, VERSION_ID and desktop (None: either).
SYSTEMS: dict[str, tuple[tuple[str, ...], str | None, bool | None]] = {
    "debian-13-server": (("debian",), "13", False),
    "debian-13-desktop": (("debian",), "13", True),
    "ubuntu-24.04": (("ubuntu",), "24.04", None),
    "ubuntu-26.04": (("ubuntu",), "26.04", None),
    "arch": (("arch", "omarchy"), None, None),
}

# What a verdict says about --release, in the JSON and in words.
RELEASE = {
    "not compared": "No --release was given, so nothing shows that the new archive has the bytes that are released.",
    "the same": "The new archive was compared with the released one, and every byte is the same.",
    "another": "The new archive was compared with the released one, and it is another one.",
}
NOT_COMPARED = "No version before was given, so nothing was compared. Only the fixed limits count here."


class Unreadable(Exception):
    """A record that says nothing, so it can never be part of a pass."""


def open_regular(file: Path) -> tuple[int, os.stat_result]:
    """Open a regular file without waiting. A pipe or another thing that is no regular file is refused."""
    try:
        fd = os.open(file, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise Unreadable(f"{file} cannot be read: {error}") from error
    found = os.fstat(fd)
    if not stat.S_ISREG(found.st_mode):
        os.close(fd)
        raise Unreadable(f"{file} is no regular file")
    return fd, found


def regular_bytes(file: Path) -> bytes:
    """The bytes of a regular file. A pipe or another thing that is no regular file is refused without waiting."""
    fd, _found = open_regular(file)
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def regular_text(file: Path) -> str:
    return regular_bytes(file).decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# What a line may hold
# ---------------------------------------------------------------------------
# Each check gets a value and its place, and raises Unreadable. The kinds are compared exactly:
# true is no number here, and neither are 1.0, NaN and Infinity.

def number(least: int, most: int):
    def check(value, place: str) -> None:
        if type(value) is not int or not least <= value <= most:
            raise Unreadable(f"{place} is no whole number from {least} to {most}")
    return check


def text(pattern: str):
    def check(value, place: str) -> None:
        if type(value) is not str or not re.fullmatch(pattern, value):
            raise Unreadable(f"{place} is not as it must be")
    return check


def one_of(*wanted):
    def check(value, place: str) -> None:
        if not any(type(value) is type(one) and value == one for one in wanted):
            raise Unreadable(f"{place} is none of {', '.join(map(repr, wanted))}")
    return check


def either(first, second):
    def check(value, place: str) -> None:
        try:
            first(value, place)
        except Unreadable:
            second(value, place)
    return check


def rows(check_row, least: int, most: int):
    def check(value, place: str) -> None:
        if type(value) is not list or not least <= len(value) <= most:
            raise Unreadable(f"{place} is no list of {least} to {most}")
        for n, one in enumerate(value):
            check_row(one, f"{place}[{n}]")
    return check


def row(*checks):
    def check(value, place: str) -> None:
        rows(lambda *_: None, len(checks), len(checks))(value, place)
        for n, (check_one, one) in enumerate(zip(checks, value)):
            check_one(one, f"{place}[{n}]")
    return check


def fields(**checks):
    """Exactly these names, not one more or less."""
    def check(value, place: str) -> None:
        if type(value) is not dict or set(value) != set(checks):
            odd = sorted(set(value) ^ set(checks)) if type(value) is dict else type(value).__name__
            raise Unreadable(f"{place} has not exactly its fields: {odd!r:.200}")
        for name, check_one in checks.items():
            check_one(value[name], f"{place}.{name}")
    return check


def names(check_name, check_one, most: int):
    def check(value, place: str) -> None:
        if type(value) is not dict or len(value) > most:
            raise Unreadable(f"{place} is no table of names")
        for name, one in value.items():
            check_name(name, f"a name in {place}")
            check_one(one, f"{place}[{name!r}]")
    return check


COUNTER = number(0, 10**18)
TIME_NS = number(1_600_000_000 * 10**9, 4_000_000_000 * 10**9)  # the years 2020 to 2096
YES_NO = one_of(True, False)
WORDS = text(r"[ -~]{1,300}")
SHA256, GIT_NAME = text(r"[0-9a-f]{64}"), text(r"[0-9a-f]{40}")
SAMPLE_NUMBER, DECIMAL, BYTES = text(r"[1-9][0-9]?"), text(r"[0-9]{1,6}\.[0-9]{9}"), text(r"[1-9][0-9]{0,14}")
LOAD = text(r"([0-9]+\.[0-9]{2} ){3}[0-9]+/[0-9]+ [0-9]+")
PRESSURE = fields(cpu=COUNTER, io=COUNTER, memory=COUNTER)
PART = text(rf"({'|'.join(SAMPLES)}):[1-{BLOCKS}]")

# Where a program of somebody else can run: beside Sandyard's offline service, in a slice of its own
# beside that of the yards, and as a service of the computer.
PLACES = (["systemd-run", "--user"], ["systemd-run", "--user", "--slice=planted.slice"], ["sudo", "systemd-run"])

LOOK = fields(
    time_ns=TIME_NS, cpus=number(1, 4096), load=LOAD, pressure_us=PRESSURE,
    ticks=fields(total=COUNTER, idle=COUNTER, steal=COUNTER), foreign_us=COUNTER,
    # The kernel's part is a sum that is counted in ticks minus finer ones, so it can be below zero.
    ours_us=fields(**dict.fromkeys([*OURS, MEASURING, ENDED], COUNTER), **{KERNEL: number(-10**18, 10**18)}),
    own=text(r"/[!-~]{1,1000}"), uid=number(0, 2**32 - 2), groups=names(text(r"[ -~]{1,1000}"), COUNTER, 10_000),
)
LOOK_AROUND = fields(time_ns=TIME_NS, cpus=number(1, 4096), load=LOAD, pressure_us=PRESSURE, cpu_us=COUNTER,
                     machines=names(text(r"[!-~]{1,300}"), COUNTER, 100))


def series_of(sample) -> object:
    return fields(
        version=one_of("new", "old"), looks=rows(LOOK, 3, 3), samples=rows(sample, 0, max(SAMPLES.values())),
        identity=fields(commit=GIT_NAME, archive_sha256=SHA256, sandyard_sha256=SHA256, wall_sha256=SHA256),
        error=either(one_of(None), text(r"[ -~\n]{1,5000}")),
        planted=one_of(None, *(" ".join(place) for place in PLACES)))


def line_of(kind: str, **more) -> object:
    return fields(format=one_of(FORMAT), run=text(r"run-[0-9a-f-]{1,40}"), number=number(0, 1000), kind=one_of(kind),
                  trial=YES_NO, **more)


def block_of(kind: str, sample) -> object:
    return line_of(
        kind, block=number(1, BLOCKS), system=one_of(*SYSTEMS), pretty=WORDS, kernel=WORDS, arch=text(r"[0-9a-z_]{1,20}"),
        virtual=text(r"[a-z0-9-]{1,40}"), kvm=YES_NO, memory_bytes=number(1, 2**50), source_tree=GIT_NAME,
        series=rows(series_of(sample), 1, 2))


# Every line that a run prints: one at its begin, one for each try of a block, one at its end.
LINES = {
    "begin": line_of("begin", time_ns=TIME_NS, plan=rows(PART, 1, BLOCKS * len(SAMPLES)), tries=number(1, MAX_TRIES)),
    "start": block_of("start", row(SAMPLE_NUMBER, DECIMAL, DECIMAL, DECIMAL, DECIMAL)),
    "memory": block_of("memory", row(SAMPLE_NUMBER, BYTES)),
    "end": line_of("end", time_ns=TIME_NS, error=either(one_of(None), text(r"[ -~\n]{1,5000}"))),
}


def check_line(record) -> None:
    kind = record.get("kind") if type(record) is dict else None
    if type(kind) is not str or kind not in LINES:
        raise Unreadable("it is of no known kind")
    LINES[kind](record, kind)


def plain(words: str) -> str:
    """Text of other programs, as a line may hold it."""
    return re.sub(r"[^ -~\n]", "?", words)[-5000:] or "no words"


# ---------------------------------------------------------------------------
# How quiet the computer was
# ---------------------------------------------------------------------------

def over(part: int, whole: int, thousandths: int) -> bool:
    return part * 1000 > whole * thousandths


def percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.2f}%"


def differences(first: dict, last: dict) -> dict[str, int]:
    """What the counters of two looks say about the time between them."""
    result = {"ns": last["time_ns"] - first["time_ns"], "cpus": last["cpus"]}
    for name in ("total", "idle", "steal"):
        result[name] = last["ticks"][name] - first["ticks"][name]
    for name in ("cpu", "io", "memory"):
        result[name] = last["pressure_us"][name] - first["pressure_us"][name]
    # A sum minus our own part, read one after the other. It can be a hair below zero.
    foreign = last["foreign_us"] - first["foreign_us"]
    result["foreign_us"] = 0 if -HAIR_US <= foreign < 0 else foreign
    if result["ns"] <= 0 or result["total"] <= 0 or min(result.values()) < 0:
        raise Unreadable("the counters of the computer went backwards")
    if result["idle"] + result["steal"] > result["total"]:
        raise Unreadable("the processors had more idle and taken time than time")
    if any(first[name] != last[name] for name in ("cpus", "own", "uid")):
        raise Unreadable("two looks do not belong together")
    return result


def clock_changed(d: dict[str, int]) -> bool:
    """The ticks do not follow the clock. A clock set forward would make everything look small."""
    return over(abs(d["total"] * TICK_NS - d["cpus"] * d["ns"]), d["cpus"] * d["ns"], CLOCK)


def restless(first: dict, last: dict) -> list[str]:
    """Reasons why the look before a series was not quiet. Nothing of Sandyard runs in it."""
    d = differences(first, last)
    reasons = []
    if d["ns"] < QUIET_NS:
        reasons.append("the look before the series was too short")
    if clock_changed(d):
        reasons.append("the clock was changed before the series")
    if over(d["total"] - d["idle"], d["total"], BEFORE_BUSY):
        reasons.append(f"processors {percent(d['total'] - d['idle'], d['total'])} busy before the series")
    for name in ("cpu", "io", "memory"):
        if over(d[name] * 1000, d["ns"], BEFORE_PRESSURE):
            reasons.append(f"{name} pressure {percent(d[name] * 1000, d['ns'])} before the series")
    return reasons


def disturbance(looks: list[dict]) -> list[str]:
    """Reasons why a series was disturbed, from the looks before it, at its begin and at its end.

    During a series only two things count: processor time that the computer around this machine took
    away, and what programs outside of the measurement used. Load and pressure are in the record
    too, but Sandyard makes them itself, so they must not decide here.
    """
    before, begin, end = looks
    reasons = restless(before, begin)
    d = differences(begin, end)
    if clock_changed(d):
        reasons.append("the clock was changed during the series")
    if over(d["steal"], d["total"], DURING_STEAL):
        reasons.append(f"{percent(d['steal'], d['total'])} of the processor time was taken away")
    capacity = d["cpus"] * d["ns"]
    if over(d["foreign_us"] * 1000, capacity, DURING_FOREIGN):
        reasons.append(f"other programs used {percent(d['foreign_us'] * 1000, capacity)} of the processors")
    return reasons


def host_window(watches: list[list[dict]], begin_ns: int, end_ns: int) -> list[dict]:
    """The looks at the computer around the machine that enclose this time, all from one watch, or none."""
    for watch in watches:
        first = [n for n, look in enumerate(watch) if look["time_ns"] <= begin_ns - HOST_MARGIN_NS]
        last = [n for n, look in enumerate(watch) if look["time_ns"] >= end_ns + HOST_MARGIN_NS]
        if first and last:
            window = watch[first[-1]:last[0] + 1]
            steps = [b["time_ns"] - a["time_ns"] for a, b in zip(window, window[1:])]
            return window if max(steps) <= HOST_GAP_NS else []
    return []


def host_foreign(window: list[dict]) -> tuple[int, int]:
    """What everything but the machine used, and what all processors could give, in nanoseconds."""
    a, b = window[0], window[-1]
    machines = sum(max(us - a["machines"][name], 0) for name, us in b["machines"].items() if name in a["machines"])
    used = b["cpu_us"] - a["cpu_us"] - machines
    capacity = b["cpus"] * (b["time_ns"] - a["time_ns"])
    # The whole is counted in ticks and the machine finer, so the rest can be a little below zero.
    if over(-used * 1000, capacity, HOST_BELOW):
        raise Unreadable("the machine used more than the computer around it")
    return max(used, 0) * 1000, capacity


def host_disturbance(watches: list[list[dict]], begin_ns: int, end_ns: int) -> list[str]:
    window = host_window(watches, begin_ns, end_ns)
    if not window:
        return ["the computer around the machine was not watched the whole time"]
    machines = {frozenset(look["machines"]) for look in window}
    if len(machines) != 1 or len(next(iter(machines))) != 1:
        names = sorted(set().union(*machines))
        return [f"not exactly this one machine ran on the computer: {', '.join(names) or 'none seen'}"]
    name = next(iter(next(iter(machines))))
    if any(a["machines"][name] > b["machines"][name] for a, b in zip(window, window[1:])):
        return [f"the machine {name} ended, and another one with its name began"]
    used, capacity = host_foreign(window)
    if over(used, capacity, HOST_FOREIGN):
        return [f"other programs used {percent(used, capacity)} of the computer around the machine"]
    return []


def counted(group: Path) -> int | None:
    """Processor time of a control group and of everything that ever ran in it. None: it has ended."""
    try:
        content = (group / "cpu.stat").read_text()
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENODEV):  # before the file was opened, or while it was open
            return None
        raise
    return int(re.search(r"^usage_usec (\d+)$", content, re.M)[1])


def usage(group: Path) -> int:
    return counted(group) or 0


def children(group: Path) -> list[Path]:
    return [child for child in group.iterdir() if (child / "cpu.stat").is_file()] if group.is_dir() else []


def our_usage(uid: int, own: str, root: Path = CGROUPS) -> tuple[dict[str, int], int]:
    """Processor time of each part of the measured thing by name, and of everything else.

    The counter of a group that ends goes on in the group above it. So a foreign program that has
    ended still counts, unless it was a slice of its own directly below the systemd of the user.
    """
    manager = f"user.slice/user-{uid}.slice/user@{uid}.service"
    ours = {name: usage(root / name.replace("MANAGER", manager)) for name in OURS}
    mine = root / own.lstrip("/")
    if (root / manager).is_relative_to(mine) or any(
            mine.is_relative_to(root / name.replace("MANAGER", manager)) for name in OURS):
        raise RuntimeError(f"This program has no control group of its own: {own}")
    ours[MEASURING] = usage(mine)
    # The sum of a group is read after its parts, so that the difference is never below zero.
    below = sum(usage(group) for group in children(root / manager))
    ours[ENDED] = usage(root / manager) - below
    everything = sum(usage(group) for group in children(root))
    foreign = everything - sum(ours.values())
    ours[KERNEL] = usage(root) - everything
    return ours, foreign


def group_usage(uid: int, root: Path = CGROUPS) -> dict[str, int]:
    """Processor time of each service and session, to say who used it. It decides nothing."""
    user = root / "user.slice" / f"user-{uid}.slice"
    manager = user / f"user@{uid}.service"
    places = [root, root / "system.slice", root / "user.slice", user, manager,
              *(manager / f"{name}.slice" for name in ("app", "session", "background"))]
    return {str(group.relative_to(root)): usage(group) for place in places for group in children(place)}


def used_most(first: dict[str, int], last: dict[str, int], count: int) -> str:
    used = {name: us - first.get(name, 0) for name, us in last.items()}
    most = sorted(used.items(), key=lambda one: -one[1])[:count]
    return ", ".join(f"{name.removeprefix('MANAGER/')} {us / 1000:.0f} ms" for name, us in most if us >= 500) or "nothing"


def others(looks: dict, uid: int) -> dict[str, int]:
    """The services and sessions that are not ours, without the slices that hold ours."""
    manager = f"user.slice/user-{uid}.slice/user@{uid}.service"
    ours = [name.replace("MANAGER", manager) for name in OURS] + [looks["own"].lstrip("/")]
    return {name: us for name, us in looks["groups"].items()
            if not any(one == name or one.startswith(f"{name}/") for one in ours)}


def pressures() -> dict[str, int]:
    """Microseconds since the start of the computer in which something waited for each of these."""
    return {name: int(re.search(r"^some .*total=(\d+)$", Path("/proc/pressure", name).read_text(), re.M)[1])
            for name in ("cpu", "io", "memory")}


def look() -> dict:
    ticks = [int(n) for n in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    own = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::")
    ours, foreign = our_usage(os.getuid(), own)
    return {
        "time_ns": time.time_ns(),
        "cpus": os.cpu_count(),
        "load": Path("/proc/loadavg").read_text().strip(),
        "pressure_us": pressures(),
        "ticks": {"total": sum(ticks), "idle": ticks[3] + ticks[4], "steal": ticks[7]},
        "foreign_us": foreign,
        "ours_us": ours,
        "own": own,
        "uid": os.getuid(),
        "groups": group_usage(os.getuid()),
    }


def host_look(patterns: list[str]) -> dict:
    # Only units of this user, where the tools for virtual machines put them.
    units = CGROUPS / f"user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service/app.slice"
    found = {group.name: counted(group) for group in units.iterdir()
             if any(fnmatch.fnmatch(group.name, pattern) for pattern in patterns)}
    machines = {name: us for name, us in found.items() if us is not None}  # one can end between the two readings
    return {
        "time_ns": time.time_ns(),
        "cpus": os.cpu_count(),
        "load": Path("/proc/loadavg").read_text().strip(),
        "pressure_us": pressures(),
        "cpu_us": usage(CGROUPS),
        "machines": machines,
    }


def read_watch(content: str) -> tuple[list[dict], list[str]]:
    """The looks at the computer around the machine, and what is wrong with them."""
    looks: list[dict] = []
    for number, line in enumerate(content.splitlines(), 1):
        try:
            one = parsed(line)
            LOOK_AROUND(one, "a look")
            if json.dumps(one) != line:
                raise Unreadable("it was not written like this")
            if looks:
                host_step(looks[-1], one)
            looks.append(one)
        except Unreadable as error:
            return looks, [f"line {number} of a watch is damaged: {error}"]
    return looks, [] if looks else ["a watch is empty"]


def host_step(a: dict, b: dict) -> None:
    """Nothing that is counted there goes backwards, or the two looks are not of the same computer.

    A machine may end and come back. That disturbs only the blocks beside it, see `host_disturbance`.
    """
    pairs = [(a["cpu_us"], b["cpu_us"]), *((a["pressure_us"][name], b["pressure_us"][name]) for name in a["pressure_us"])]
    if a["time_ns"] >= b["time_ns"] or a["cpus"] != b["cpus"] or any(first > last for first, last in pairs):
        raise Unreadable("the counters of the computer around the machine went backwards")


def watch(patterns: list[str], out: Path, seconds: float) -> int:
    end = time.monotonic() + seconds
    # A signal to stop waits until the line is whole. It is taken only in the pause between two lines.
    stops = {signal.SIGTERM, signal.SIGINT, signal.SIGHUP}
    signal.pthread_sigmask(signal.SIG_BLOCK, stops)
    with out.open("x", encoding="utf-8") as file:
        while time.monotonic() < end:
            file.write(json.dumps(host_look(patterns)) + "\n")
            file.flush()
            if signal.sigtimedwait(stops, 2):
                break
    return 0


# ---------------------------------------------------------------------------
# What a version is
# ---------------------------------------------------------------------------

def fix_archives(args: argparse.Namespace, folder: Path) -> None:
    """Puts private copies in the place of the archives that were given. Each is opened once, so the bytes that are
    compared, named, judged and installed are the same ones, whatever happens to the files meanwhile."""
    def copy(file: Path, to: Path) -> tuple[int, int]:
        # Without waiting, because a pipe with no writer would hold the opening.
        fd, found = open_regular(file)
        with open(fd, "rb") as given, to.open("xb") as own:
            shutil.copyfileobj(given, own)
        return found.st_dev, found.st_ino

    seen = {}
    for name in ("archive", "release", "old_archive"):
        if (given := getattr(args, name)) is None:
            continue
        given = given.resolve()
        place = folder / name
        place.mkdir()
        seen[name] = copy(given, place / given.name)
        # install.sh needs the checksum beside the archive; on Arm64 run.py also checks build-info and install.sh.
        for beside in (f"{given.name}.sha256", f"{given.name}.build-info", "install.sh"):
            if given.with_name(beside).is_file():
                copy(given.with_name(beside), place / beside)
        setattr(args, name, place / given.name)
    if seen["archive"] == seen.get("release"):
        raise Unreadable("--release is the measured file itself, which shows nothing")


def archive_identity(archive: Path) -> dict[str, str]:
    """The checksums of an archive and of the two programs in it."""
    result = {"archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
    with tarfile.open(archive, "r:gz") as tar:
        for key, name in (("sandyard_sha256", "sandyard"), ("wall_sha256", "sandyard-wall")):
            result[key] = hashlib.sha256(tar.extractfile(name).read()).hexdigest()
    return result


def full_commit(name: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", name):
        raise argparse.ArgumentTypeError("give the full name of the commit, with 40 characters")
    return name


def compared_with_itself(**both: list[str]) -> list[str]:
    """What the two versions have in common. Then the growth would be zero and would say nothing."""
    return [f"the version before is the new one again: both have the same {what}"
            for what, names in both.items() if len(set(names)) < len(names)]


def git(*words: str) -> bytes:
    return subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", *words],
                          cwd=ROOT, env=load_evidence().git_env(), check=True, stdout=subprocess.PIPE).stdout


def clean_tree() -> str:
    """The Git tree of the files here, or nothing when they are not exactly those of a commit."""
    return load_evidence().clean_tree(ROOT)


def elf_machine(data: bytes) -> int | None:
    """ELF e_machine for a little-endian ELF binary, or None for non-ELF fixture data."""
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[5] != 1:
        return None
    return struct.unpack_from("<H", data, 18)[0]


def load_evidence():
    """packaging/evidence.py, which says for which commit a measurement counts."""
    spec = importlib.util.spec_from_file_location("sandyard_evidence", EVIDENCE)
    mod = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_name(commit: str) -> str:
    """What the program of this commit is built from. Up to 0.6.0 no file said it, and only the commit names it."""
    evidence = load_evidence()
    has_list = evidence.git(ROOT, "ls-tree", "--full-tree", commit, "--", evidence.LIST)
    return evidence.source_digest(ROOT, commit) if has_list else commit


def identities_of(versions: dict[str, tuple[str, Path]]) -> dict[str, dict]:
    """What the lines of a run say about each version. The key is from the time when a build had the name of its commit."""
    archives = {name: archive_identity(archive) for name, (_, archive) in versions.items()}
    return {name: {"commit": build_name(commit), **archives[name]} for name, (commit, _) in versions.items()}


def other_programs_since(tree: str, commit: str) -> str:
    """Why a measurement with the programs of this tree does not count for the commit, or nothing."""
    since = load_evidence().again(ROOT, tree, commit)
    return since.why("start_time", "memory")


def archive_problems(archive: Path, commit: str, arch: str | None = None) -> list[str]:
    """The program names what it is built from. That finds a mixed-up archive. Only building it again proves that it
    comes from the commit.

    0.6.0, with which the next version is compared, names its commit there. Its files have the time of that commit, and
    the archive has its README.md.
    """
    name = build_name(commit)
    when = int(git("log", "-1", "--format=%ct", commit)) if name == commit else None
    readme = None if when is None else git("show", f"{commit}:README.md")
    problems: list[str] = []
    with tarfile.open(archive, "r:gz") as tar:
        times = {member.mtime for member in tar.getmembers()}
        same = readme is None or tar.extractfile("README.md").read() == readme
        program, number = tar.extractfile("sandyard").read(), name[:12].encode()
        named = number in program
        # archive.sh puts this word behind the same number when somebody has changed a file.
        changed = number + b", changed" in program
        if (when is not None and times != {when}) or not same or not named or changed:
            problems.append(f"the archive was not built from commit {commit}")
        if arch is not None:
            expected_machine = ELF_MACHINES.get(arch)
            for name in ("sandyard", "sandyard-wall"):
                member = tar.extractfile(name)
                if member is None:
                    continue
                machine = elf_machine(member.read(64))
                if machine is not None and machine != expected_machine:
                    problems.append(f"the archive binary {name} is not built for {arch}")
    return problems


def release_problems(archive: Path, release: Path) -> list[str]:
    """Every byte of the measured archive must be the one that is released. If not, the files that differ."""
    if archive.read_bytes() == release.read_bytes():
        return []
    files = []
    for one in (archive, release):
        with tarfile.open(one, "r:gz") as tar:
            files.append({member.name: tar.extractfile(member).read() for member in tar.getmembers() if member.isreg()})
    ours, theirs = files
    others = sorted(name for name in ours.keys() | theirs.keys() if ours.get(name) != theirs.get(name))
    return [f"the measured archive is not the one of the release, other in: {', '.join(others) or 'the way it was packed'}"]


def judge_problems(commit: str) -> list[str]:
    """The limits, the rule for disturbances and its list of names must be those of the candidate."""
    try:
        if git("show", f"{commit}:tests/release/measure.py") == Path(__file__).read_bytes():
            return []
    except subprocess.CalledProcessError:  # that commit has no such file
        pass
    return [f"this judge is not the measure.py of commit {commit}"]


# ---------------------------------------------------------------------------
# The records
# ---------------------------------------------------------------------------

def to_line(record: dict) -> str:
    content = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return f"{PREFIX} {hashlib.sha256(content.encode()).hexdigest()} {content}"


def parsed(content: str):
    def refuse(word: str) -> None:
        raise ValueError(f"{word} is no number")
    try:
        return json.loads(content, parse_constant=refuse)
    except (ValueError, RecursionError) as error:
        raise Unreadable(f"it is no JSON: {error}") from None


def from_log(content: str) -> tuple[list[dict], list[str]]:
    """The lines of the runs in the output of a machine, and what is wrong with the others."""
    records, problems = [], []
    for number, line in enumerate(content.splitlines(), 1):
        if PREFIX not in line:
            continue
        words = line.split(" ", 2)
        try:
            if len(words) != 3 or words[0] != PREFIX or hashlib.sha256(words[2].encode(errors="replace")).hexdigest() != words[1]:
                raise Unreadable("it does not fit its checksum")
            record = parsed(words[2])
            check_line(record)
            if to_line(record) != line:
                raise Unreadable("it was not written like this")
            records.append(record)
        except Unreadable as error:
            problems.append(f"line {number} of a log holds a damaged record: {error}")
    return records, problems if records or problems else ["a log holds no run"]


def to_ns(decimal: str) -> int:
    seconds, billionths = decimal.split(".")
    return int(seconds) * 10**9 + int(billionths)


def read_table(content: str) -> list[list[str]]:
    """The table that tests/start_time.rs writes."""
    lines = content.splitlines()
    if not lines or lines[0] != "pair\tdirect_start\tdirect_whole\tstart\twhole_run":
        raise Unreadable("the table of the start times has another head")
    return [line.split("\t") for line in lines[1:]]


def read_memory(content: str) -> list[list[str]]:
    """The readings that tests/memory.rs prints."""
    return [list(found) for found in
            re.findall(r"^.* run (\d+) memory\.current = (\d+) bytes$", content, re.M)]


def values_of(kind: str, series: dict) -> list[int]:
    """The added start times in nanoseconds, or the memory in bytes. Anything odd is unreadable."""
    if series["error"] is not None:
        raise Unreadable(f"a run failed: {series['error']}")
    samples, wanted = series["samples"], SAMPLES[kind]
    if [one[0] for one in samples] != [str(n) for n in range(1, wanted + 1)]:
        raise Unreadable(f"not the {wanted} samples 1 to {wanted}, each once and in this order")
    _, begin, end = series["looks"]
    if kind == "memory":
        if end["time_ns"] - begin["time_ns"] < wanted * IDLE_NS:
            raise Unreadable("the yards were not idle for 30 seconds each")
        return [int(one[1]) for one in samples]
    values = []
    for _, *times in samples:
        direct, direct_whole, start, whole = map(to_ns, times)
        # The command says its time while it runs. Otherwise the clock was changed meanwhile.
        if not (0 < direct <= direct_whole and 0 < start <= whole):
            raise Unreadable("a command did not start between its launch and its end")
        values.append(start - direct)
    return values


# ---------------------------------------------------------------------------
# The judge
# ---------------------------------------------------------------------------

def rank(values: list[int], share: int) -> int:
    """As in tests/start_time.rs: the rank is rounded up."""
    return sorted(values)[-(-len(values) * share // 100) - 1]


def twice_median(values: list[int]) -> int:
    """As in tests/memory.rs: the middle of the two middle ones, here without a division."""
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2] + ordered[len(ordered) // 2]


def judge_values(kind: str, values: dict[str, list[int]]) -> tuple[list[str], list[str]]:
    """The numbers of complete samples in words, and every limit that they exceed."""
    said, exceeded = [], []

    def limit(what: str, value: int, most: int, unit: int, word: str) -> None:
        said.append(f"{what}: {value / unit:.3f} {word}, at most {most / unit:g}")
        if value > most:
            exceeded.append(said[-1])

    new, old = values["new"], values.get("old")
    if kind == "start":
        limit("median of the added start time", rank(new, 50), START_MEDIAN_NS, MS, "ms")
        limit("95th percentile of the added start time", rank(new, 95), START_P95_NS, MS, "ms")
        if old is not None:
            said.append(f"version before: median {rank(old, 50) / MS:.3f} ms, 95th {rank(old, 95) / MS:.3f} ms")
            limit("growth of the median", rank(new, 50) - rank(old, 50), START_GROWTH_NS, MS, "ms")
    else:
        limit("median of the idle memory", twice_median(new), 2 * MEMORY_MEDIAN, 2 * MIB, "MiB")
        if old is not None:
            said.append(f"version before: median {twice_median(old) / 2 / MIB:.3f} MiB")
            limit("growth of the median", twice_median(new) - twice_median(old), 2 * MEMORY_GROWTH, 2 * MIB, "MiB")
    return said, exceeded


def order(block: int, both: bool) -> list[str]:
    """Which version goes first changes with each block."""
    if not both:
        return ["new"]
    return ["old", "new"] if block % 2 else ["new", "old"]


def span(record: dict) -> tuple[int, int]:
    return record["series"][0]["looks"][0]["time_ns"], record["series"][-1]["looks"][-1]["time_ns"]


def why_disturbed(record: dict, watches: list[list[dict]]) -> list[str]:
    reasons = [reason for series in record["series"] for reason in disturbance(series["looks"])]
    if record["virtual"] != "none":
        reasons += host_disturbance(watches, *span(record))
    return reasons


def not_wanted(record: dict, wanted: dict) -> list[str]:
    """Why this record is no evidence for the wanted candidate on the wanted system."""
    reasons = []
    if record["system"] != wanted["system"]:
        reasons.append(f"it was measured on {record['system']}")
    expected_arch = wanted.get("arch", ARCH)
    if record["arch"] != expected_arch:
        reasons.append(f"the processor is of the kind {record['arch']}, not {expected_arch}")
    if record["kvm"] and wanted["system"].startswith("debian"):
        reasons.append("the machine had KVM")
    if record["source_tree"] != wanted["source_tree"] and record["source_tree"] not in wanted.get("same_programs", ()):
        reasons.append("the measuring programs come from other files than the candidate's")
    versions = wanted["versions"]
    if [s["version"] for s in record["series"]] != order(record["block"], "old" in versions):
        reasons.append("not the right versions in turns")
    for series in record["series"]:
        if series["identity"] != versions.get(series["version"]):
            reasons.append(f"another candidate was measured as the {series['version']} version")
        if series["planted"] is not None:
            reasons.append("a foreign program was planted beside it")
    return reasons


def times_of(record: dict) -> list[int]:
    if record["kind"] in ("begin", "end"):
        return [record["time_ns"]]
    return [look["time_ns"] for series in record["series"] for look in series["looks"]]


def alive_after(watches: list[list[dict]], when: int) -> str:
    """How long the machine of a run without an end was seen after its last line."""
    for watch in watches:
        for n, look in enumerate(watch):
            if look["time_ns"] >= when:
                seen = [when, *(one["time_ns"] for one in watch[n:] if set(one["machines"]) & set(look["machines"]))]
                then = "the watch ended" if seen[-1] == watch[-1]["time_ns"] else "it was gone"
                return f"the watch saw a machine for {(seen[-1] - when) / 1e9:.0f} s after its last line, then {then}"
    return "no watch shows how long its machine lived after its last line"


def check_runs(records: list[dict], cut_off: dict[str, str], watches: list[list[dict]]) -> tuple[list[str], list[str]]:
    """Whether every run is there with all its lines, one after the other: the problems, and what must be said.

    The lines are numbered and the first one names every block, so nothing can be taken out unseen.
    Only the end of a run can be missing, when its machine was cut off. Then somebody has to say why.
    """
    problems: list[str] = []
    notes: list[str] = []
    runs: dict[str, list[dict]] = {}
    for record in records:
        runs.setdefault(record["run"], []).append(record)
    spans = []
    for name, lines in runs.items():
        times = [when for record in lines for when in times_of(record)]
        spans.append((min(times), max(times), name))
        if times != sorted(times):
            problems.append(f"{name}: its lines, series or looks overlap in time")
        if [record["number"] for record in lines] != list(range(len(lines))):
            problems.append(f"{name}: a line was taken out, is there twice or has another place")
        begin, last = lines[0], lines[-1]
        ended = last["kind"] == "end"
        blocks = lines[1:-1] if ended else lines[1:]
        if begin["kind"] != "begin" or any(record["kind"] not in SAMPLES for record in blocks):
            problems.append(f"{name}: it has not one begin and at most one end")
            continue
        if len({record["trial"] for record in lines}) > 1:
            problems.append(f"{name}: only a part of it is a trial")
        parts = [f"{record['kind']}:{record['block']}" for record in blocks]
        done = list(dict.fromkeys(parts))
        missing = [part for part in begin["plan"] if part not in done]
        if len(set(begin["plan"])) != len(begin["plan"]) or done != begin["plan"][:len(done)] or parts != sorted(parts, key=done.index):
            problems.append(f"{name}: its blocks are not those of its plan, in the same order")
        if any(parts.count(part) > begin["tries"] for part in done):
            problems.append(f"{name}: it has more tries of a block than it was allowed")
        if ended:
            if last["error"] is not None:
                problems.append(f"{name}: it ended with a failure: {last['error']}")
            elif missing:
                problems.append(f"{name}: it should have measured {', '.join(missing)}, but no log has it")
            if name in cut_off:
                problems.append(f"{name}: it was not cut off, its end is there")
        elif name in cut_off:
            notes.append(f"{name} WAS CUT OFF, as the one who judges says: {cut_off[name]}. "
                         f"Not measured in it: {', '.join(missing) or 'nothing'}; {alive_after(watches, max(times))}.")
        else:
            problems.append(f"{name}: its end is missing, and {', '.join(missing) or 'no block'} with it. "
                            "If its machine was cut off, say why with --cut-off")
    spans.sort()
    if spans and not all(record["trial"] for record in records):
        first = spans[0][2]
        if set(runs[first][0].get("plan", [])) != set(EVERY_BLOCK):
            problems.append(f"{first}: the first run did not plan every block. A run with --part can only fill in "
                            "what a full run before it left disturbed or did not reach")
    for (_, end, one), (begin, _, other) in zip(spans, spans[1:]):
        if begin <= end:
            problems.append(f"{one} and {other} overlap in time")
    problems += [f"no log has the run {name} that was cut off" for name in sorted(set(cut_off) - set(runs))]
    return problems, notes


def check_computer(records: list[dict]) -> list[str]:
    """All blocks of both kinds must come from the same kind of computer."""
    blocks = [record for record in records if record["kind"] in SAMPLES]
    same = {(record["pretty"], record["kernel"], record["arch"], record["virtual"], record["kvm"],
             series["looks"][0]["cpus"]) for record in blocks for series in record["series"]}
    sizes = [record["memory_bytes"] for record in blocks] or [0]
    return ["the blocks come from different computers"] if len(same) > 1 or max(sizes) - min(sizes) > MEMORY_HAIR else []


def check_watches(watches: list[list[dict]]) -> list[str]:
    spans = sorted((watch[0]["time_ns"], watch[-1]["time_ns"]) for watch in watches if watch)
    problems = []
    if any(begin <= end for (_, end), (begin, _) in zip(spans, spans[1:])):
        problems.append("two watches overlap in time")
    if len({look["cpus"] for watch in watches for look in watch}) > 1:
        problems.append("the watches come from different computers")
    return problems


def judge_kind(kind: str, records: list[dict], wanted: dict, watches: list[list[dict]], needed: list[int]) -> dict:
    """The verdict on one kind: passed, failed, or no result with every reason."""
    problems: list[str] = []
    blocks: list[str] = []
    values: dict[str, list[int]] = {name: [] for name in wanted["versions"]}
    samples: list[tuple[str, ...]] = []
    seen: dict[int, list[bool]] = {n: [] for n in range(1, BLOCKS + 1)}
    for record in sorted(records, key=lambda one: span(one)[0]):
        name = f"block {record['block']} of {record['run']}"
        problems += [f"{name}: {reason}" for reason in not_wanted(record, wanted)]
        try:
            reasons = why_disturbed(record, watches)
            seen[record["block"]].append(not reasons)
            # Also the values of a disturbed block are shown, so that everybody sees what was left out.
            shown = []
            for series in record["series"]:
                found = values_of(kind, series)
                middle = f"{rank(found, 50) / MS:.1f} ms" if kind == "start" else f"{twice_median(found) / 2 / MIB:.2f} MiB"
                shown.append(f"{series['version']} {middle}")
                if kind == "start":
                    samples += [tuple(one[1:]) for one in series["samples"]]
                if not reasons:
                    values.setdefault(series["version"], []).extend(found)
            blocks.append(f"{name}: {', '.join(shown)}; {'DISTURBED: ' + '; '.join(reasons) if reasons else 'quiet'}")
        except Unreadable as error:
            problems.append(f"{name}: {error}")
    if len(set(samples)) != len(samples):
        problems.append("the same sample is there twice")
    for block, tries in seen.items():
        if not tries:
            if block in needed:
                problems.append(f"block {block} is missing")
        elif True not in tries:
            problems.append(f"block {block} was disturbed each time")
        elif tries.index(True) != len(tries) - 1:
            problems.append(f"block {block} was measured again after a quiet series")
        if len(tries) > MAX_TRIES:
            problems.append(f"block {block} was tried {len(tries)} times, at most {MAX_TRIES}")
    if any(record["trial"] for record in records):
        problems.append("it is a trial, which proves nothing")
    if not problems:
        for version, found in values.items():
            if len(found) != BLOCKS * SAMPLES[kind]:
                problems.append(f"the {version} version has {len(found)} samples")
    said, exceeded = ([], []) if problems else judge_values(kind, values)
    verdict = "no result" if problems else "failed" if exceeded else PASSED
    return {"verdict": verdict, "problems": problems, "numbers": said, "exceeded": exceeded, "blocks": blocks}


def judge(records: list[dict], damaged: list[str], wanted: dict, watches: list[list[dict]],
          cut_off: dict[str, str] | None = None) -> tuple[dict[str, dict], list[str]]:
    """The verdicts, and what must be said beside them. What is damaged anywhere spoils both kinds.

    The records and the looks must have been held against their description before.
    """
    problems, notes = check_runs(records, cut_off or {}, watches)
    if "old" not in wanted["versions"]:
        notes.insert(0, NOT_COMPARED)
    problems = damaged + wanted["problems"] + problems + check_computer(records) + check_watches(watches)
    begins = [record for record in records if record["kind"] == "begin"]
    results = {}
    for kind in SAMPLES:
        needed = list(range(1, BLOCKS + 1))
        if begins and all(record["trial"] for record in begins):  # never a pass, so only its own plan can be missing
            needed = [n for n in needed if any(f"{kind}:{n}" in record["plan"] for record in begins)]
        result = judge_kind(kind, [record for record in records if record["kind"] == kind], wanted, watches, needed)
        if problems:
            result.update(verdict="no result", problems=problems + result["problems"], numbers=[], exceeded=[])
        elif cut_off and result["verdict"] == PASSED:
            result["verdict"] = PASSED_CUT_OFF
        results[kind] = result
    return results, notes


def describe_quiet(record: dict, watches: list[list[dict]]) -> list[str]:
    """Load and pressure before and during each series, for the report."""
    lines = []
    for series in record["series"]:
        before, begin, end = series["looks"]
        for word, a, b in (("before", before, begin), ("during", begin, end)):
            d = differences(a, b)
            pressure = ", ".join(f"{name} {percent(d[name] * 1000, d['ns'])}" for name in ("cpu", "io", "memory"))
            lines.append(
                f"{record['kind']}:{record['block']} {series['version']} {word} ({d['ns'] / 1e9:.0f} s): load {b['load']}; "
                f"pressure {pressure}; busy {percent(d['total'] - d['idle'], d['total'])}, taken away "
                f"{percent(d['steal'], d['total'])}, other programs {percent(d['foreign_us'] * 1000, d['cpus'] * d['ns'])}")
            lines.append(f"    part of the measurement: {used_most(a['ours_us'], b['ours_us'], 20)}")
            lines.append(f"    other programs: {used_most(others(a, a['uid']), others(b, b['uid']), 6)}")
    if window := host_window(watches, *span(record)):
        a, b = window[0], window[-1]
        pressure = ", ".join(f"{name} {percent((b['pressure_us'][name] - a['pressure_us'][name]) * 1000, b['time_ns'] - a['time_ns'])}"
                             for name in ("cpu", "io", "memory"))
        lines.append(f"{record['kind']}:{record['block']} around the machine: load {b['load']}; pressure {pressure}; "
                     f"other programs {percent(*host_foreign(window))}")
    return lines


def run_judge(args: argparse.Namespace) -> int:
    try:
        with tempfile.TemporaryDirectory(prefix="judge-") as folder:
            fix_archives(args, Path(folder))
            versions = {"new": (args.commit, args.archive)}
            if args.old_commit is not None:
                versions["old"] = (args.old_commit, args.old_archive)
            return judge_files(args, versions)
    except Exception as error:  # whatever it is: 1 says that a limit is exceeded, and nothing else
        print(f"NO RESULT: the input cannot be read: {error!r}", file=sys.stderr)
        return 3


def judge_files(args: argparse.Namespace, versions: dict[str, tuple[str, Path]]) -> int:
    trees = {name: git("rev-parse", f"{c}^{{tree}}").decode().strip() for name, (c, _) in versions.items()}
    identities = identities_of(versions)
    arch = getattr(args, "arch", ARCH)
    bytes_differ = release_problems(args.archive, args.release) if args.release else []
    release = "another" if bytes_differ else "the same" if args.release else "not compared"
    wanted = {
        "system": args.system,
        "arch": arch,
        "source_tree": trees["new"],
        "versions": identities,
        "problems": [p for c, a in versions.values() for p in archive_problems(a, c, arch)] + judge_problems(args.commit)
        + compared_with_itself(archive=[one["archive_sha256"] for one in identities.values()], tree=list(trees.values()))
        + bytes_differ,
    }
    records, damaged, watches = [], [], []
    for log in args.logs:
        found, bad = from_log(regular_text(log))
        records += found
        damaged += [f"{log.name}: {problem}" for problem in bad]
    # The programs that measured can be those of another commit, as long as they are the same ones.
    others = {record.get("source_tree") for record in records} - {trees["new"], None}
    wanted["same_programs"] = sorted(tree for tree in others if not other_programs_since(tree, args.commit))
    for file in args.watch:
        looks, bad = read_watch(regular_text(file))
        watches.append(looks)
        damaged += [f"{file.name}: {problem}" for problem in bad]
    results, notes = judge(records, damaged, wanted, watches, dict(args.cut_off))

    print(f"System: {args.system} ({arch})")
    for name, identity in wanted["versions"].items():
        print(f"The {name} version: built from {identity['commit']}, archive {identity['archive_sha256']}")
    for record in records:
        if record["kind"] not in SAMPLES:
            continue
        when = datetime.fromtimestamp(span(record)[0] / 1e9, timezone.utc)
        print(f"\n{when:%Y-%m-%d %H:%M:%S} UTC, {record['pretty']}, kernel {record['kernel']}, {record['run']}")
        try:
            print("\n".join(describe_quiet(record, watches)))
        except Unreadable as error:
            print(f"(its looks cannot be read: {error})")
    for kind, result in results.items():
        result["release"] = release
        print(f"\n{kind}: {result['verdict'].upper()}")
        for part in ("numbers", "exceeded", "problems", "blocks"):
            for line in result[part]:
                print(f"  {'OVER THE LIMIT: ' if part == 'exceeded' else ''}{line}")
        for note in (RELEASE[release], *notes):
            print(f"  Note: {note}")
    if args.out:
        whole = {"wanted": wanted, "release": release, "results": results, "notes": notes, "records": records, "watches": watches}
        with args.out.open("x", encoding="utf-8") as file:  # main has taken away what was there
            file.write(json.dumps(whole, indent=1) + "\n")
    verdicts = {result["verdict"] for result in results.values()}
    return 1 if "failed" in verdicts else 3 if "no result" in verdicts else 0 if verdicts == {PASSED} else 4


# ---------------------------------------------------------------------------
# Measuring, on a disposable machine
# ---------------------------------------------------------------------------

def load_run():
    """tests/release/run.py knows how to install, to log in and to name the wall helper."""
    spec = importlib.util.spec_from_file_location("sandyard_release_run_for_measure", Path(__file__).with_name("run.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def system_name(os_id: str, version: str, desktop: bool, arch: str = ARCH) -> str:
    if arch not in ARCHES:
        raise SystemExit(f"measure.py has no limits for processor {arch}.")
    for name, (ids, wanted_version, wanted_desktop) in SYSTEMS.items():
        if os_id in ids and wanted_version in (None, version) and wanted_desktop in (None, desktop):
            if arch == "aarch64" and name != "ubuntu-24.04":
                raise SystemExit(f"measure.py on aarch64 supports only ubuntu-24.04, not {os_id} {version}.")
            return name
    raise SystemExit(f"measure.py has no limits for {os_id} {version}.")


def settle() -> tuple[dict, dict]:
    """Waits until the computer is quiet. If it never is, the last look says so in the record."""
    for _ in range(SETTLE_LOOKS):
        before = look()
        time.sleep(QUIET_NS / 1e9 + 0.1)
        begin = look()
        if not restless(before, begin):
            break
    return before, begin


class Lines:
    """The lines of one run. They are numbered, so that one that was taken out leaves a hole."""

    def __init__(self, trial: bool):
        self.same = {"format": FORMAT, "run": f"run-{uuid.uuid4()}", "trial": trial}
        self.number = 0

    def __call__(self, record: dict) -> None:
        line = {**self.same, "number": self.number, **record}
        self.number += 1
        print(to_line(line), flush=True)
        check_line(line)  # better a stop now than a judge that refuses everything later


def measure_block(record: dict, both: bool, run_series, emit, tries: int = MAX_TRIES) -> bool:
    """Measures one block, again only when the computer was disturbed. False: it always was."""
    for _ in range(tries):
        series = [run_series(record["kind"], version) for version in order(record["block"], both)]
        emit({**record, "series": series})
        if error := next((s["error"] for s in series if s["error"]), None):
            raise SystemExit(f"A run failed, which is no disturbance:\n{error}")
        # Only the looks go in here, never the samples.
        if not any(disturbance(s["looks"]) for s in series):
            return True
    return False


@contextlib.contextmanager
def planted(start: list[str] | None, number: int):
    """A foreign program as large as the offline service of 20 starts, to see that the rule finds it."""
    if start is None:
        yield None
        return
    unit = f"measure-planted-{os.getpid()}-{number}.service"
    subprocess.run([*start, "--quiet", "--collect", f"--unit={unit}", "-p", "CPUQuota=28%",
                    "/bin/sh", "-c", "while :; do :; done"], check=True)
    try:
        yield " ".join(start)
    finally:
        stop = ["sudo", "systemctl"] if start[0] == "sudo" else ["systemctl", "--user"]
        subprocess.run([*stop, "stop", unit], check=True)


class Bench:
    """The installed versions and the measuring programs of this checkout."""

    def __init__(self, run, os_id: str, versions: dict[str, tuple[str, Path]], plant: bool = False):
        self.run, self.os_id, self.versions = run, os_id, versions
        self.plant, self.count = plant, 0
        self.identities = identities_of(versions)
        if problems := [problem for commit, archive in versions.values() for problem in archive_problems(archive, commit)]:
            raise SystemExit("Refusing to measure: " + "; ".join(problems))
        self.installed: str | None = None
        self.programs: dict[str, Path] = {}
        built = run.run(["cargo", "test", "--locked", "--release", "--no-run", "--message-format=json",
                         "--test", "start_time", "--test", "memory"], check=False, capture=True)
        for line in built.stdout.splitlines():
            message = json.loads(line) if line.startswith("{") else {}
            if message.get("executable"):
                self.programs[message["target"]["name"]] = Path(message["executable"])
        if built.returncode or not {"start_time", "memory", "sandyard", "sandyard-wall"} <= set(self.programs):
            raise SystemExit(f"The measuring programs were not built:\n{built.stdout[-4000:]}")

    def install(self, version: str) -> None:
        if self.installed == version:
            return
        run, current = self.run, Path.home() / ".local/lib/sandyard/current"
        ubuntu = self.os_id == "ubuntu"
        if ubuntu and self.installed:
            run.run([str(current / "sandyard"), "setup", "--remove"])
        archive = self.versions[version][1]
        installer = run.installer_for_archive(archive)
        run.run(["sh", str(installer), str(archive)])
        if ubuntu:
            run.run([str(current / "sandyard"), "setup"])
        # The tests start the programs from these places. Cargo's own files can be hard links.
        places = {self.programs["sandyard"]: "sandyard", self.programs["sandyard-wall"]: "sandyard-wall",
                  ROOT / "target/nono/nono": "nono", ROOT / "target/pixi/pixi": "pixi"}
        for place, name in places.items():
            place.parent.mkdir(parents=True, exist_ok=True)
            place.unlink(missing_ok=True)
            shutil.copy2(current / name, place)
        self.installed = version

    @contextlib.contextmanager
    def offline_slice(self, runtime: Path | None = None):
        """Runs the offline service of each version in the same slice, the one that OURS names.

        After 0.3 its name has no `@`, so systemd runs it among all services of the user. What a service
        used that has ended there belongs to nobody, and each start would look like a disturbance. So a
        setting of systemd names the slice here. It lasts until the end of the measurement, and the
        measured programs stay as they are.
        """
        runtime = runtime or Path(f"/run/user/{os.getuid()}")
        env = {**os.environ, "XDG_RUNTIME_DIR": str(runtime)}
        setting = runtime / "systemd/user/sandyard-offline-.service.d/measure.conf"
        reload = ["systemctl", "--user", "daemon-reload"]
        setting.parent.mkdir(parents=True, exist_ok=True)  # a killed run may have left it
        try:
            setting.write_text(f"[Service]\nSlice={OFFLINE.rpartition('/')[2]}\n")
            self.run.run(reload, env=env)
            # No process has the number 0, so this is no service of Sandyard.
            shown = self.run.run(["systemd-run", "--user", "--wait", "--pipe", "--quiet", "--collect",
                                  "--unit=sandyard-offline-0.service", "/bin/cat", "/proc/self/cgroup"],
                                 env=env, check=False, capture=True).stdout
            if not shown.strip().endswith(f"/{OFFLINE}/sandyard-offline-0.service"):
                raise SystemExit(f"The offline service does not run in its own slice: {shown}")
            yield
        finally:
            setting.unlink(missing_ok=True)
            with contextlib.suppress(OSError):  # without its file, the folder sets nothing
                setting.parent.rmdir()
            self.run.run(reload, env=env, check=False)

    def in_place(self) -> bool:
        wanted = self.identities[self.installed]
        return (self.run.sha256(self.programs["sandyard"]) == wanted["sandyard_sha256"]
                and all(self.run.sha256(place) == wanted["wall_sha256"] for place in (self.programs["sandyard-wall"], self.door())))

    def door(self) -> Path:
        """The wall helper that the yards use. On Ubuntu it is a copy that belongs to the system."""
        return self.run.door_helper_for_system(self.os_id, Path.home() / ".local/lib/sandyard/current/sandyard-wall")

    def series(self, kind: str, version: str) -> dict:
        self.install(version)
        table = ROOT / "target/measure-start-times.tsv"
        table.unlink(missing_ok=True)
        env = {**os.environ, "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}",
               "SANDYARD_TEST_DOOR": str(self.door()),
               "SANDYARD_START_PAIRS": str(SAMPLES["start"]), "SANDYARD_START_JUDGE": "no",
               "SANDYARD_START_TIMES": str(table), "SANDYARD_MEMORY_RUNS": str(SAMPLES["memory"])}
        env.pop("SANDYARD_MEMORY_TRIAL", None)
        program, test = {"start": ("start_time", "measure_start_time"), "memory": ("memory", "measure_memory")}[kind]
        error, samples = None, []
        if not self.in_place():
            error = "the installed programs are not in place"
        before, begin = settle()
        self.count += 1
        with planted(PLACES[self.count % len(PLACES)] if self.plant else None, self.count) as other:
            done = self.run.run([str(self.programs[program]), "--ignored", "--exact", "--nocapture", test],
                                env=env, check=False, capture=True, timeout=1200)
            end = look()
        passed, why = self.run.judge_test_output(done.returncode, done.stdout)
        if not passed:
            error = plain(f"{why}\n{done.stdout[-3000:]}")
        elif not self.in_place():
            error = "the installed programs changed"
        else:
            samples = read_table(table.read_text()) if kind == "start" else read_memory(done.stdout)
        return {"version": version, "identity": self.identities[version], "looks": [before, begin, end],
                "samples": samples, "error": error, "planted": other}


def run_measure(args: argparse.Namespace) -> int:
    if os.environ.get("GITHUB_ACTIONS") != "true" and not args.this_computer_may_be_changed:
        print("Refusing to run on this computer: it installs Sandyard and changes the system. On a disposable "
              "machine, set GITHUB_ACTIONS=true or pass --this-computer-may-be-changed.", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="measure-") as folder:
        try:
            fix_archives(args, Path(folder))
        except Unreadable as error:
            print(f"Refusing to measure: {error}", file=sys.stderr)
            return 2
        return measure_fixed(args)


def measure_fixed(args: argparse.Namespace) -> int:
    """Measures the private copies of the archives."""
    if args.release and (others := release_problems(args.archive, args.release)):
        print("Refusing to measure: " + "; ".join(others), file=sys.stderr)
        return 2
    both = args.old_commit is not None
    if both:
        sums = [hashlib.sha256(archive.read_bytes()).hexdigest() for archive in (args.archive, args.old_archive)]
        if same := compared_with_itself(commit=[args.commit, args.old_commit], archive=sums):
            print("Refusing to measure: " + "; ".join(same), file=sys.stderr)
            return 2
    run = load_run()
    run._install_signal_handlers()
    pretty, os_id, os_version, kernel, arch = run.detect_system()
    system = system_name(os_id, os_version, run.has_active_graphical_session(os.getuid()), arch)
    tree = clean_tree()
    if not tree:
        print("The files here are not exactly those of a commit.", file=sys.stderr)
        return 2
    plan = args.part or ([f"{kind}:1" for kind in SAMPLES] if args.trial else EVERY_BLOCK)
    versions = {"new": (args.commit, args.archive)}
    if both:
        versions["old"] = (args.old_commit, args.old_archive)
    virtual = subprocess.run(["systemd-detect-virt"], stdout=subprocess.PIPE, text=True).stdout.strip()
    common = {
        "system": system, "pretty": pretty, "kernel": kernel, "arch": arch, "virtual": virtual, "kvm": Path("/dev/kvm").exists(),
        "memory_bytes": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"),
        "source_tree": tree,
    }
    if args.trial:
        print("THIS IS A TRIAL. It shows that the tool works and proves nothing about Sandyard.", flush=True)
    if not both:
        print(NOT_COMPARED, flush=True)
    bench = Bench(run, os_id, versions, args.plant)
    if clean_tree() != tree:
        print("The files here became others while the measuring programs were built.", file=sys.stderr)
        return 2
    emit = Lines(args.trial)
    emit({"kind": "begin", "time_ns": time.time_ns(), "plan": plan, "tries": args.tries})
    quiet = True
    try:
        session = run.start_user_session()
        try:
            with bench.offline_slice():
                for part in plan:
                    kind, block = part.split(":")
                    begin = time.monotonic()
                    good = measure_block({**common, "kind": kind, "block": int(block)}, both, bench.series, emit, args.tries)
                    print(f"{part}: {'quiet' if good else 'DISTURBED EACH TIME'}, {time.monotonic() - begin:.0f} s", flush=True)
                    quiet = quiet and good
            if virtual != "none":
                # The watch around this machine needs it a little longer than its last block.
                time.sleep(AFTER_NS / 1e9)
        finally:
            run.stop_user_session(session)
    except (Exception, SystemExit) as failure:
        # A signal comes from outside and gives a number. That run was cut off, so it has no end.
        if not (isinstance(failure, SystemExit) and isinstance(failure.code, int)):
            emit({"kind": "end", "time_ns": time.time_ns(), "error": plain(str(failure) or repr(failure))})
        raise
    emit({"kind": "end", "time_ns": time.time_ns(), "error": None})
    return 0 if quiet else 3


def part(word: str) -> str:
    try:
        PART(word, "the part")
    except Unreadable:
        raise argparse.ArgumentTypeError(f"give start:N or memory:N, with N from 1 to {BLOCKS}") from None
    return word


def reason(words: str) -> tuple[str, str]:
    name, _, why = words.partition("=")
    if not re.fullmatch(r"[ -~]{10,300}", why.strip()):
        raise argparse.ArgumentTypeError("give RUN=REASON, with the reason in plain words")
    return name, why.strip()


def bad_out(out: Path, inputs: list[Path]) -> str:
    """Why the verdict may not be written there, or nothing."""
    for file in inputs:
        if out.resolve() == file.resolve() or out.exists() and file.exists() and out.samefile(file):
            return f"{out} is {file}, which the judge reads"
    return f"{out} is no regular file" if out.exists() and not out.is_file() else ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Measure an installed Sandyard and judge the result.")
    commands = ap.add_subparsers(dest="command", required=True)
    measuring = commands.add_parser("measure", help="on a disposable machine")
    judging = commands.add_parser("judge", help="judge the logs of the machines")
    watching = commands.add_parser("watch", help="on the computer around a virtual machine")
    for command in (measuring, judging):
        command.add_argument("--commit", type=full_commit, required=True)
        command.add_argument("--archive", type=Path, required=True)
        command.add_argument("--release", type=Path, help="the archive that is to be released, which must have the same bytes")
        command.add_argument("--old-commit", type=full_commit)
        command.add_argument("--old-archive", type=Path)
    measuring.add_argument("--part", type=part, action="append", help="only this block, which a full run left disturbed or did not reach; can be given more than once")
    measuring.add_argument("--tries", type=int, choices=range(1, MAX_TRIES + 1), default=MAX_TRIES,
                           help=f"of a disturbed block; a block that is measured again has fewer left of its {MAX_TRIES}")
    measuring.add_argument("--trial", action="store_true", help="one block of each kind, never evidence")
    measuring.add_argument("--plant", action="store_true", help="with --trial: run a foreign program beside each series")
    measuring.add_argument("--this-computer-may-be-changed", action="store_true")
    judging.add_argument("--system", choices=SYSTEMS, required=True)
    judging.add_argument("--arch", choices=ARCHES, default=ARCH,
                         help=f"processor architecture of the measured machine (default: {ARCH})")
    judging.add_argument("--watch", type=Path, action="append", default=[])
    judging.add_argument("--cut-off", type=reason, action="append", default=[], metavar="RUN=REASON",
                         help="a run without its end, and what cut its machine off; the report shows it")
    judging.add_argument("--out", type=Path, help="write everything into this JSON file too")
    judging.add_argument("logs", type=Path, nargs="+")
    watching.add_argument("--machine", action="append", required=True, help="the unit of the machine, with * and ?")
    watching.add_argument("--out", type=Path, required=True)
    watching.add_argument("--seconds", type=float, default=6 * 3600)
    args = ap.parse_args(argv)
    if getattr(args, "out", None) and (why := load_evidence().bad_place(ROOT, args.out)):
        ap.error(f"--out: {why}")
    if getattr(args, "out", None):
        args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.command == "watch":
        return watch(args.machine, args.out, args.seconds)
    if args.command == "judge" and args.out:
        inputs = [args.archive, args.release, args.old_archive, *args.watch, *args.logs]
        if why := bad_out(args.out, [file for file in inputs if file]):
            ap.error(f"--out: {why}")
        args.out.unlink(missing_ok=True)  # an earlier verdict is not the one of this call, however it ends
    if (args.old_commit is None) != (args.old_archive is None):
        ap.error("--old-commit and --old-archive belong together")
    if args.command == "measure" and args.plant and not args.trial:
        ap.error("--plant is only for a trial")
    if args.command == "measure" and args.part and len(set(args.part)) != len(args.part):
        ap.error("give each --part once")
    return run_measure(args) if args.command == "measure" else run_judge(args)


if __name__ == "__main__":
    raise SystemExit(main())
