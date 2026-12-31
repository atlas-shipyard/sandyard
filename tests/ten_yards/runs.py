#!/usr/bin/env python3
"""Runs ten pretend agents on a throwaway desktop computer, without a person.

    runs.py do --throwaway-machine --commit SHA --tree SHA NAME ...    in the machine: one run after the other
    runs.py list                                            all runs, and how long each one takes
    runs.py next --logs FOLDER --commit SHA --minutes 180   the runs that are missing and fit into this time
    runs.py show --logs FOLDER --commit SHA                 what is finished
                            --archive FILE                  with `next` and `show`: only the runs with this archive count
    runs.py unpack LOG FOLDER                               the evidence of the runs out of a log

Each run is finished by itself: it starts its own yards, is judged at once, and its result and its
evidence are in the output before the next one begins. So after a stop only the run that was cut off
is done again. `judge_runs.py` says what a run must show.
"""

from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import importlib.util
import io
import json
import lzma
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import controls  # noqa: E402
import judge_runs  # noqa: E402
import marker  # noqa: E402
import observe  # noqa: E402
import tape  # noqa: E402

REPO = HERE.parents[1]
MIB = 1 << 20
YARDS = tape.YARDS
PYTHON = sys.executable
DESKTOP = {
    "terminal": "ten-yards-terminal.service",
    "editor": "ten-yards-editor.service",
    "browser": "ten-yards-browser.service",
    "pages": "ten-yards-pages.service",
}
PAGES = "http://127.0.0.1:18081/status"
# Before the timetable begins all ten must have started, and after it their ends are watched.
START_S = 75
END_S = 75
# So long may the command of a yard need to come back. It writes everything to the disk first.
COMMAND_S = 300
# So long after an end no second yard may end.
STAYS_S = 6
OBSERVER_MS = 1000
# When a program outside takes the memory, the planted yard may end for either. The judge counts them apart.
FOR_THE_COMPUTER = ["for-computer", "before-memory-guard"]

# ---------------------------------------------------------------------------
# What there is to run
# ---------------------------------------------------------------------------


def work(name: str, seconds: int, seed: int, **more: object) -> dict:
    """Ten agents at work, and four things that happen meanwhile, at these seconds."""
    late = seconds - 90 * 60 >= 25 * 60
    # In the long runs each yard has worked for 90 minutes before the first one is ended.
    first, second = (95 * 60, 107 * 60) if late else (int(seconds * 0.47), int(seconds * 0.76))
    return {"name": name, "kind": "work", "seconds": seconds, "seed": seed, "speed": 1.0,
            "checkpoint_at": seconds // 4, "outside_at": first, "greedy_at": second,
            "outside_rate": 80, "greedy_rate": 60, "minutes": seconds / 60 + 5, **more}


# As much as the usual limit of a yard allows on a computer with 16 GB.
BURST_MIB = 6144
# A burst takes up to 190 MiB in 50 ms, and the judge must see what a yard held just before it was ordered to end.
LOOK_S = {"bursts": 0.02}
ALL = [
    work("long-1", 7200, 1),
    work("long-2", 7200, 2),
    *[work(f"short-{n:02}", 1200, n) for n in range(1, 19)],
    work("weight-100", 1200, 18, weight=100, no_line=True, like="short-18", minutes=31),
    {"name": "bursts", "kind": "bursts", "rounds": 20, "round_s": 55, "burst_mib": BURST_MIB, "minutes": 24},
    {"name": "slow-disk", "kind": "slow-disk", "seconds": 420, "disk_mb": 20, "write_mib": 6000,
     "outside_rate": 80, "end_s": 150, "minutes": 14},
]
# The same with short times, to see that every part and every judge works. No evidence for anything else.
TRIAL = [
    # The program outside is as slow as in the long runs, because the shortage is a matter of its speed.
    work("trial-work", 540, 2, speed=5.0, checkpoint_at=35, outside_at=70, greedy_at=290, start_s=300, end_s=150, trial=True, minutes=19),
    {"name": "trial-bursts", "kind": "bursts", "rounds": 2, "round_s": 55, "burst_mib": BURST_MIB, "start_s": 150, "end_s": 150,
     "trial": True, "minutes": 9},
    {"name": "trial-slow-disk", "kind": "slow-disk", "seconds": 360, "disk_mb": 20, "write_mib": 6000,
     "outside_rate": 160, "start_s": 150, "end_s": 150, "trial": True, "minutes": 14},
    work("trial-weight-100", 480, 2, speed=5.0, checkpoint_at=35, outside_at=120, greedy_at=240, outside_rate=250,
         weight=100, no_line=True, start_s=150, end_s=150, trial=True, minutes=17),
]
BY_NAME = {run["name"]: run for run in (*ALL, *TRIAL)}
# The machine starts, builds and installs, and the markers without yards run before and after.
MINUTES_AROUND = 14
QUIET_S = 120
# The computer of the promise: 16 GB, of which Linux sees a little less, and eight processors.
MEMORY_MIB, PROCESSORS = range(15000, 16385), 8


def counts(result: dict) -> bool:
    """Whether this run is finished. One that failed is, and one that passed only if nothing speaks against counting it."""
    return result["verdict"] != "invalid" and not result.get("not_counted")


def missing(results: dict[str, list[dict]], minutes: float) -> list[str]:
    """The next runs that are not finished and fit into this time."""
    chosen, used = [], float(MINUTES_AROUND)
    for run in ALL:
        if any(map(counts, results.get(run["name"], []))):
            continue
        if used + run["minutes"] > minutes:
            continue  # A shorter one can still fit.
        chosen.append(run["name"])
        used += run["minutes"]
    return chosen


def in_the_list(name: str) -> str:
    """The name of this run in the list. The second one of the same name in one part is called `NAME-2`."""
    return name if name in BY_NAME else name.rpartition("-")[0] if name.rpartition("-")[0] in BY_NAME else name


def not_as_listed(plan: dict) -> str | None:
    """What this run did in another way than the list says. How many minutes it may need is only an estimate."""
    run = BY_NAME.get(in_the_list(plan["name"]))
    if run is None:
        return None
    keys = {key for one in BY_NAME.values() for key in one} - {"name", "minutes"}
    if other := sorted(key for key in keys if plan.get(key) != run.get(key)):
        return f"not the run of the list, other {', '.join(other)}"
    size = plan.get("machine") or {}
    if run in ALL and (size.get("memory_mib") not in MEMORY_MIB or size.get("processors") != PROCESSORS):
        return f"not on the computer of the promise: {size}"
    return None


def evidence_rule() -> types.ModuleType:
    """packaging/evidence.py, which says for which commit a result counts."""
    spec = importlib.util.spec_from_file_location("sandyard_evidence", REPO / "packaging" / "evidence.py")
    evidence = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evidence)
    return evidence


@functools.lru_cache(maxsize=None)
def counts_for(ran: object, tree: object, commit: str) -> bool:
    """Whether a run of one commit counts for another one, by the rule of packaging/evidence.py.

    The machine may not know the commit that it was told, so only here the files that were there are compared with it.
    """
    if not isinstance(ran, str) or not re.fullmatch(r"[0-9a-f]{40}", ran):
        return False
    evidence = evidence_rule()
    try:
        if evidence.tree_of(REPO, ran) != tree:
            return False
    except evidence.Unknown:
        return False
    return ran == commit or not evidence.again(REPO, ran, commit).why("ten_yards")


# What a run says about the program. Its evidence and its result must say the same.
OF_THE_PROGRAM = ("commit", "tree", "archive_sha256")


def read_results(folder: Path, commit: str | None, archive_sha256: str | None = None) -> tuple[dict[str, list[dict]], list[dict]]:
    """All results of each run in these logs, none left out, and all quiet times. The judge of now judges the evidence
    again. A run that passed counts only between two quiet times of the same log that passed."""
    every: dict[str, list[dict]] = {}
    quiet: list[dict] = []
    for log in sorted(folder.glob("*.log"), key=lambda path: (path.stat().st_mtime_ns, path.name)):
        told: list[dict] = []
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.startswith("RESULT "):
                continue
            try:
                result = json.loads(line[7:])
                result["name"], result["verdict"]
            except (ValueError, KeyError, TypeError):
                continue  # The line was cut off, so the run is not finished.
            if commit and not counts_for(result.get("commit"), result.get("tree"), commit):
                continue
            if archive_sha256 and result.get("archive_sha256") != archive_sha256:
                continue
            told.append(result)
        if told:
            told = judge_again(log, told)
        for index, result in enumerate(told):
            result["log"] = log.name
            if result["name"].startswith("quiet"):
                quiet.append(result)
                continue
            real = in_the_list(result["name"]) in [run["name"] for run in ALL]
            good = [at for at, one in enumerate(told) if one["name"].startswith("quiet") and one["verdict"] == "passed"
                    and (not real or one.get("quiet_s") == QUIET_S)]
            if result["verdict"] == "passed" and not (good and good[0] < index < good[-1]):
                result.setdefault("not_counted", "without a quiet time that passed before and after it")
            every.setdefault(in_the_list(result["name"]), []).append(result)
    return every, quiet


def judge_again(log: Path, told: list[dict]) -> list[dict]:
    """The results of one log, judged from the evidence in it."""
    with tempfile.TemporaryDirectory(dir=log.parent) as top:
        there = unpack(log, Path(top))
        results = []
        for result in told:
            try:
                plan = json.loads((Path(top) / result["name"] / "plan.json").read_text(encoding="utf-8")) if result["name"] in there else {}
            except (OSError, ValueError):
                plan = {}
            if not plan or any(plan.get(name) != result.get(name) for name in OF_THE_PROGRAM):
                results.append({**result, "verdict": "invalid", "why": [
                    f"the log has no whole evidence of this run and its commit. When it ended, it was {result['verdict']}", *result.get("why", [])]})
                continue
            kept = {name: result[name] for name in (*OF_THE_PROGRAM, "scripts", "machine", "took_min", "when", "trial") if name in result}
            results.append({**judged(Path(top) / result["name"]), **kept})
            if plan["kind"] == "quiet":
                results[-1]["quiet_s"] = plan["seconds"]
            if why := not_as_listed(plan):
                results[-1]["not_counted"] = why
        return results


def judged(folder: Path) -> dict:
    try:
        return judge_runs.judge_folder(folder)
    except Exception as error:  # A judge that falls over knows nothing.
        return {"name": folder.name, "verdict": "invalid", "why": [f"the judge failed: {type(error).__name__}: {error}"]}


# ---------------------------------------------------------------------------
# In the machine
# ---------------------------------------------------------------------------


def say(text: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {text}", flush=True)


def call(command: list[str], seconds: float = 120, **more: object) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                              timeout=seconds, **more)  # type: ignore[call-overload]
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, 124, "", f"no end after {seconds} s")


def in_time(command: list[str], seconds: float = 10) -> str | None:
    """What it says. None if it did not end in time: on a computer that hangs, that is no answer and not a no."""
    said = call(command, seconds)
    return None if said.returncode == 124 else said.stdout.strip()


def in_app_slice(name: str, command: list[str], **more: object) -> subprocess.Popen:
    """Started as a program of the desktop is, so that the guard watches it too."""
    return subprocess.Popen(["systemd-run", "--user", "--scope", "--quiet", "--collect", "--slice=app.slice",
                             f"--unit={name}", "--", *command], stdin=subprocess.DEVNULL, **more)  # type: ignore[call-overload]


def meminfo() -> dict[str, int]:
    """In MiB."""
    lines = Path("/proc/meminfo").read_text(encoding="utf-8").splitlines()
    return {line.split(":")[0]: int(line.split()[1]) // 1024 for line in lines}


def waits(file: Path, who: str = "full ") -> tuple[float, int]:
    """In how many percent of the last ten seconds all processes at once waited for memory, and all this time in us.
    With `some ` it is the time in which any of them waited."""
    try:
        full = file.read_text(encoding="utf-8").split(who)[1].splitlines()[0]
    except OSError:  # Before the first yard and after the last one their group is not there.
        return 0.0, 0
    return float(full.split("avg10=")[1].split()[0]), int(full.split("total=")[1])


# Takes the memory of the computer, `rate` MiB each second, until so little is left. When the file is there it stops
# taking, holds for five seconds, and ends in an orderly way.
OUTSIDE = r"""
import mmap, os, sys, time
rate, floor, enough = float(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
have, begin = [], time.monotonic()
def available():
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) >> 10
while not os.path.exists(enough):
    while len(have) * 8 < (time.monotonic() - begin) * rate and available() > floor:
        have.append(mmap.mmap(-1, 8 << 20, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS))
        have[-1].write(b"\1" * (8 << 20))
        if os.path.exists(enough):
            break
    time.sleep(0.05)
print(len(have) * 8, flush=True)
time.sleep(5)
"""
# Writes files and never waits for the disk, as a download or a copy does.
WRITER = r"""
import os, sys
block = os.urandom(1 << 20)
with open(sys.argv[1], "wb") as file:
    for _ in range(int(sys.argv[2])):
        file.write(block)
"""


def yards_now() -> dict[str, tuple[int, bool]]:
    """The number of each yard, and whether something still runs in it."""
    found = {}
    for folder in observe._inner_dirs(observe.default_slice_path()):
        if judge_runs.is_yard(folder.name):
            try:
                number = folder.stat().st_ino
                events = (folder / "main/cgroup.events").read_text(encoding="utf-8")
            except OSError:
                continue
            found[folder.name] = (number, "populated 1" in events)
    return found


def orders_now(file: Path) -> set[int]:
    try:
        data = file.read_bytes()
    except OSError:
        return set()
    return {word for word in memoryview(data[: len(data) // 8 * 8]).cast("Q") if word}


def disk_place(folder: Path) -> Path:
    """The numbers of the whole disk on which this folder is."""
    device = os.stat(folder).st_dev
    place = Path(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}").resolve()
    return (place.parent if (place / "partition").exists() else place) / "stat"


def disk_now(place: Path) -> dict[str, int]:
    """What the disk has done since the computer started (`Documentation/block/stat.rst` of Linux)."""
    try:
        numbers = [int(word) for word in place.read_text(encoding="ascii").split()]
    except OSError:
        return {}
    names = {"read_kib": 2, "writes": 4, "written_kib": 6, "write_ms": 7, "in_flight": 8, "busy_ms": 9, "flushes": 15, "flush_ms": 16}
    now = {name: numbers[index] for name, index in names.items() if index < len(numbers)}
    return {name: value // 2 if name.endswith("_kib") else value for name, value in now.items()}


def markers_now() -> dict[int, str]:
    found = {}
    for place in Path("/proc").iterdir():
        try:
            if place.name.isdigit() and (place / "comm").read_text(encoding="utf-8") == "marker\n":
                words = (place / "cmdline").read_bytes().split(b"\0")
                found[int(place.name)] = words[words.index(b"--mode") + 1].decode()
        except (OSError, ValueError, IndexError):
            continue  # It has ended meanwhile.
    return found


def held_up_at(process: Path) -> str | None:
    """Where in Linux this process waits, if it is in a wait that nothing can interrupt, as that for a disk."""
    try:
        if process.joinpath("stat").read_text(encoding="utf-8").rsplit(") ", 1)[1][0] != "D":
            return None
        return process.joinpath("wchan").read_text(encoding="ascii") or "?"
    except (OSError, IndexError):
        return None


def watch(path: Path, near_mib: float, every_s: float) -> None:
    """Looks every 50 ms, in the bursts every 20: which yards live, what they hold, the orders, and the offline services. It is a process of
    its own and starts no other one: whoever starts a program from a disk that hangs stands still until it is loaded."""
    observe.stay_in_memory()
    over: list[int] = []
    signal.signal(signal.SIGTERM, lambda *_: over.append(1))
    top = observe.default_slice_path()
    offline_place, orders = top.parent / "app.slice", Path(f"/run/user/{os.getuid()}/sandyard-orders")
    alive: set[str] = set()
    ended: set[str] = set()
    before_orders: set[int] = set()
    before_offline, last_full, last_disk, last_search = -1, 0.0, 0.0, 0.0
    disk, markers = disk_place(Path.home()), {}
    with path.open("w", encoding="utf-8", buffering=1) as file:
        def write(**what: object) -> None:
            file.write(json.dumps({"mono_ns": time.monotonic_ns(), **what}) + "\n")

        write(what="begin")
        while not over:
            yards = yards_now()
            for unit, (number, lives) in yards.items():
                if lives and unit not in alive:
                    alive.add(unit)
                    write(what="lives", unit=unit, ino=number)
            for unit in alive - ended:
                if not yards.get(unit, (0, False))[1]:
                    ended.add(unit)
                    write(what="ended", unit=unit)
            words = orders_now(orders)
            for word in sorted(words - before_orders):
                write(what="order", number=word >> 36, why=(word >> 34) & 3, yard=(word >> 2) & 0xFFFFFFFF, state=word & 3)
            try:
                offline = sum(name.startswith("sandyard-offline-") for name in os.listdir(offline_place))
            except OSError:
                offline = 0
            if offline != before_offline:
                write(what="offline", count=offline)
            info = meminfo()
            has = observe._parse_single_int(observe._read_text(top / "memory.current")) or 0
            guard_sees, user_us = waits(top.parent / "memory.pressure")
            files = info["Active(file)"] + info["Inactive(file)"]
            near = info["MemAvailable"] - min(info["Dirty"] + info["Writeback"], files) < 1200 or has > near_mib * MIB or guard_sees > 5
            if words != before_orders or near or time.monotonic() - last_full >= 1:
                last_full = time.monotonic()
                numbers = {unit: judge_runs.held_and_scanned(top / unit) for unit, (_, lives) in yards.items() if lives}
                yards_wait, yards_us = waits(top / "memory.pressure")
                write(what="memory", available=info["MemAvailable"], full_us=waits(Path("/proc/pressure/memory"))[1],
                      guard_sees=guard_sees, yards_wait=yards_wait, user_us=user_us, yards_us=yards_us, free=info["MemFree"],
                      files=files,
                      yard_us={unit: waits(top / unit / "main/memory.pressure", "some ")[1] for unit in numbers},
                      dirty=info["Dirty"] + info["Writeback"],
                      swap=info["SwapTotal"] - info["SwapFree"], slice=has // MIB,
                      held={unit: mib for unit, (mib, _) in numbers.items()},
                      scanned={unit: pages for unit, (_, pages) in numbers.items()},
                      slice_scanned=judge_runs.scanned(top), user_scanned=judge_runs.scanned(top.parent))
            now = time.monotonic()
            if len(markers) < 3 and now - last_search >= 1:
                markers, last_search = markers_now(), now
            held_up = {mode: where for pid, mode in markers.items() if (where := held_up_at(Path(f"/proc/{pid}")))}
            # The one that waits for the disk is held up all the time. The others are not meant to be.
            if now - last_disk >= 0.25 or set(held_up) - {"fsync"}:
                last_disk = now
                write(what="disk", **disk_now(disk), dirty=info["Dirty"], writeback=info["Writeback"], markers=held_up,
                      io_us=waits(Path("/proc/pressure/io"))[1], yards_io_us=waits(top / "io.pressure")[1],
                      apps_io_us=waits(offline_place / "io.pressure", "some ")[1])
            before_orders, before_offline = words, offline
            time.sleep(every_s)
        write(what="end")


class Watcher(threading.Thread):
    """Reads what `watch` writes, so that the run knows who has ended."""

    def __init__(self, path: Path, near_mib: float, every_s: float) -> None:
        super().__init__(daemon=True)
        self.path, self.near_mib, self.every_s, self.over = path, near_mib, every_s, threading.Event()
        self.alive: list[str] = []
        self.numbers: dict[int, str] = {}
        self.taken: set[str] = set()  # Sandyard has ordered these to end.
        self.ended: dict[str, int] = {}
        self.code: int | None = None
        self.told = False

    def run(self) -> None:
        process = subprocess.Popen([PYTHON, "-B", str(HERE / "runs.py"), "watch", str(self.path), str(self.near_mib), str(self.every_s)])
        while not self.path.exists() and process.poll() is None:
            time.sleep(0.02)
        if self.path.exists():
            with self.path.open(encoding="utf-8") as file:
                rest = ""
                while True:
                    last = process.poll() is not None
                    rest += file.read()
                    *lines, rest = rest.split("\n")
                    for line in lines:
                        look = json.loads(line)
                        if look["what"] == "lives":
                            self.alive.append(look["unit"])
                            self.numbers[look["ino"] & 0xFFFFFFFF] = look["unit"]
                        elif look["what"] == "order" and look["state"] == 2 and look["yard"] in self.numbers:
                            self.taken.add(self.numbers[look["yard"]])
                        elif look["what"] == "ended":
                            self.ended[look["unit"]] = look["mono_ns"]
                    if last:
                        break
                    if self.over.is_set() and not self.told:
                        self.told = True
                        process.terminate()  # Once: a second signal would find Python already on its way out.
                    time.sleep(0.02)
        self.code = process.wait()


class Desktop(threading.Thread):
    """Looks every two seconds at the desktop, the guard, the pages of the browser, and the weight."""

    def __init__(self, path: Path) -> None:
        super().__init__(daemon=True)
        self.path, self.over = path, threading.Event()
        # Only for the control, and only after the first ten starts. Every start puts the usual weight back, and it
        # refuses if somebody changes it meanwhile.
        self.weight: int | None = None
        self.starting = threading.Lock()

    @staticmethod
    def set_weight(weight: int) -> None:
        call(["systemctl", "--user", "set-property", "--runtime", "sandyard.slice", f"CPUWeight={weight}"])

    def run(self) -> None:
        weight = observe.default_slice_path() / "cpu.weight"
        with self.path.open("w", encoding="utf-8", buffering=1) as file:
            while not self.over.is_set():
                state: dict[str, object] = {"mono_ns": time.monotonic_ns()}
                names = list(DESKTOP)
                said = call(["systemctl", "--user", "is-active", *DESKTOP.values()], 10).stdout.split()
                state["units"] = dict(zip(names, said)) if len(said) == len(names) else None
                state["guard"] = in_time(["systemctl", "is-active", "systemd-oomd.service"])
                shells = in_time(["pgrep", "-u", str(os.getuid()), "-x", "gnome-shell"])
                state["shell"] = None if shells is None else shells.split()
                try:
                    with urllib.request.urlopen(PAGES, timeout=3) as answer:
                        pages = json.load(answer)["pages"]
                    state["pages"] = {number: page["age_s"] for number, page in pages.items()}
                except (OSError, ValueError, KeyError):
                    state["pages"] = None
                state["weight"] = (observe._read_text(weight) or "").strip() or None
                state["load"] = os.getloadavg()[0]
                state["steal"] = int(Path("/proc/stat").read_text(encoding="utf-8").split()[8])
                file.write(json.dumps(state) + "\n")
                if self.weight and state["weight"] != str(self.weight) and self.starting.acquire(blocking=False):
                    try:
                        self.set_weight(self.weight)
                    finally:
                        self.starting.release()
                self.over.wait(2)


class Machine:
    """What the runs share: the installed program, the project, and the names of the folders."""

    def __init__(self, commit: str, downloads: Path | None, repo: Path, scripts: str | None, tree: str | None = None) -> None:
        """With a `tree`, only a program from exactly these files is installed. Without it no run counts."""
        self.commit, self.downloads, self.repo, self.scripts, self.tree = commit, downloads, repo, scripts, tree
        # The archive that users get. The control with the switches is built from the same files.
        self.archive_sha256: str | None = None
        self.size = {"memory_mib": meminfo()["MemTotal"], "processors": os.cpu_count(), "linux": os.uname().release}
        self.top = Path.home() / "ten-yards"
        self.top.mkdir(exist_ok=True)
        self.project = self.top / "project"
        self.data = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "sandyard/yards"
        self.sandyard = Path.home() / ".local/bin/sandyard"
        self.has: str | None = None
        self.programs: dict[str, str] = {}  # the checksums of the two programs that belong to it
        total = meminfo()["MemTotal"]
        self.shared = min(total / 2, 12288)
        self.line, self.part = self.shared * 0.9, min(self.shared / 10, 768)

    def installed(self, name: str) -> str | None:
        """The checksum of an installed program, or None when it cannot be read."""
        try:
            return hashlib.sha256((self.sandyard.resolve().parent / name).read_bytes()).hexdigest()
        except OSError:
            return None

    def install(self, kind: str) -> None:
        """`release` is what users get. `switches` is the same with the switches of the test build."""
        if self.has == kind:
            if all(self.installed(name) == checksum for name, checksum in self.programs.items()):
                return
            say(f"the installed programs are not those of the archive any more ({kind})")
        # What goes wrong from here on leaves nothing that counts as installed.
        self.has = None
        if kind == "release":
            self.archive_sha256 = None
        self.same_files()
        begin, out = time.monotonic(), self.repo / "target/ten-yards" / kind
        arch = os.uname().machine
        say(f"building the archive ({kind})")
        env = dict(os.environ)
        if arch == "aarch64":
            if kind == "switches":
                env["CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS"] = "true"
            subprocess.run(["sh", "packaging/archive.sh", "--arm64-trial", str(out)], cwd=self.repo, env=env, check=True)
            installer = str(out / "install.sh")
            files = [str(out / "sandyard-aarch64-linux.tar.gz")]
        else:
            archive = ["sh", "packaging/archive.sh", str(out)]
            if kind == "switches":
                env.update(CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS="true", CARGO_TARGET_DIR=str(out / "build"))
                subprocess.run(["cargo", "build", "--release", "--locked", "--bins"], cwd=self.repo, env=env, check=True)
                archive.append(str(out / "build/release"))
            subprocess.run(archive, cwd=self.repo, check=True)
            installer = "packaging/install.sh"
            files = [str(out / "sandyard-x86_64-linux.tar.gz")]
        self.same_files()
        packed = Path(files[0]).read_bytes()
        if self.downloads:
            files += [str(next(self.downloads.glob(name))) for name in ("nono-*.tar.gz", "pixi-*.tar.gz")]
        subprocess.run(["sh", installer, *files], cwd=self.repo, check=True)
        subprocess.run([str(self.sandyard), "setup"], check=True)
        check = call([str(self.sandyard), "check"])
        if check.returncode:
            raise SystemExit(f"sandyard check failed:\n{check.stdout}{check.stderr}")
        with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
            self.programs = {name: hashlib.sha256(tar.extractfile(name).read()).hexdigest() for name in ("sandyard", "sandyard-wall")}
        for name, checksum in self.programs.items():
            if self.installed(name) != checksum:
                raise SystemExit(f"the installed {name} is not the one of the archive")
        said = call([str(self.sandyard), "--version"])
        version = said.stdout.strip()
        if said.returncode:
            raise SystemExit(f"the installed program does not say its version: exit code {said.returncode}")
        # A build from changed files has one word more behind the same number.
        if self.tree and kind == "release" and not version.endswith(f" (source {evidence_rule().source_digest(self.repo, self.tree)[:12]})"):
            raise SystemExit(f"the installed {version!r} is not the program of {self.tree}")
        self.has = kind
        if kind == "release":
            self.archive_sha256 = hashlib.sha256(packed).hexdigest()
        say(f"installed {version!r} ({kind}) after {time.monotonic() - begin:.0f} s")

    def same_files(self) -> None:
        if self.tree and clean_tree(self.repo) != self.tree:
            raise SystemExit(f"the files in {self.repo} are not those of {self.tree}")

    def new_project(self, tapes: list) -> None:
        shutil.rmtree(self.project, ignore_errors=True)
        self.project.mkdir()
        for name in ("pretend.py", "player.py"):
            shutil.copy(HERE / name, self.project / name)
        for number, points in enumerate(tapes, 1):
            (self.project / f"tape-{number}.tsv").write_text(tape.text(points), encoding="utf-8")
        (self.project / ".gitignore").write_text("/build/\n__pycache__/\n", encoding="utf-8")
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=owner",
               "-c", "user.email=owner@example.invalid"]
        for words in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "start"]):
            subprocess.run([*git, *words], cwd=self.project, env=evidence_rule().git_env(), check=True)


class Yard:
    def __init__(self, run: "Run", number: int) -> None:
        self.owner, self.number, self.name = run, number, f"pretend-{number}"
        self.home = run.machine.data / self.name / "home"
        self.unit, self.starts = "", 0
        self.launcher: subprocess.Popen | None = None

    def want(self, words: str) -> None:
        (self.home / "want.new").write_text(words + "\n", encoding="utf-8")
        (self.home / "want.new").rename(self.home / "want")

    def start(self, words: str | None = None) -> None:
        with self.owner.desktop.starting:
            self.start_now(words)

    def start_now(self, words: str | None) -> None:
        run = self.owner
        before, begin = set(yards_now()), time.monotonic_ns()
        if words and self.home.exists():
            self.want(words)
        self.starts += 1
        with (run.folder / f"{self.name}.out").open("ab") as out:
            self.launcher = in_app_slice(
                f"ten-yards-{run.plan['name']}-{self.number}-{self.starts}",
                [str(run.machine.sandyard), "run", "--yard", self.name, "--",
                 PYTHON, "-B", "pretend.py", f"tape-{self.number}.tsv"],
                cwd=run.machine.project, stdout=out, stderr=subprocess.STDOUT)
        until, marks = time.monotonic() + 120, self.home / "marks"
        while True:
            new = set(yards_now()) - before
            if new and marks.exists():
                with marks.open("rb") as file:
                    file.seek(max(0, file.seek(0, 2) - 200))
                    last = file.read().split(b"\n")[1:-1][-1:]
                if last and int(last[0]) > begin:
                    break
            if self.launcher.poll() is not None or time.monotonic() > until:
                said = (run.folder / f"{self.name}.out").read_text(encoding="utf-8", errors="replace")
                raise Trouble(f"{self.name} did not start: {said[-1500:]}")
            time.sleep(0.05)
        self.unit = new.pop()
        if words:
            self.want(words)
        run.fact("started", yard=self.name, unit=self.unit, after_ms=(time.monotonic_ns() - begin) // 10**6)

    def copy(self) -> Path | None:
        """The folder with the work of the agent, found from outside."""
        todo, found = [run for run in (self.home.parent,) if run.exists()], None
        while todo:
            folder = todo.pop()
            if (folder / ".git").exists():
                if (folder / "loose.txt").exists():
                    return folder
                found = folder  # Its file without a commit is lost, and its commits still say something.
                continue
            try:
                todo += [e for e in folder.iterdir() if e.is_dir() and not e.is_symlink()
                         and e.name not in ("home", "build", "checkpoints", ".git")]
            except OSError:
                pass
        return found

    def its_work(self) -> dict[str, object]:
        """Its commits and the file without a commit, as they lie on the disk. All that the program in the yard has written
        down as saved must be there: `whole` for the commits, and `loose` for the file."""
        copy = self.copy()
        did = self.home / "did"
        said = did.read_text(encoding="utf-8", errors="replace").splitlines() if did.exists() else []
        saved = [line.split(" ", 2)[2] for line in said if " saved " in line]
        if copy is None:
            return {"commits": 0, "loose": False, "whole": False, "saved": saved}
        env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "core.fsmonitor=false",
               "-c", "core.hooksPath=/dev/null", "-C", str(copy)]
        log, show = (call([*git, *words], env=env) for words in (("log", "--format=%s"), ("show", "HEAD:work.txt")))
        names, lines = log.stdout.splitlines(), show.stdout.splitlines()
        file = copy / "loose.txt"
        loose = file.read_text(encoding="utf-8", errors="replace").strip().removeprefix("loose after ") if file.exists() else ""
        # Each commit adds a line to the file, so the newest one holds what all of them have saved.
        lost = [text for text in saved if text not in names or text not in lines]
        # It can have made one more commit just before its end, and had no time to write that down.
        last = names[:names.index(saved[-1]) + 1] if saved and saved[-1] in names else []
        # The copy is thrown away after the run. So all of it is written down, and not only what comes out here.
        return {"commits": sum(name != "start" for name in names), "whole": bool(saved) and not lost and lines[-1:] == names[:1],
                "loose": loose in last, "lost": lost, "names": names, "lines": lines, "loose_says": loose, "saved": saved,
                "git_codes": [log.returncode, show.returncode]}


def what_it_says(out: str, err: str = "") -> dict[str, object]:
    """The reason for an end in the output of `sandyard log --json`."""
    try:
        log = json.loads(out)["data"]
        return {"reason": log["reason"], "memory_cause": log.get("memory_cause")}
    except (ValueError, KeyError, TypeError):
        return {"reason": None, "error": (err or out)[-300:]}


class Trouble(Exception):
    """The run cannot go on. Its result is invalid."""


class Run:
    def __init__(self, machine: Machine, plan: dict) -> None:
        self.machine, self.plan = machine, dict(plan)
        self.folder = machine.top / plan["name"]
        shutil.rmtree(self.folder, ignore_errors=True)
        self.folder.mkdir(parents=True)
        self.facts = (self.folder / "facts.jsonl").open("w", encoding="utf-8", buffering=1)
        # Those who look write into memory. On a busy disk they would wait with everybody else, and then nobody
        # could tell a computer that stood still from one that waited for its disk.
        self.eyes = Path("/dev/shm") / f"ten-yards-{os.getpid()}-{plan['name']}"
        self.eyes.mkdir()
        self.watcher = Watcher(self.eyes / "watch.jsonl", machine.line * 0.95, LOOK_S.get(plan["kind"], 0.05))
        self.desktop = Desktop(self.eyes / "desktop.jsonl")
        self.start_s, self.end_s = plan.get("start_s", START_S), plan.get("end_s", END_S)
        self.yards: list[Yard] = []
        self.begin = self.zero = 0.0
        self.tools: list[subprocess.Popen] = []
        self.helpers: list[subprocess.Popen] = []
        self.turns: list[subprocess.Popen] = []

    # -- small things

    def fact(self, what: str, **more: object) -> None:
        self.facts.write(json.dumps({"mono_ns": time.monotonic_ns(), "what": what, **more}) + "\n")

    def figure(self, text: str) -> None:
        at = time.monotonic() - self.zero if self.zero else 0
        say(f"FIGURE {self.plan['name']} {at:+.0f} s: {text}")

    def until(self, second: float) -> None:
        """Waits for this second of the timetable."""
        time.sleep(max(0.0, self.zero + second - time.monotonic()))

    def wait_end(self, units: list[str], seconds: float) -> bool:
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if all(unit in self.watcher.ended for unit in units):
                return True
            time.sleep(0.02)
        return False

    def living(self) -> list[Yard]:
        return [yard for yard in self.yards if yard.unit and yard.unit not in self.watcher.ended]

    def tape_words(self) -> str:
        return f"tape {self.zero:.6f}"

    # -- the frame of every run

    def begin_watching(self, seconds: float) -> None:
        self.plan["window_s"] = seconds
        self.watcher.start()
        self.desktop.start()
        marker.ensure_marker_binary()
        self.begin = time.monotonic()
        self.tools.append(subprocess.Popen([
            PYTHON, "-B", str(HERE / "observe.py"), "--out-dir", str(self.eyes),
            "--interval-ms", str(OBSERVER_MS), "--duration", f"{seconds + 1:.1f}"]))
        until = time.monotonic() + 3
        while time.monotonic() < until and not (self.eyes / "kernel.jsonl").exists():
            time.sleep(0.02)
        self.tools.append(subprocess.Popen([
            PYTHON, "-B", str(HERE / "marker.py"), "--mode", "all", "--require-app-slice", "--out-dir", str(self.folder),
            "--duration", f"{seconds:.1f}"]))
        # Who is ready to run and gets no turn, and what the journal of the disk waits for. These two decide nothing.
        self.turns = [subprocess.Popen(["sudo", PYTHON, "-B", str(HERE / "turns.py"), "--throwaway-machine", what, str(self.eyes / file),
                                        "--seconds", f"{seconds:.1f}"]) for what, file in (("starved", "starved.jsonl"), ("journal", "disk_journal.jsonl"))]

    def start_ten(self) -> None:
        self.yards = [Yard(self, number) for number in range(1, YARDS + 1)]
        begin = time.monotonic()
        for yard in self.yards:
            yard.start()
        took = time.monotonic() - begin
        self.zero = self.begin + self.start_s
        if time.monotonic() > self.zero:
            raise Trouble(f"ten yards needed {took:.0f} s to start, more than the {self.start_s} s of the timetable")
        self.fact("ten", took_s=round(took, 1))
        self.figure(f"ten yards have started one after the other in {took:.1f} s")
        self.desktop.weight = self.plan.get("weight")

    def end_of_ten(self) -> None:
        """All ten end at the same moment."""
        if (late := time.monotonic() - self.zero - self.plan.get("seconds", 0)) > 20 and "seconds" in self.plan:
            raise Trouble(f"the timetable ran {late:.0f} s late, so the ends would come after the last look")
        yards, begin = self.living(), time.monotonic()
        self.fact("window", name="end-of-ten", units=[y.unit for y in yards], count=len(yards), causes=["clean"],
                  from_ns=time.monotonic_ns(), to_ns=time.monotonic_ns() + self.end_s * 10**9)
        for yard in yards:
            yard.want("finish")
        if not self.wait_end([y.unit for y in yards], self.end_s - 10):
            self.figure("not all ten have ended")
        programs = time.monotonic() - begin
        for yard in yards:
            assert yard.launcher
            try:
                yard.launcher.wait(max(1.0, self.end_s - 5 - (time.monotonic() - begin)))
            except subprocess.TimeoutExpired:
                self.fact("launcher-waits", yard=yard.name)
        took = time.monotonic() - begin
        self.fact("end-of-ten", yards=len(yards), programs_s=round(programs, 1), all_s=round(took, 1))
        self.figure(f"{len(yards)} yards ended at once: programs after {programs:.1f} s, last command after {took:.1f} s")

    def afterwards(self) -> None:
        """What each run says about its end, and the work of each yard."""
        for tool in self.tools:
            try:
                if tool.wait(self.plan["window_s"] + 120) != 0:
                    self.fact("tool-failed", command=str(tool.args)[:300])
            except subprocess.TimeoutExpired:
                self.fact("tool-failed", command=str(tool.args)[:300])
        for watcher in self.turns:
            try:
                watcher.wait(30)
            except subprocess.TimeoutExpired:
                pass  # `clean` stops it, and then the judge does not find its last line.
        self.desktop.over.set()
        self.watcher.over.set()
        self.desktop.join(30)
        self.watcher.join(60)
        if self.watcher.code != 0:
            self.fact("tool-failed", command=f"runs.py watch, exit code {self.watcher.code}")
        for yard in self.yards:
            self.fact("work", yard=yard.name, **yard.its_work())
            marks = yard.home / "marks"
            if marks.exists():
                shutil.copy(marks, self.folder / f"{yard.name}.marks")
            if (yard.home / "did").exists():
                shutil.copy(yard.home / "did", self.folder / f"{yard.name}.did")
        for unit in self.watcher.alive:
            run = unit.removeprefix("sandyard-").removesuffix(".service")
            said = call([str(self.machine.sandyard), "log", "--json", "--run", run], cwd=self.machine.project)
            self.fact("says", unit=unit, **what_it_says(said.stdout, said.stderr))

    def clean(self) -> None:
        """Also after a run that was cut off. Everything here was made by this run."""
        call(["sudo", "systemctl", "revert", "user.slice", "system.slice"])
        for process in (*self.tools, *self.helpers):
            if process.poll() is None:
                process.terminate()
        for watcher in self.turns:
            if watcher.poll() is None:
                call(["sudo", "kill", str(watcher.pid)])  # It is a program of root, and `sudo` hands the signal on.
        for tool in (*self.tools, *self.turns):
            try:
                tool.wait(30)
            except subprocess.TimeoutExpired:
                tool.kill() if tool in self.tools else call(["sudo", "pkill", "-KILL", "-P", str(tool.pid)])
        self.desktop.over.set()
        for yard in self.yards:
            if yard.unit and yard.unit not in self.watcher.ended:
                call([str(self.machine.sandyard), "stop", "--yard", yard.name], COMMAND_S, cwd=self.machine.project)
        self.watcher.over.set()
        # Also of a run that was cut off: what was seen until then says why.
        for thread in (self.watcher, self.desktop):
            if thread.ident:
                thread.join(60)
        if self.plan.get("weight"):
            # Nobody else puts it back before the next start, and `sandyard check` for the next build refuses it.
            self.desktop.set_weight(20)
        for file in self.eyes.iterdir():
            shutil.move(str(file), self.folder / file.name)
        self.eyes.rmdir()
        for yard in self.yards:
            if yard.home.parent.exists():
                gone = call([str(self.machine.sandyard), "delete", "--force", "--yard", yard.name], COMMAND_S,
                            cwd=self.machine.project)
                if gone.returncode:
                    say(f"{yard.name} is still there: {gone.stderr.strip()[-300:]}")
        for file in self.machine.top.glob("written-*"):
            file.unlink()
        self.facts.close()

    # -- what happens in a run

    def take_checkpoint(self, yard: Yard) -> None:
        unit, begin_ns = yard.unit, time.monotonic_ns()
        yard.want("finish")
        assert yard.launcher
        yard.launcher.wait(COMMAND_S)
        self.wait_end([unit], 5)
        self.fact("window", name="checkpoint", units=[unit], count=1, causes=["clean"],
                  from_ns=begin_ns, to_ns=time.monotonic_ns())
        begin = time.monotonic()
        said = call([str(self.machine.sandyard), "checkpoint", "--yard", yard.name], COMMAND_S, cwd=self.machine.project)
        took = time.monotonic() - begin
        self.fact("checkpoint", yard=yard.name, code=said.returncode, took_s=round(took, 1), said=said.stderr[-300:])
        self.figure(f"checkpoint of {yard.name} in {took:.1f} s, exit code {said.returncode}")
        yard.start(self.tape_words())

    def level(self, share: float, but: Yard | None = None, its: float = 0) -> None:
        """All yards hold this share of their guaranteed part. One may hold `its` MiB. First everybody gives back what
        is too much. Only when that is done the others take more, so that the sum never goes beyond the plan."""
        goal = {yard: its if yard is but else self.machine.part * share for yard in self.living()}
        top = observe.default_slice_path()

        def has(yard: Yard) -> int:
            return judge_runs.held_and_scanned(top / yard.unit)[0]

        for yard, mib in goal.items():
            yard.want(f"level {max(20, min(mib, has(yard)) - tape.YARD_ITSELF_MIB):.0f}")
        until = time.monotonic() + 60
        while slow := [yard.name for yard, mib in goal.items() if has(yard) > mib + 60 and yard.unit not in self.watcher.ended]:
            if time.monotonic() > until:
                raise Trouble(f"{', '.join(slow)} did not give memory back within a minute")
            time.sleep(0.1)
        for yard, mib in goal.items():
            yard.want(f"level {mib - tape.YARD_ITSELF_MIB:.0f}")

    def one_ends(self, name: str, yard: Yard, causes: list[str], seconds: float, begin_ns: int,
                 taker: subprocess.Popen | None = None, enough: Path | None = None) -> bool:
        """Waits until a yard ends, and lets some seconds pass in which no second one may end. If somebody has ended
        the one that takes the memory, nothing more will come. That one stops the same seconds after the memory of the
        yard is back: on a slow disk the last process of the yard can need another two minutes, and nobody takes
        memory for so long only because of that."""
        back: float | None = None
        until = time.monotonic() + seconds
        before = set(self.watcher.ended)
        while not set(self.watcher.ended) - before:
            # On a busy disk a yard can need long from its order to its end. Then its window stays open.
            on_its_way = self.watcher.taken - set(self.watcher.ended)
            if time.monotonic() > (until + 120 if on_its_way else until) or (taker and taker.poll() is not None and not on_its_way):
                break
            if enough and on_its_way:
                top = observe.default_slice_path()
                if any(judge_runs.held_and_scanned(top / unit)[0] >= judge_runs.STILL_WORKS_MIB for unit in on_its_way):
                    back = None
                elif back is None:
                    back = time.monotonic()
                elif time.monotonic() > back + STAYS_S:
                    enough.touch()
            time.sleep(0.02)
        ended = sorted(set(self.watcher.ended) - before)
        if name == "burst":
            # The one that took everything must give it back, when another one has paid for it.
            for other in self.living():
                other.want(f"level {self.machine.part * 0.9 - tape.YARD_ITSELF_MIB:.0f}")
        time.sleep(STAYS_S)
        ended = sorted(set(self.watcher.ended) - before)
        self.fact("window", name=name, units=[yard.unit], count=1, causes=causes, from_ns=begin_ns,
                  to_ns=time.monotonic_ns(), any_unit=name == "burst")
        by_unit = {y.unit: y for y in self.yards}
        names = ", ".join(by_unit[u].name if u in by_unit else u for u in ended) or "nobody"
        after = f" after {(self.watcher.ended[ended[0]] - begin_ns) / 1e9:.1f} s" if ended else ""
        self.figure(f"{name}: {yard.name} was meant, ended: {names}{after}")
        return bool(ended)

    def start_again(self, words: str) -> None:
        """Every yard that has ended comes back, and its work must still be there."""
        for yard in self.yards:
            if yard.unit in self.watcher.ended:
                assert yard.launcher
                try:
                    yard.launcher.wait(COMMAND_S)
                except subprocess.TimeoutExpired:
                    raise Trouble(f"the command of {yard.name} did not end")
                self.fact("after-its-end", yard=yard.name, unit=yard.unit, code=yard.launcher.returncode, **yard.its_work())
                yard.start(words)

    def outside(self, rate: float, floor: int = 380) -> tuple[subprocess.Popen, Path]:
        enough = self.folder / f"enough-{len(self.helpers)}"
        taker = in_app_slice(f"ten-yards-outside-{self.plan['name']}", [PYTHON, "-I", "-c", OUTSIDE, str(rate), str(floor), str(enough)],
                             stdout=subprocess.PIPE, text=True)
        self.helpers.append(taker)
        return taker, enough

    def end_outside(self, taker: subprocess.Popen, enough: Path) -> None:
        enough.touch()
        try:
            took = (taker.communicate(timeout=60)[0] or "").strip()
        except subprocess.TimeoutExpired:
            took = "?"
        self.fact("outside", code=taker.returncode, took_mib=took)
        self.figure(f"the program outside took {took} MiB and ended with exit code {taker.returncode}")

    def outside_takes(self, yard: Yard, seconds: float) -> None:
        """A program outside takes the memory slowly. One yard is above its part, so it must end."""
        self.level(0.6, yard, 1400)
        time.sleep(12)
        begin = time.monotonic_ns()
        taker, enough = self.outside(self.plan["outside_rate"])
        self.one_ends("outside", yard, FOR_THE_COMPUTER, seconds, begin, taker, enough)
        self.end_outside(taker, enough)

    def greedy(self, yard: Yard) -> None:
        """Nine are within their part. One goes on taking."""
        self.level(0.9)
        time.sleep(12)
        begin = time.monotonic_ns()
        yard.want(f"grow 3000 {self.plan['greedy_rate']}")
        self.one_ends("greedy", yard, ["for-other-yards"], 90, begin)

    # -- the kinds

    def do_quiet(self) -> None:
        self.begin_watching(self.plan["seconds"])
        time.sleep(self.plan["seconds"])

    def do_work(self) -> None:
        plan, seed = self.plan, self.plan["seed"]
        tapes, info = tape.make(plan["seconds"], self.machine.line, seed, plan["speed"])
        self.fact("timetable", **info)
        self.figure(f"timetable: at most {info['planned_peak_mib']} MiB together, {info['planned_mean_mib']} on average, "
                    f"tasks {info['tasks']}")
        self.machine.new_project(tapes)
        self.begin_watching(self.start_s + plan["seconds"] + self.end_s)
        self.start_ten()
        self.fact("zero", at_ns=int(self.zero * 1e9), seconds=plan["seconds"])
        for yard in self.yards:
            yard.want(self.tape_words())
        self.until(plan["checkpoint_at"])
        self.take_checkpoint(self.yards[seed % YARDS])
        self.until(plan["outside_at"])
        self.outside_takes(self.yards[(seed + 3) % YARDS], 14000 / plan["outside_rate"] + 20)
        self.back_to_the_tape()
        self.until(plan["greedy_at"])
        self.greedy(self.yards[(seed + 6) % YARDS])
        self.back_to_the_tape()
        self.until(plan["seconds"])
        self.end_of_ten()

    def back_to_the_tape(self) -> None:
        """Through a low level: a build that is due now needs the room that the others still hold."""
        self.level(0.3)
        self.start_again(f"level {self.machine.part * 0.3 - tape.YARD_ITSELF_MIB:.0f}")
        for yard in self.living():
            yard.want(self.tape_words())

    def do_bursts(self) -> None:
        plan = self.plan
        seconds = plan["rounds"] * plan["round_s"]
        self.machine.new_project([[tape.player.CurvePoint(0.0, 60.0)]] * YARDS)
        self.begin_watching(self.start_s + seconds + self.end_s)
        self.start_ten()
        self.fact("zero", at_ns=int(self.zero * 1e9), seconds=seconds)
        self.level(0.9)
        others = 0
        for number in range(plan["rounds"]):
            self.until(number * plan["round_s"] + 12)
            yard, before = self.yards[number % YARDS], set(self.watcher.ended)
            begin = time.monotonic_ns()
            yard.want(f"burst {plan['burst_mib']}")
            self.one_ends("burst", yard, ["shared-limit", "for-other-yards"], 25, begin)
            others += bool(set(self.watcher.ended) - before - {yard.unit})
            self.figure(f"burst {number + 1} of {plan['rounds']}: another yard than the one that took it has ended {others} times so far")
            self.start_again(f"level {self.machine.part * 0.9 - tape.YARD_ITSELF_MIB:.0f}")
            if time.monotonic() > self.zero + (number + 1) * plan["round_s"] + 10:
                raise Trouble("a round took longer than its time")
        self.until(seconds)
        self.end_of_ten()

    def do_slow_disk(self) -> None:
        """The disk is slow and much is not written yet. Then memory runs short. Who is first: the watch, or a
        desktop that hangs?"""
        plan = self.plan
        self.machine.new_project([[tape.player.CurvePoint(0.0, 60.0)]] * YARDS)
        self.begin_watching(self.start_s + plan["seconds"] + self.end_s)
        self.start_ten()
        self.fact("zero", at_ns=int(self.zero * 1e9), seconds=plan["seconds"])
        yard = self.yards[2]
        self.level(0.6, yard, 1400)
        self.until(12)
        for name in ("user.slice", "system.slice"):
            said = call(["sudo", "systemctl", "set-property", "--runtime", name, f"IOWriteBandwidthMax=/ {plan['disk_mb']}M"])
            if said.returncode:
                raise Trouble(f"the disk could not be slowed: {said.stderr}")
        self.fact("disk", mb_each_second=plan["disk_mb"])
        writer = in_app_slice(f"ten-yards-writer-{plan['name']}", [PYTHON, "-I", "-c", WRITER,
                              str(self.machine.top / "written-1"), str(plan["write_mib"])])
        self.helpers.append(writer)
        self.until(35)
        info = meminfo()
        self.figure(f"{info['Dirty'] + info['Writeback']} MiB are not written yet, {info['MemAvailable']} MiB count as available")
        begin = time.monotonic_ns()
        self.fact("shortage-begins", dirty_mib=info["Dirty"] + info["Writeback"], available_mib=info["MemAvailable"])
        taker, enough = self.outside(plan["outside_rate"])
        # What is not written yet needs its time afterwards, and only then can the yard start again.
        self.one_ends("slow-disk", yard, FOR_THE_COMPUTER, plan["seconds"] - 190, begin, taker, enough)
        self.end_outside(taker, enough)
        # Without this the ends of the ten would only show the slow disk.
        call(["sudo", "systemctl", "revert", "user.slice", "system.slice"])
        self.fact("writer", code=writer.poll())
        writer.terminate()
        self.fact("disk", mb_each_second=None)
        until = time.monotonic() + 60
        while time.monotonic() < until and meminfo()["Dirty"] > 200:
            time.sleep(1)
        self.start_again("level 60")
        self.until(plan["seconds"])
        self.end_of_ten()

    # -- from the first to the last line

    def go(self) -> dict:
        plan, begin = self.plan, time.monotonic()
        say(f"BEGIN {plan['name']}")
        trouble = None
        switch = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "sandyard/test-offline-queue"
        try:
            if plan["kind"] != "quiet":
                self.machine.install("switches" if plan.get("no_line") else "release")
            if plan.get("no_line"):
                switch.parent.mkdir(parents=True, exist_ok=True)
                switch.write_text("off\n", encoding="utf-8")
            getattr(self, "do_" + plan["kind"].replace("-", "_"))()
            self.afterwards()
        except (Trouble, OSError, ValueError, AssertionError, subprocess.SubprocessError) as error:
            trouble = f"{type(error).__name__}: {error}"
            say(f"TROUBLE {plan['name']}: {trouble}")
        finally:
            switch.unlink(missing_ok=True)
            self.clean()
        plan.update(trouble=trouble, **{name: getattr(self.machine, name) for name in OF_THE_PROGRAM}, scripts=self.machine.scripts, machine=self.machine.size)
        plan["line_mib"], plan["part_mib"] = round(self.machine.line), round(self.machine.part)
        (self.folder / "plan.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")
        result = judged(self.folder)
        result.update(**{name: plan[name] for name in OF_THE_PROGRAM}, scripts=self.machine.scripts, machine=self.machine.size, took_min=round((time.monotonic() - begin) / 60, 1),
                      when=time.strftime("%F %T"), trial=bool(plan.get("trial")))
        for line in judge_runs.words(result):
            say(f"JUDGE {plan['name']}: {line}")
        send_evidence(self.folder)
        # The last line of a run. Without it the run is not finished.
        print("RESULT " + json.dumps(result), flush=True)
        shutil.rmtree(self.folder, ignore_errors=True)
        return result


# ---------------------------------------------------------------------------
# The evidence goes out through the only way there is, the output
# ---------------------------------------------------------------------------


def send_evidence(folder: Path) -> None:
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:xz", preset=1) as tar:
        for file in sorted(folder.iterdir()):
            if file.is_file():
                tar.add(file, arcname=f"{folder.name}/{file.name}")
    text = base64.b64encode(packed.getvalue()).decode("ascii")
    size = 4000
    parts = [text[i:i + size] for i in range(0, len(text), size)]
    for number, part in enumerate(parts, 1):
        print(f"EVIDENCE {folder.name} {number}/{len(parts)} {part}")
    sys.stdout.flush()


def unpack(log: Path, target: Path) -> list[str]:
    found: dict[str, dict[int, str]] = {}
    names = []
    with log.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            match = re.fullmatch(r"EVIDENCE ([a-z0-9-]+) (\d+)/(\d+) ([A-Za-z0-9+/=]+)\n", line)
            if not match:
                continue
            name, number, count = match[1], int(match[2]), int(match[3])
            parts = found.setdefault(name, {})
            if number == 1:
                parts.clear()
            parts[number] = match[4]
            if number == count and len(parts) == count:
                try:
                    data = base64.b64decode("".join(parts[i] for i in range(1, count + 1)), validate=True)
                    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as tar:
                        tar.extractall(target, filter="data")
                except (ValueError, KeyError, EOFError, OSError, lzma.LZMAError, tarfile.TarError):
                    # Only the evidence of this run is lost. That of the others in the same log is not.
                    shutil.rmtree(target / name, ignore_errors=True)
                    continue
                names.append(name)
    return names


# ---------------------------------------------------------------------------


def desktop_gone() -> list[str]:
    """Which parts of the desktop do not run any more."""
    said = call(["systemctl", "--user", "is-active", *DESKTOP.values()], 30).stdout.split()
    gone = [name for name, state in zip(DESKTOP, said) if state != "active"] if len(said) == len(DESKTOP) else ["systemd"]
    if not call(["pgrep", "-u", str(os.getuid()), "-x", "gnome-shell"], 30).stdout.strip():
        gone.append("shell")
    return gone


def clean_tree(repo: Path) -> str:
    """The Git tree of the files there, or nothing when they are not exactly those of a commit."""
    return evidence_rule().clean_tree(repo)


def not_as_promised(args: argparse.Namespace) -> str | None:
    """Why a real run would say nothing here: these are not the files of the commit, or it is another computer."""
    tree = clean_tree(args.repo)
    if not args.tree or tree != args.tree:
        return f"the files in {args.repo} are {tree or 'in no commit'}, and those of {args.commit} are {args.tree}"
    if meminfo()["MemTotal"] not in MEMORY_MIB or os.cpu_count() != PROCESSORS:
        return f"this computer has {meminfo()['MemTotal']} MiB and {os.cpu_count()} processors, and not 16 GB and {PROCESSORS}"
    return None


def do(args: argparse.Namespace) -> int:
    if why := controls.why_not_disposable_vm(args.throwaway_machine, controls.detect_vm()):
        print(why, file=sys.stderr)
        return 3
    names = [run["name"] for run in TRIAL] if args.runs == ["trial"] else args.runs
    if unknown := [name for name in names if name not in BY_NAME]:
        print(f"no such run: {', '.join(unknown)}", file=sys.stderr)
        return 3
    trial = all(BY_NAME[name].get("trial") for name in names)
    if (args.tree or not trial) and (why := not_as_promised(args)):
        print(why, file=sys.stderr)
        return 3
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    # Who looks must not be swapped out itself.
    subprocess.run(["sudo", "prlimit", f"--pid={os.getpid()}", "--memlock=unlimited:unlimited"], check=True)
    if not observe.stay_in_memory():
        print("the observers cannot stay in memory", file=sys.stderr)
        return 3
    machine = Machine(args.commit, args.downloads, args.repo, args.scripts, args.tree)
    say(f"the computer: {meminfo()['MemTotal']} MiB, {os.cpu_count()} processors, Linux {os.uname().release}; "
        f"all yards {machine.shared:.0f} MiB, the line {machine.line:.0f}, guaranteed {machine.part:.0f}")
    # The builds come first, so that the quiet time is as quiet as the computer can be.
    machine.install("release")
    seconds = 20 if trial else QUIET_S
    session = time.strftime("%m%d-%H%M")

    def quiet(when: str) -> dict:
        """The markers without yards. Something of the computer itself can still be at work, so up to three times."""
        result: dict = {}
        for attempt in range(1, 4):
            time.sleep(20)
            result = Run(machine, {"name": f"quiet-{when}-{session}-{attempt}", "kind": "quiet", "seconds": seconds}).go()
            if result["verdict"] == "passed":
                break
            say("without yards the markers are late already")
        return result

    if quiet("before")["verdict"] != "passed":
        if not trial:
            say("STOP: this computer is not quiet, so no run here would mean anything")
            return 4
        say("This computer is not quiet. The trial goes on, because it is no evidence: it only shows that every part works")
    results = []
    for name in names:
        # The same run can be asked for several times.
        again = names[: len(results)].count(name)
        results.append(Run(machine, {**BY_NAME[name], "name": f"{name}-{again + 1}" if again else name}).go())
        if gone := desktop_gone():
            # What comes now would say nothing. The runs that are left stay missing, for a machine that begins anew.
            say(f"STOP: after {name} the desktop is no longer whole ({', '.join(gone)}). Not begun: {', '.join(names[len(results):]) or 'none'}")
            break
        if results[-1].get("unplanned_memory_end"):
            break  # The building stops here, so more runs would only cost their time.
    after = [] if gone else [quiet("after")]
    for result in (*results, *after):
        say(f"SUMMARY {result['name']}: {result['verdict']}")
    unplanned = [result["name"] for result in results if result.get("unplanned_memory_end")]
    if unplanned:
        say(f"STOP: in {', '.join(unplanned)} a yard ended for its memory although nobody had planned it")
        return 5
    return 0 if all(result["verdict"] == "passed" for result in (*results, *after)) and not gone else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    orders = parser.add_subparsers(dest="order", required=True)
    one = orders.add_parser("do")
    one.add_argument("--throwaway-machine", action="store_true")
    one.add_argument("--commit", required=True, help="the commit of the program")
    one.add_argument("--tree", help="its tree (`git rev-parse COMMIT^{tree}`). Without it only a trial begins")
    one.add_argument("--scripts", help="the commit of these scripts, when it is another one. It is only written down")
    one.add_argument("--repo", type=Path, default=REPO, help="the files of the program")
    one.add_argument("--downloads", type=Path, help="a folder with the archives of nono and pixi, so that no network is needed")
    one.add_argument("runs", nargs="+", metavar="NAME", help="or `trial`")
    one = orders.add_parser("watch")  # `do` starts it.
    one.add_argument("file", type=Path)
    one.add_argument("near_mib", type=float)
    one.add_argument("every_s", type=float)
    orders.add_parser("list")
    for name in ("next", "show"):
        one = orders.add_parser(name)
        one.add_argument("--logs", type=Path, required=True)
        one.add_argument("--commit")
        one.add_argument("--archive", type=lambda file: hashlib.sha256(Path(file).read_bytes()).hexdigest(), metavar="FILE",
                         help="the archive of the release. Without it nothing says that the runs had these bytes")
        if name == "next":
            one.add_argument("--minutes", type=float, default=180)
    one = orders.add_parser("unpack")
    one.add_argument("log", type=Path)
    one.add_argument("folder", type=Path)
    args = parser.parse_args()
    if args.order == "watch":
        watch(args.file, args.near_mib, args.every_s)
        return 0
    if args.order == "do":
        return do(args)
    if args.order == "unpack":
        print("\n".join(unpack(args.log, args.folder)))
    elif args.order == "list":
        for run in ALL:
            print(f"{run['name']}\t{run['minutes']:.0f} min")
        print(f"for each start of the machine\t{MINUTES_AROUND} min")
    elif args.order == "next":
        print(" ".join(missing(read_results(args.logs, args.commit, args.archive)[0], args.minutes)))
    else:
        results, quiet = read_results(args.logs, args.commit, args.archive)
        for name in dict.fromkeys([*BY_NAME, *results]):
            # All of them, so that a run that failed does not disappear behind one that passed later.
            for done in results.get(name, []):
                note = f", not counted: {done['not_counted']}" if done.get("not_counted") else ""
                print("\n  ".join([f"{done['name']}: {done['verdict']}{note} ({done['log']})", *done.get("why", [])]))
            if BY_NAME.get(name) in ALL and not any(map(counts, results.get(name, []))):
                print(f"{name}: missing")
        rows = [(run, done["tenth_start"]) for run in (*ALL, *TRIAL) for done in results.get(run["name"], []) if "tenth_start" in done]
        for run, row in rows:
            print(f"{run['name']}, {judge_runs.tenth_words(row)}")
        # The control with another weight says nothing about what users get.
        count = [row["verdict"] == "pass" for run, row in rows if run in ALL and "weight" not in run and row["verdict"] != "invalid"]
        if count:
            print(f"start of the tenth yard: {'PASS' if all(count) else 'FAIL'}, {sum(count)} of {len(count)} runs were within the limit")
        for one in quiet:
            print(f"{one['name']}: {one['verdict']} ({one['log']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
