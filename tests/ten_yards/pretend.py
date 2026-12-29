#!/usr/bin/env python3
"""A pretend agent. It runs in a yard, plays its tape, and commits. It asks nobody for anything.

The run steers it from outside through one small file in the home of the yard, `want`:

    tape START            play the tape. START is the moment of its first second (CLOCK_MONOTONIC)
    level MIB             hold this much, and take and give back a little all the time
    grow MIB RATE         go on from what it holds up to MIB, with RATE MiB each second
    burst MIB             take so much at once
    finish                commit, leave one file without a commit, and end

It writes `marks` every 100 ms from a thread of its own, and `did` once a second. What waits for the disk, the
commits and the files, is done by another thread. Otherwise a yard on a busy disk would keep the memory of a build
that is long over in its timetable, and all ten together would hold more than anybody had planned.
"""

from __future__ import annotations

import argparse
import mmap
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import player  # noqa: E402

COMMIT_EVERY_S = 240
BUSY_PROGRAMS = 2
PULSE_MIB = 4
GIT = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=pretend",
       "-c", "user.email=pretend@example.invalid"]


def commit(text: str) -> None:
    text = f"{text} at {time.monotonic_ns()}"  # So each one has a name of its own.
    with Path("work.txt").open("a", encoding="utf-8") as work:
        work.write(text + "\n")
    subprocess.run([*GIT, "add", "work.txt"], check=True)
    subprocess.run([*GIT, "commit", "-q", "-m", text], check=True)
    # This one stays without a commit.
    Path("loose.txt").write_text(f"loose after {text}\n", encoding="utf-8")
    # Written down only now. After an end by force all of these must still be there.
    with (Path(os.environ["HOME"]) / "did").open("a", encoding="utf-8") as did:
        did.write(f"{time.monotonic_ns()} saved {text}\n")


def keep_marks(path: Path) -> None:
    with path.open("a", encoding="utf-8", buffering=1) as marks:
        while True:
            marks.write(f"{time.monotonic_ns()}\n")
            time.sleep(0.1)


class Disk(threading.Thread):
    """Commits and writes files, one after the other, and as late as the disk wants."""

    def __init__(self, work_dir: Path, want: Path, files: int, mib: int) -> None:
        super().__init__(daemon=True)
        self.want, self.build = want, (files, mib)
        self.memory = player.Player(mode="total", work_dir=work_dir)
        self.files_mib, self.over, self.failed = 0.0, threading.Event(), ""

    def run(self) -> None:
        try:
            # The first order comes when all ten have started. Until then nobody disturbs the start of the next one.
            while not self.want.exists():
                if self.over.wait(0.1):
                    break
            build_folder(*self.build, self.over)
            number, last_commit = 0, time.monotonic()
            while not self.over.wait(0.1):
                self.memory.apply(0.0, 0.0, self.files_mib)
                if time.monotonic() - last_commit >= COMMIT_EVERY_S:
                    number, last_commit = number + 1, time.monotonic()
                    commit(f"step {number}")
            self.memory.close()
        except (OSError, subprocess.SubprocessError) as error:
            self.failed = f"{type(error).__name__}: {error}"


def start_busy(count: int) -> mmap.mmap:
    """Programs that want a processor while the first byte is 1, as compilers do. They end with this one."""
    flag = mmap.mmap(-1, 4096)
    parent = os.getpid()
    for _ in range(count):
        if os.fork() == 0:
            while os.getppid() == parent:
                if flag[0]:
                    until = time.monotonic() + 0.05
                    while time.monotonic() < until:
                        sum(range(1000))
                else:
                    time.sleep(0.1)
            os._exit(0)
    return flag


def build_folder(files: int, mib: int, over: threading.Event) -> None:
    """What a build leaves in a copy: many small files and some large ones, which Git ignores. At most 8 MiB each
    second, so that ten yards together are no flood."""
    folder = Path("build")
    if folder.exists():
        return
    for i in range(files):
        place = folder / f"d{i // 200}"
        place.mkdir(parents=True, exist_ok=True)
        (place / f"f{i}").write_text(f"{i}\n" * 40, encoding="utf-8")
    block = os.urandom(1 << 20)
    for i in range(mib // 4):
        with (folder / f"large{i}").open("wb") as file:
            for _ in range(4):
                file.write(block)
        if over.wait(0.5):
            return


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tape", type=Path)
    parser.add_argument("--files", type=int, default=2000)
    parser.add_argument("--files-mib", type=int, default=200)
    args = parser.parse_args()
    home = Path(os.environ["HOME"])
    points = player.load_curve(args.tape)
    busy = start_busy(BUSY_PROGRAMS)
    threading.Thread(target=keep_marks, args=(home / "marks",), daemon=True).start()
    commit("begin")
    memory = player.Player(mode="total", work_dir=home / "cache")
    disk = Disk(home / "cache", home / "want", args.files, args.files_mib)
    disk.start()
    did = (home / "did").open("a", encoding="utf-8", buffering=1)
    want, words, since, begin_mib = "", ["level", "60"], time.monotonic(), 60.0
    last_did, holds = 0.0, 60.0
    while True:
        try:
            new = (home / "want").read_text(encoding="utf-8").strip()
        except OSError:
            new = want
        now = time.monotonic()
        if new and new != want:
            want, words, since, begin_mib = new, new.split(), now, holds
            did.write(f"{time.monotonic_ns()} heard {want}\n")
        kind, files, building = words[0], 0.0, False
        if kind == "finish":
            break
        if kind == "tape":
            point = player.sample_curve(points, now - float(words[1]), interp="step")
            holds, files, building = point.anon_mib, point.file_mib, point.phase == "building"
        elif kind == "level":
            holds = float(words[1]) + (PULSE_MIB if int(now * 5) % 2 else 0)
        elif kind == "grow":
            holds = min(float(words[1]), begin_mib + (now - since) * float(words[2]))
        elif kind == "burst":
            holds = float(words[1])
        busy[0] = 1 if building else 0
        memory.apply(holds)
        disk.files_mib = files
        if now - last_did >= 1:
            did.write(f"{time.monotonic_ns()} {kind} {holds:.0f} {files:.0f} {int(building)}\n")
            last_did = now
        time.sleep(0.1)
    busy[0] = 0
    memory.close()
    disk.over.set()
    disk.join()
    if disk.failed:
        print(f"pretend.py: {disk.failed}", file=sys.stderr)
        return 1
    commit("end")
    did.write(f"{time.monotonic_ns()} finished\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
