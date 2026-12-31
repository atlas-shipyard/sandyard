#!/usr/bin/env python3
"""The timetable of ten pretend agents: which one works on what, second by second.

Every tape is made of the measured curves in `curves/`. An agent holds the memory of a long session
all the time. On top of it come small tasks, each followed by a rest, and large builds. At most two
large builds run at once, and a task waits until the sum of all ten leaves room. So a yard may use
far more than its guaranteed part while the others leave room, and when a yard ends for its memory
although nobody planned it, that is a finding and no accident of the timetable.

Ten large builds at the same moment are not in here. Nobody promises them.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import player  # noqa: E402

YARDS = 10
CURVES = HERE / "curves"
SMALL = ("python", "typescript", "rust")
# Half of the yards play the curves of Claude Code, and the others those of Codex. A large build is the same for both.
AGENTS = ("claude", "codex")
LARGE = ("big-rust", "big-tests")
# What a yard holds beside the program that plays the tape, as `ITSELF_MIB` in `src/prove/ten_play.rs`. It was measured
# there, with ten yards. One yard with `player.py` alone showed 8 to 9 MiB. A run asks a player for this much less than
# its yard shall hold, so with too large a number a yard holds a little less than the tape says.
YARD_ITSELF_MIB = 17
# The tapes are planned with the older, larger size, as `PLANNED_ITSELF_MIB` there. So they stay as they were.
PLANNED_ITSELF_MIB = 45
# The agent of a small task was a short one. A long session holds so much more.
LONG_SESSION_MIB = 60
# The sum of all ten stays below this share of the line at which Sandyard acts.
ROOM = 0.85
FIRST_LARGE_S = 40
REST_S = 25


def curve(name: str) -> list[player.CurvePoint]:
    """One line for each second."""
    points = player.load_curve(CURVES / f"{name}.tsv")
    last = int(points[-1].time_s)
    return [player.sample_curve(points, float(s), interp="step") for s in range(last + 1)]


def make(seconds: int, line_mib: float, seed: int, speed: float = 1.0) -> tuple[list[list[player.CurvePoint]], dict]:
    """The tapes of ten yards, and what is in them. `speed` 4 plays four seconds in one."""
    length = int(seconds * speed) + 1
    cap = line_mib * ROOM
    sessions = [curve(f"{agent}-session") for agent in AGENTS]
    tasks = {name: curve(name) for name in (*(f"{agent}-{task}" for task in SMALL for agent in AGENTS), *LARGE)}
    held, files, busy = [], [], []
    for yard in range(YARDS):
        session = sessions[yard % len(AGENTS)]
        begin = (yard * 271 + seed * 97) % len(session)
        base = [session[(begin + s) % len(session)] for s in range(length)]
        held.append([p.anon_mib + p.shmem_mib for p in base])
        files.append([p.file_mib for p in base])
        busy.append([False] * length)
    total = [sum(h[s] for h in held) + YARDS * PLANNED_ITSELF_MIB for s in range(length)]
    free_at = [5 + 3 * yard for yard in range(YARDS)]
    count = {name: 0 for name in tasks}
    large_of = [0] * YARDS

    def place(yard: int, name: str, at: int, end: int) -> bool:
        points = tasks[name]
        more = 0 if name in LARGE else LONG_SESSION_MIB
        if end > length or any(busy[yard][at:end]):
            return False
        if max(total[at + i] + p.anon_mib + p.shmem_mib + more for i, p in enumerate(points)) > cap:
            return False
        for i, p in enumerate(points):
            extra = p.anon_mib + p.shmem_mib + more
            held[yard][at + i] += extra
            total[at + i] += extra
            files[yard][at + i] += p.file_mib
            busy[yard][at + i] = p.phase == "building"
        count[name] += 1
        return True

    # Two lanes of large builds come first, so that no small task takes their room.
    turn = seed
    taken: list[list[tuple[int, int]]] = [[] for _ in range(YARDS)]
    for lane in (0, 1):
        at = FIRST_LARGE_S + lane * 190
        while True:
            name = LARGE[(turn // 2 + lane) % len(LARGE)]
            end = at + len(tasks[name])
            if end > length:
                break
            yard = turn * 3 % YARDS
            for _ in range(YARDS):
                if all(end + REST_S <= a or at >= b + REST_S for a, b in taken[yard]):
                    break
                yard = (yard + 1) % YARDS
            if place(yard, name, at, end):
                taken[yard].append((at, end))
                large_of[yard] += 1
                turn += 1
                at = end + REST_S
            else:
                at += 10
    for at in range(0, length, 5):
        for k in range(YARDS):
            yard = (k + at // 5) % YARDS
            if at < free_at[yard]:
                continue
            name = f"{AGENTS[yard % len(AGENTS)]}-{SMALL[(yard + seed) % len(SMALL)]}"
            end = at + len(tasks[name])
            if any(at < b + REST_S and end + REST_S > a for a, b in taken[yard]):
                continue
            if place(yard, name, at, end):
                free_at[yard] = end + REST_S

    tapes = []
    for yard in range(YARDS):
        tapes.append([
            player.CurvePoint(round(s / speed, 3), held[yard][s], 0.0, files[yard][s], 0,
                              "building" if busy[yard][s] else "waiting")
            for s in range(length)
        ])
    info = {
        "planned_peak_mib": round(max(total)),
        "planned_mean_mib": round(sum(total) / length),
        "room_mib": round(cap),
        "tasks": count,
        "large_builds_of_each": large_of,
        "building_share_of_each": [round(sum(b) / length, 2) for b in busy],
        "highest_of_each_mib": [round(max(h) + YARD_ITSELF_MIB) for h in held],
    }
    return tapes, info


def text(points: list[player.CurvePoint]) -> str:
    """The format of the player. Seconds in which nothing changes are left out."""
    lines = ["time_s\tanon_mib\tfile_mib\tphase"]
    before = None
    for i, p in enumerate(points):
        now = (round(p.anon_mib), round(p.file_mib), p.phase)
        if now != before or i == len(points) - 1:
            lines.append(f"{p.time_s:g}\t{now[0]}\t{now[1]}\t{now[2]}")
        before = now
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Show the timetable of a run.")
    parser.add_argument("--seconds", type=int, default=1200)
    parser.add_argument("--line-mib", type=float, default=7196)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--speed", type=float, default=1.0)
    args = parser.parse_args()
    for key, value in make(args.seconds, args.line_mib, args.seed, args.speed)[1].items():
        print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
