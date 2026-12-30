"""Describe individual processes in a saved night. This never runs or judges a test."""

import os
import re
import statistics
import sys
from collections import defaultdict

import judge

HOUR = 3600
BLOCK = HOUR // 2
# Only these numbers and fixed roles are reported. A recording can contain private commands.
ROW = re.compile(
    r"PROC (\d+) (\d+) fds=(\d+) PPid: (\d+) VmRSS: (\d+) kB Threads: (\d+) +cmd=(.*)"
)


def processes(lines):
    """Keep processes separate even when their roles match. Split long gaps and clock resets."""
    start = None
    groups = defaultdict(list)
    for line in lines:
        match = ROW.fullmatch(line.rstrip())
        if not match:
            continue
        stamp, pid, fds, parent, rss, threads = map(int, match.groups()[:6])
        if start is None:
            start = stamp
        words = match[7].split()
        role = judge.role_of(words)
        if not role:
            continue
        if role == "keepers":
            program = os.path.basename(words[0])
            if program in ("nono", "bwrap", "sandyard-wall"):
                role = program
            elif words[1] in ("internal-starter", "internal-cleanup", "internal-route"):
                role = words[1].removeprefix("internal-")
        runs = groups[role, pid, parent]
        at = stamp - start
        if not runs or not 0 < at - runs[-1][-1][0] <= 180:
            runs.append([])
        runs[-1].append((at, rss, fds, threads))
    for (role, pid, _), runs in groups.items():
        for run in runs:
            yield role, pid, run


def estimate(points):
    """Sensitivity to dropping any one half-hour, keeping nearby samples together."""
    blocks = {t // BLOCK for t, _ in points}
    if len(blocks) < 4 or len(points) < judge.GROWTH_MIN_SAMPLES:
        return None
    slopes = [
        judge.linear_slope_per_hour([(t, v) for t, v in points if t // BLOCK != block])
        for block in blocks
    ]
    return judge.linear_slope_per_hour(points), min(slopes), max(slopes)


def describe(lines):
    yield "process pid metric minutes samples slope/hour [omit-one-half-hour range] hourly medians after warmup"
    measured = False
    for role, pid, run in processes(lines):
        after = [row for row in run if row[0] >= HOUR]
        if not after:
            continue
        span = f"{after[0][0] / 60:.1f}-{after[-1][0] / 60:.1f}"
        for field, label in enumerate(("rss_KiB", "fds", "threads"), 1):
            points = [(row[0], row[field]) for row in after if row[field] > 0]
            by_hour = defaultdict(list)
            for t, v in points:
                by_hour[t // HOUR].append(v)
            medians = " ".join(f"h{hour + 1}={statistics.median(values):g}" for hour, values in by_hour.items())
            fit = estimate(points)
            result = "insufficient samples"
            if fit:
                measured = True
                slope, low, high = fit
                result = f"{slope:.3f} [{low:.3f}, {high:.3f}]"
            yield f"{role} {pid} {label} {span} {len(points)} {result} {medians}"
    if not measured:
        yield "No usable trend after the first hour."


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8", errors="replace") as recording:
        for summary in describe(recording):
            print(summary)
