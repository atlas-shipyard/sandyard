#!/usr/bin/env python3
"""Timing benchmarks for ten-yard sibling comparison and `ls --waiting`.

Measures:
1. `sandyard diff` 30 times with and without the sibling comparison on ten yards in the same state.
   - If `--without-bin` is provided (a throwaway build with sibling comparison bypassed), compares
     both binaries on the exact same 10-yard state.
   - Also measures the standard binary with 10 yards vs 1 yard (0 other yards) on the same target.
2. Cold first `sandyard ls --waiting --json` vs warm second `sandyard ls --waiting --json` with
   10 stopped yards that ALL have commits (measuring wall time and counting how often any yard
   lands in `not_checked` due to the 20 s list limit or 4 s per-yard offline look limit).
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import shutil
import statistics
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lab


def _percentile(values: list[float], p: float) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    idx = min(len(s) - 1, max(0, math.ceil(p * len(s)) - 1))
    return s[idx]


def _summarize_ms(samples_s: list[float]) -> dict[str, float]:
    ms = [x * 1000.0 for x in samples_s]
    return {
        "n": len(ms),
        "median_ms": round(statistics.median(ms), 2),
        "mean_ms": round(statistics.mean(ms), 2),
        "p95_ms": round(_percentile(ms, 0.95), 2),
        "min_ms": round(min(ms), 2),
        "max_ms": round(max(ms), 2),
    }


def _must(res: lab.subprocess.CompletedProcess[str], what: str) -> str:
    if res.returncode != 0:
        raise RuntimeError(f"{what} failed (exit {res.returncode}): {res.stdout}{res.stderr}")
    return res.stdout


def run_bench(
    sandyard_bin: Path,
    *,
    without_bin: Path,
    diff_repeats: int,
    waiting_trials: int,
    label: str,
    real_disk: bool,
    json_out: Path | None = None,
) -> dict[str, object]:
    if not without_bin.is_file():
        raise FileNotFoundError(f"--without-bin binary not found: {without_bin}")
    wall_src = sandyard_bin.resolve().with_name("sandyard-wall")
    if not wall_src.is_file():
        raise SystemExit(
            f"Missing wall helper beside {sandyard_bin}: {wall_src}\n"
            "Build both binaries first:\n"
            "  cargo build --release --bin sandyard --bin sandyard-wall"
        )
    build_profile = (
        "release"
        if "release" in sandyard_bin.resolve().parts
        else ("debug" if "debug" in sandyard_bin.resolve().parts else "custom")
    )
    with lab.Lab(
        sandyard_bin,
        real_disk=real_disk,
        with_side_worktree=False,
        with_other_project=False,
    ) as env:
        # Pre-flight: verify wall helper and protections BEFORE creating any yards or timing anything.
        chk = env.sandyard(["check"])
        if chk.returncode != 0:
            detail = (chk.stdout + chk.stderr).strip()
            raise SystemExit(
                "Pre-flight `sandyard check` failed before measuring anything:\n"
                f"{detail}\n\n"
                "On Ubuntu, the installed /usr/lib/sandyard/sandyard-wall must match the binary "
                "you are benchmarking.\n"
                "On a throwaway machine only (back up and restore the previous helper afterwards):\n"
                "  sudo cp -p /usr/lib/sandyard/sandyard-wall /tmp/sandyard-wall.orig\n"
                f"  sudo install -m755 {wall_src} /usr/lib/sandyard/sandyard-wall\n"
                "If Sandyard is not installed on this machine yet, run "
                f"`{sandyard_bin} setup` first so the AppArmor rule and nono are present."
            )

        without_path = env.bin_dir / "sandyard-no-compare"
        shutil.copy2(without_bin.resolve(), without_path)

        # Create 10 stopped yards that ALL have commits (9 siblings + 1 target).
        yards = [f"b{i:02d}" for i in range(1, 11)]
        for i, y in enumerate(yards, 1):
            extra = " && echo shared > shared.txt" if i in (1, 2) else ""
            _must(
                env.run_yard(
                    y,
                    f"echo work-{i} > file_{i:02d}.txt{extra} && git add -A && git commit -qm c{i}",
                ),
                f"setup {y}",
            )
        # Ensure all 10 yards have warm notes for the diff benchmark.
        for y in yards:
            _must(env.sandyard(["diff", "--yard", y]), f"warm diff {y}")

        # 1. Measure `diff` 30 times with vs without comparison on the EXACT same 10-yard state (alternating).
        with_10: list[float] = []
        without_alt: list[float] = []
        mode = "same-10-yards-with-vs-without-bin"

        for i in range(diff_repeats):
            t0 = time.monotonic()
            _must(env.sandyard(["diff", "--yard", "b01"]), f"diff with ({i})")
            with_10.append(time.monotonic() - t0)

            t0 = time.monotonic()
            _must(
                env.sandyard(["diff", "--yard", "b01"], bin_override=without_path),
                f"diff without-bin ({i})",
            )
            without_alt.append(time.monotonic() - t0)

        with_stats = _summarize_ms(with_10)
        without_stats = _summarize_ms(without_alt)
        delta_median_ms = round(with_stats["median_ms"] - without_stats["median_ms"], 2)
        delta_p95_ms = round(with_stats["p95_ms"] - without_stats["p95_ms"], 2)

        # 2. Measure cold first `ls --waiting` vs warm second `ls --waiting` with 10 yards that all have commits.
        first_times: list[float] = []
        second_times: list[float] = []
        first_trials_detail: list[dict[str, object]] = []
        total_time_unchecked = 0
        total_other_unchecked = 0

        for trial in range(1, waiting_trials + 1):
            # Delete all `.looked` notes so the first `ls --waiting` must inspect all 10 yards cold.
            for y in yards:
                note = env.copy_note_file(y)
                if note.exists():
                    note.unlink()

            t0 = time.monotonic()
            first_raw = _must(env.sandyard(["ls", "--waiting", "--json"]), f"first ls --waiting ({trial})")
            first_dt = time.monotonic() - t0
            first_times.append(first_dt)
            first_data = json.loads(first_raw)

            not_checked = first_data.get("not_checked", [])
            time_reasons = [
                row
                for row in not_checked
                if "ran out of time" in (row.get("reason") or "")
            ]
            other_reasons = [row for row in not_checked if row not in time_reasons]
            total_time_unchecked += len(time_reasons)
            total_other_unchecked += len(other_reasons)
            first_trials_detail.append(
                {
                    "trial": trial,
                    "first_ms": round(first_dt * 1000.0, 2),
                    "with_commits": len(first_data.get("with_commits", [])),
                    "not_checked_time": len(time_reasons),
                    "not_checked_other": len(other_reasons),
                    "reasons": [row.get("reason") for row in not_checked],
                }
            )

            # Warm second `ls --waiting` immediately after:
            t0 = time.monotonic()
            second_raw = _must(env.sandyard(["ls", "--waiting", "--json"]), f"second ls --waiting ({trial})")
            second_dt = time.monotonic() - t0
            second_times.append(second_dt)
            second_data = json.loads(second_raw)
            first_trials_detail[-1]["second_ms"] = round(second_dt * 1000.0, 2)
            first_trials_detail[-1]["second_with_commits"] = len(second_data.get("with_commits", []))
            first_trials_detail[-1]["second_not_checked"] = len(second_data.get("not_checked", []))

    result = {
        "label": label,
        "build_profile": build_profile,
        "real_disk": real_disk,
        "diff": {
            "mode": mode,
            "with_comparison": with_stats,
            "without_comparison": without_stats,
            "delta_median_ms": delta_median_ms,
            "delta_p95_ms": delta_p95_ms,
            "within_1000ms_median": delta_median_ms <= 1000.0,
        },
        "ls_waiting_ten_yards_with_commits": {
            "trials": waiting_trials,
            "first_cold": _summarize_ms(first_times),
            "second_warm": _summarize_ms(second_times),
            "total_not_checked_time_limit": total_time_unchecked,
            "total_not_checked_other": total_other_unchecked,
            "per_trial": first_trials_detail,
        },
    }
    formatted = json.dumps(result, indent=2, sort_keys=True)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(formatted + "\n", encoding="utf-8")
    print("BENCH_RESULT:", formatted)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", dest="sandyard_bin", default=None, help="Path to sandyard binary")
    parser.add_argument(
        "--without-bin",
        required=True,
        help="Throwaway sandyard binary built with sibling comparison bypassed (required for same-10-yards timing)",
    )
    parser.add_argument("--diff-repeats", type=int, default=30, help="Number of diff pairs (default 30)")
    parser.add_argument("--waiting-trials", type=int, default=5, help="Number of cold/warm ls --waiting trials (default 5)")
    parser.add_argument("--label", default="cloud", help="Environment label (e.g. cloud-2404, cloud-2604, quiet-host)")
    parser.add_argument("--real-disk", action="store_true", help="Do not set SANDYARD_TEST_DISK=skip (ignored by release builds)")
    parser.add_argument("--json-out", default=None, help="Optional path to write the JSON result")
    args = parser.parse_args()
    run_bench(
        lab.find_sandyard_bin(args.sandyard_bin),
        without_bin=Path(args.without_bin),
        diff_repeats=args.diff_repeats,
        waiting_trials=args.waiting_trials,
        label=args.label,
        real_disk=args.real_disk,
        json_out=Path(args.json_out) if args.json_out else None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
