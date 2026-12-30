#!/usr/bin/env python3
"""Offline judge for ten-yards runs.

Reads only the marker files (no-fsync and/or fsync), kernel samples
(kernel.jsonl), and system/user journal (journal.jsonl). Never invokes or
reads Sandyard.

Verdicts:
  good    (exit 0): all evidence intact, marks in time, yards matched policy, nothing outside stopped
  bad     (exit 1): evidence intact, and marks were late, an unexpected yard ended, or something outside stopped
  unknown (exit 2): "I do not know" — missing/cut-off/corrupt evidence, gap, clock jump, unreadable journal,
                    or marker self-interference. Never counts as good.
"""

from __future__ import annotations

import argparse
import bisect
import json
import math
import re
import sys
from pathlib import Path

DEFAULT_SOFT_MS = 200.0
DEFAULT_HARD_MS = 1000.0
DEFAULT_SOFT_PASS_RATIO = 0.99
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_WINDOW_PASS_RATIO = 0.99
EARLY_WAKE_TOLERANCE_NS = 2_000_000  # 2 ms
BOOT_MONO_DRIFT_TOLERANCE_NS = 50_000_000  # 50 ms
WALL_MONO_DRIFT_TOLERANCE_NS = 500_000_000  # 500 ms
WINDOW_ALIGN_TOLERANCE_NS = 2_000_000_000  # 2 s
MIN_OBSERVER_GAP_NS = 2_000_000_000  # 2 s
MAX_OBSERVER_INTERVAL_MS = 2000
MAX_MISSING_MEMORY_LOOKS = 2
MARKER_RSS_GROWTH_LIMIT_KIB = 1024  # 1 MiB
REQUIRED_MEMINFO_KEYS = ("MemTotal", "MemFree", "MemAvailable", "SwapTotal", "SwapFree")
REQUIRED_VMSTAT_KEYS = ("workingset_refault_file", "pgmajfault")
REQUIRED_PRESSURE_FIELDS: dict[str, tuple[str, ...]] = {
    "cpu": ("some_avg10", "some_total_us"),
    "memory": ("some_avg10", "full_avg10", "full_total_us"),
    "io": ("some_avg10", "full_avg10", "full_total_us"),
}
REQUIRED_SLICE_PRESSURE_FIELDS = ("some_avg10", "full_avg10", "full_total_us")
REQUIRED_MEM_STAT_KEYS = (
    "anon",
    "shmem",
    "file",
    "active_file",
    "inactive_file",
    "kernel",
    "slab_reclaimable",
    "slab_unreclaimable",
)
REQUIRED_MEM_EVENT_KEYS = ("low", "high", "max", "oom", "oom_kill", "oom_group_kill")
EXPECTED_MARK_COLUMNS = [
    "seq",
    "target_mono_ns",
    "wake_mono_ns",
    "boot_ns",
    "wall_ns",
    "prev_done_mono_ns",
    "prev_write_ns",
]

YARD_UNIT_RE = re.compile(r"\b(sandyard-(?!probe:|offline-)[A-Za-z0-9._:@-]+\.service)\b")
YARD_CGROUP_RE = re.compile(r"/sandyard\.slice/(sandyard-(?!probe:|offline-)[A-Za-z0-9._:@-]+\.service)\b")
KERNEL_OOM_KILLED_RE = re.compile(
    r"(?:Out of memory|Memory cgroup out of memory):\s*Killed process\s+(\d+)\s+\(([^)]+)\)"
)
KERNEL_OOM_EVENT_RE = re.compile(r"\boom-kill:.*?\btask_memcg=([^\s,]+)")
KERNEL_OOM_TASK_RE = re.compile(r"\btask=([^\s,]+).*?\bpid=(\d+)")
KERNEL_OOM_GROUP_RE = re.compile(r"^Tasks in (\S+) are going to be killed due to memory\.oom\.group set")
OOMD_KILLED_RE = re.compile(r"Killed\s+(/[^\s]+)\s+due to\b")
EXIT_CODE_RE = re.compile(r"Main process exited,\s*code=([a-z]+),\s*status=([^\s]+)")


def _percentile(sorted_values: list[float], p: float) -> float:
    if not sorted_values:
        return 0.0
    idx = math.ceil(len(sorted_values) * p) - 1
    idx = max(0, min(len(sorted_values) - 1, idx))
    return sorted_values[idx]


def _parse_kv_tokens(tokens: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in tokens:
        k, sep, v = tok.partition("=")
        if sep and k:
            out[k] = v
    return out


def _req_int(mapping: dict[str, str], key: str) -> int | None:
    raw = mapping.get(key)
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _is_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_num(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _check_clock_step(
    prev_mono: int,
    prev_boot: int,
    prev_wall: int,
    cur_mono: int,
    cur_boot: int,
    cur_wall: int,
    where: str,
) -> tuple[str, str] | None:
    dm = cur_mono - prev_mono
    db = cur_boot - prev_boot
    dw = cur_wall - prev_wall
    if dm < 0:
        return ("clock-backwards", f"{where}: CLOCK_MONOTONIC went backwards by {-dm} ns")
    if db < 0:
        return ("clock-backwards", f"{where}: CLOCK_BOOTTIME went backwards by {-db} ns")
    if abs(db - dm) > BOOT_MONO_DRIFT_TOLERANCE_NS:
        return (
            "clock-suspend-or-jump",
            f"{where}: CLOCK_BOOTTIME diverged from CLOCK_MONOTONIC by {(db - dm) / 1e6:.1f} ms",
        )
    if abs(dw - dm) > WALL_MONO_DRIFT_TOLERANCE_NS:
        return (
            "clock-wall-jump",
            f"{where}: CLOCK_REALTIME jumped relative to CLOCK_MONOTONIC by {(dw - dm) / 1e6:.1f} ms",
        )
    return None


def _worst_window(
    late_times_ns: list[int],
    start_mono: int,
    end_mono: int,
    interval_ms: float,
    window_s: float,
    total_slots: int,
) -> dict[str, object]:
    """Find the worst window_s window beginning at a whole second (plus the trailing window)."""
    run_ns = max(0, end_mono - start_mono)
    run_s = run_ns / 1e9
    if window_s <= 0 or run_s <= window_s:
        late = len(late_times_ns)
        ratio = max(0.0, (total_slots - late) / total_slots) if total_slots > 0 else 1.0
        return {
            "window_s": window_s,
            "start_s": 0.0,
            "end_s": round(run_s, 3),
            "late_slots": late,
            "total_slots": total_slots,
            "within_soft_ratio": round(ratio, 6),
        }

    window_ns = int(round(window_s * 1e9))
    window_slots = max(1, int(round(window_s * 1000.0 / interval_ms)))
    sorted_times = sorted(late_times_ns)
    max_whole_start = int(math.floor(run_s - window_s))
    candidates = [start_mono + s * 1_000_000_000 for s in range(max_whole_start + 1)]
    tail_start = end_mono - window_ns
    if not candidates or tail_start > candidates[-1]:
        candidates.append(tail_start)

    best_late = -1
    best_t0 = candidates[0]
    for t0 in candidates:
        t1 = t0 + window_ns
        lo = bisect.bisect_left(sorted_times, t0)
        hi = bisect.bisect_left(sorted_times, t1)
        late = hi - lo
        if late > best_late:
            best_late = late
            best_t0 = t0

    best_ratio = max(0.0, (window_slots - best_late) / window_slots)
    return {
        "window_s": window_s,
        "start_s": round((best_t0 - start_mono) / 1e9, 3),
        "end_s": round((best_t0 + window_ns - start_mono) / 1e9, 3),
        "late_slots": best_late,
        "total_slots": window_slots,
        "within_soft_ratio": round(best_ratio, 6),
    }


def judge_marks(
    path: Path,
    *,
    expected_mode: str | None = None,
    soft_ms: float = DEFAULT_SOFT_MS,
    hard_ms: float = DEFAULT_HARD_MS,
    soft_pass_ratio: float = DEFAULT_SOFT_PASS_RATIO,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    window_pass_ratio: float = DEFAULT_WINDOW_PASS_RATIO,
    min_marks: int = 2,
    allow_unlocked_marker: bool = False,
) -> dict[str, object]:
    """Judge one marks TSV file. Returns timing status: in-time | late | unknown."""
    result: dict[str, object] = {
        "path": str(path),
        "mode": expected_mode,
        "status": "unknown",
        "unknown_reasons": [],
        "late_reasons": [],
        "stats": None,
    }
    unknown: list[dict[str, str]] = []
    late: list[dict[str, str]] = []

    def add_unknown(code: str, detail: str) -> None:
        unknown.append({"code": code, "detail": detail})

    def add_late(code: str, detail: str) -> None:
        late.append({"code": code, "detail": detail})

    try:
        raw = path.read_bytes()
    except OSError as exc:
        add_unknown("marks-missing", f"cannot read {path}: {exc}")
        result["unknown_reasons"] = unknown
        return result

    if not raw:
        add_unknown("marks-truncated", f"{path} is empty")
        result["unknown_reasons"] = unknown
        return result

    if not raw.endswith(b"\n"):
        add_unknown("marks-truncated", f"{path} is cut off (missing trailing newline)")
        result["unknown_reasons"] = unknown
        return result

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        add_unknown("marks-corrupt", f"{path} is not valid UTF-8: {exc}")
        result["unknown_reasons"] = unknown
        return result

    lines = text.splitlines()
    if len(lines) < 3:
        add_unknown("marks-truncated", f"{path} has fewer than 3 lines")
        result["unknown_reasons"] = unknown
        return result

    if not lines[0].startswith("# marks v1 "):
        add_unknown("marks-header", f"{path}: missing '# marks v1' header")
        result["unknown_reasons"] = unknown
        return result

    hdr = _parse_kv_tokens(lines[0][len("# marks v1 ") :].split())
    mode = hdr.get("mode")
    cgroup = hdr.get("cgroup")
    result["mode"] = mode
    result["cgroup"] = cgroup
    if mode not in ("no-fsync", "fsync", "canary"):
        add_unknown("marks-header", f"{path}: invalid mode {mode!r}")
    elif expected_mode is not None and mode != expected_mode:
        add_unknown("marks-header", f"{path}: expected mode {expected_mode!r}, got {mode!r}")
    is_canary = mode == "canary"

    interval_ns = _req_int(hdr, "interval_ns")
    start_mono = _req_int(hdr, "start_mono_ns")
    start_boot = _req_int(hdr, "start_boot_ns")
    start_wall = _req_int(hdr, "start_wall_ns")
    rss_start_kib = _req_int(hdr, "rss_start_kib")
    mlock = hdr.get("mlock")
    if None in (interval_ns, start_mono, start_boot, start_wall) or (interval_ns or 0) <= 0:
        add_unknown("marks-header", f"{path}: incomplete or invalid header fields")
        result["unknown_reasons"] = unknown
        return result
    if not is_canary and mlock != "yes" and not allow_unlocked_marker:
        add_unknown("marker-not-locked", f"{path}: marker ran without mlockall (mlock={mlock!r})")

    if lines[1].split("\t") != EXPECTED_MARK_COLUMNS:
        add_unknown("marks-header", f"{path}: unexpected column header {lines[1]!r}")
        result["unknown_reasons"] = unknown
        return result

    if not lines[-1].startswith("# end "):
        add_unknown("marks-truncated", f"{path}: missing '# end' footer (file cut off)")
        result["unknown_reasons"] = unknown
        return result

    ftr = _parse_kv_tokens(lines[-1][len("# end ") :].split())
    end_count = _req_int(ftr, "count")
    end_last_seq = _req_int(ftr, "last_seq")
    last_done_mono = _req_int(ftr, "last_done_mono_ns")
    last_write_ns = _req_int(ftr, "last_write_ns")
    end_mono = _req_int(ftr, "end_mono_ns")
    end_boot = _req_int(ftr, "end_boot_ns")
    end_wall = _req_int(ftr, "end_wall_ns")
    minflt_delta = _req_int(ftr, "minflt_delta")
    majflt_delta = _req_int(ftr, "majflt_delta")
    rss_end_kib = _req_int(ftr, "rss_end_kib")
    if None in (end_count, end_last_seq, last_done_mono, last_write_ns, end_mono, end_boot, end_wall):
        add_unknown("marks-truncated", f"{path}: incomplete '# end' footer")
        result["unknown_reasons"] = unknown
        return result

    if not is_canary:
        if majflt_delta is not None and majflt_delta > 0:
            add_unknown("marker-page-fault", f"{path}: marker suffered {majflt_delta} major page fault(s)")
        if rss_start_kib is not None and rss_end_kib is not None and rss_start_kib >= 0 and rss_end_kib >= 0:
            if rss_end_kib - rss_start_kib > MARKER_RSS_GROWTH_LIMIT_KIB:
                add_unknown(
                    "marker-memory-growth",
                    f"{path}: marker RSS grew from {rss_start_kib} KiB to {rss_end_kib} KiB",
                )

    rows: list[tuple[int, int, int, int, int, int, int]] = []
    for lineno, row_text in enumerate(lines[2:-1], 3):
        parts = row_text.split("\t")
        if len(parts) != 7:
            add_unknown("marks-corrupt", f"{path}:{lineno}: expected 7 columns, got {len(parts)}")
            result["unknown_reasons"] = unknown
            return result
        try:
            vals = tuple(int(p) for p in parts)
        except ValueError:
            add_unknown("marks-corrupt", f"{path}:{lineno}: non-integer column")
            result["unknown_reasons"] = unknown
            return result
        rows.append(vals)  # type: ignore[arg-type]

    assert interval_ns is not None and start_mono is not None and start_boot is not None and start_wall is not None
    assert end_count is not None and end_last_seq is not None and last_done_mono is not None and last_write_ns is not None
    assert end_mono is not None and end_boot is not None and end_wall is not None

    if len(rows) != end_count:
        add_unknown("marks-count-mismatch", f"{path}: parsed {len(rows)} marks but footer claims count={end_count}")
    if end_count == 0 and end_last_seq != -1:
        add_unknown("marks-count-mismatch", f"{path}: count=0 but last_seq={end_last_seq}")
    if end_count > 0 and end_last_seq != end_count - 1:
        add_unknown("marks-count-mismatch", f"{path}: count={end_count} but last_seq={end_last_seq}")
    if len(rows) < min_marks:
        add_unknown("marks-too-few", f"{path}: only {len(rows)} mark(s), need at least {min_marks}")
        result["unknown_reasons"] = unknown
        return result

    interval_ms = interval_ns / 1e6
    target_tol_ns = max(5_000_000, interval_ns // 10)
    effective_ms: list[float] = []
    wake_delays_ms: list[float] = []
    write_durations_ms: list[float] = []
    step_durations_ms: list[float] = []
    prev_done_list: list[int] = []
    late_slot_times_ns: list[int] = []
    tail_stall_ms = 0.0

    # First pass: verify strict sequence continuity so missing/skipped marks always report marks-gap.
    for i, row in enumerate(rows):
        if row[0] != i:
            add_unknown("marks-gap", f"{path}: expected seq {i}, got {row[0]}")
            break

    if not unknown:
        for i, (seq, target, wake, boot, wall, prev_done, prev_write) in enumerate(rows):
            if wake < target - EARLY_WAKE_TOLERANCE_NS:
                add_unknown(
                    "clock-backwards",
                    f"{path}: seq {seq} woke {(target - wake) / 1e6:.2f} ms before its monotonic target",
                )
                break

            if i == 0:
                clk_err = _check_clock_step(start_mono, start_boot, start_wall, wake, boot, wall, f"{path}:start->0")
                if clk_err:
                    add_unknown(*clk_err)
                    break
                if abs(target - (start_mono + interval_ns)) > target_tol_ns:
                    add_unknown("marks-gap", f"{path}: seq 0 target shifted from start_mono + interval")
                    break
            else:
                p_seq, p_target, p_wake, p_boot, p_wall, _, _ = rows[i - 1]
                clk_err = _check_clock_step(p_wake, p_boot, p_wall, wake, boot, wall, f"{path}:{p_seq}->{seq}")
                if clk_err:
                    add_unknown(*clk_err)
                    break
                expected_next = p_target + interval_ns if prev_done < p_target + interval_ns else prev_done + interval_ns
                if abs(target - expected_next) > target_tol_ns:
                    add_unknown(
                        "marks-gap",
                        f"{path}: seq {seq} target jumped by {(target - expected_next) / 1e6:.1f} ms (missing marks)",
                    )
                    break

            done_i = rows[i + 1][5] if i + 1 < len(rows) else last_done_mono
            write_i = rows[i + 1][6] if i + 1 < len(rows) else last_write_ns
            if done_i < wake or write_i < 0:
                add_unknown("marks-corrupt", f"{path}: seq {seq} inconsistent write/done timestamps")
                break
            implied_wake = done_i - write_i
            if implied_wake != wake:
                if implied_wake > wake:
                    add_unknown(
                        "marks-gap",
                        f"{path}: missing mark(s) between seq {seq} and {seq + 1} "
                        f"(gap {(implied_wake - wake) / 1e6:.1f} ms)",
                    )
                else:
                    add_unknown("marks-corrupt", f"{path}: seq {seq} inconsistent write/done timestamps")
                break
            if prev_done_list and done_i < prev_done_list[-1]:
                add_unknown("clock-backwards", f"{path}: seq {seq} done_mono_ns went backwards")
                break

            wake_delay_ms = max(0.0, (wake - target) / 1e6)
            write_ms = write_i / 1e6
            completion_ms = max(0.0, (done_i - target) / 1e6)
            step_ms = (interval_ms + completion_ms) if i == 0 else ((done_i - prev_done_list[-1]) / 1e6)
            eff_ms = max(step_ms, interval_ms + completion_ms)

            wake_delays_ms.append(wake_delay_ms)
            write_durations_ms.append(write_ms)
            step_durations_ms.append(step_ms)
            effective_ms.append(eff_ms)
            prev_done_list.append(done_i)
            if eff_ms > soft_ms + 1e-9:
                slots = math.ceil((eff_ms - soft_ms - 1e-9) / interval_ms)
                for k in range(slots):
                    late_slot_times_ns.append(max(start_mono, done_i - k * interval_ns))

    if not unknown:
        _, _, last_wake, last_boot, last_wall, _, _ = rows[-1]
        clk_err = _check_clock_step(last_wake, last_boot, last_wall, end_mono, end_boot, end_wall, f"{path}:last->end")
        if clk_err:
            add_unknown(*clk_err)
        else:
            # Count a stall between the last written mark and SIGTERM/#end like a mark.
            tail_stall_ms = max(0.0, (end_mono - last_done_mono) / 1e6)
            if tail_stall_ms > soft_ms + 1e-9:
                effective_ms.append(tail_stall_ms)
                slots = math.ceil((tail_stall_ms - soft_ms - 1e-9) / interval_ms)
                for k in range(slots):
                    late_slot_times_ns.append(max(start_mono, end_mono - 1 - k * interval_ns))

    if effective_ms:
        sorted_eff = sorted(effective_ms)
        over_soft = sum(1 for x in effective_ms if x > soft_ms + 1e-9)
        over_hard = sum(1 for x in effective_ms if x > hard_ms + 1e-9)
        written_count = len(rows)
        run_duration_ms = max(0.0, (end_mono - start_mono) / 1e6)
        total_slots = max(len(effective_ms), int(round(run_duration_ms / interval_ms)))
        late_slots = len(late_slot_times_ns)
        within_soft_ratio = max(0.0, (total_slots - late_slots) / total_slots)
        worst_win = _worst_window(
            late_slot_times_ns, start_mono, end_mono, interval_ms, window_seconds, total_slots
        )
        result["stats"] = {
            "count": written_count,
            "total_slots": total_slots,
            "late_slots": late_slots,
            "interval_ms": interval_ms,
            "start_mono_ns": start_mono,
            "end_mono_ns": end_mono,
            "p50_ms": round(_percentile(sorted_eff, 0.50), 3),
            "p95_ms": round(_percentile(sorted_eff, 0.95), 3),
            "p99_ms": round(_percentile(sorted_eff, 0.99), 3),
            "max_ms": round(sorted_eff[-1], 3),
            "tail_stall_ms": round(tail_stall_ms, 3),
            "max_wake_delay_ms": round(max(wake_delays_ms), 3),
            "max_write_ms": round(max(write_durations_ms), 3),
            "over_soft": over_soft,
            "over_hard": over_hard,
            "within_soft_ratio": round(within_soft_ratio, 6),
            "worst_window": worst_win,
            "minflt_delta": minflt_delta,
            "majflt_delta": majflt_delta,
            "rss_start_kib": rss_start_kib,
            "rss_end_kib": rss_end_kib,
            "mlock": mlock,
            "cgroup": cgroup,
        }
        if over_hard > 0:
            add_late(
                "marks-over-hard-limit",
                f"{path}: {over_hard} mark(s) exceeded hard limit {hard_ms:.0f} ms (max {sorted_eff[-1]:.1f} ms)",
            )
        if within_soft_ratio + 1e-12 < soft_pass_ratio:
            add_late(
                "marks-over-soft-limit",
                f"{path}: only {within_soft_ratio * 100:.2f}% of {total_slots} slots within {soft_ms:.0f} ms "
                f"(need {soft_pass_ratio * 100:.2f}%, {late_slots} late slot(s))",
            )
        if float(worst_win["within_soft_ratio"]) + 1e-12 < window_pass_ratio:  # type: ignore[arg-type]
            add_late(
                "marks-window-over-soft-limit",
                f"{path}: worst {window_seconds:.0f}s window (+{worst_win['start_s']}s..+{worst_win['end_s']}s) "
                f"had {float(worst_win['within_soft_ratio']) * 100:.2f}% within {soft_ms:.0f} ms "  # type: ignore[arg-type]
                f"({worst_win['late_slots']}/{worst_win['total_slots']} late, need {window_pass_ratio * 100:.2f}%)",
            )

    result["unknown_reasons"] = unknown
    result["late_reasons"] = late
    if unknown:
        result["status"] = "unknown"
    elif late:
        result["status"] = "late"
    else:
        result["status"] = "in-time"
    return result


def judge_kernel(path: Path, *, no_guard: bool = False, gap_ns: int = MIN_OBSERVER_GAP_NS) -> dict[str, object]:
    """Parse and validate kernel.jsonl recorded by observe.py."""
    unknown: list[dict[str, str]] = []
    outside_stopped: list[dict[str, object]] = []
    yards: dict[str, dict[str, object]] = {}
    slice_summary: dict[str, object] = {
        "seen": False,
        "peak_memory_current": 0,
        "oom_delta": 0,
        "oom_kill_delta": 0,
        "oom_group_kill_delta": 0,
    }
    host_summary: dict[str, object] = {
        "mem_total_kib": None,
        "mem_available_min_kib": None,
        "peak_mem_pressure_some_avg10": 0.0,
        "peak_mem_pressure_full_avg10": 0.0,
        "peak_cpu_pressure_some_avg10": 0.0,
        "peak_io_pressure_some_avg10": 0.0,
        "mem_pressure_full_us_delta": 0,
        "io_pressure_full_us_delta": 0,
        "workingset_refault_file_delta": None,
        "pgmajfault_delta": None,
        "oomd_seen_alive": None,
    }
    timeline: list[dict[str, int | None]] = []

    def fail_unknown(code: str, detail: str) -> dict[str, object]:
        unknown.append({"code": code, "detail": detail})
        return {
            "path": str(path),
            "ok": False,
            "unknown_reasons": unknown,
            "start_mono_ns": None,
            "end_mono_ns": None,
            "start_wall_ns": None,
            "end_wall_ns": None,
            "interval_ms": None,
            "sample_count": 0,
            "max_concurrent_yards": 0,
            "concurrent_intervals": [],
            "host": host_summary,
            "slice": slice_summary,
            "yards": yards,
            "outside_stopped": outside_stopped,
            "timeline": timeline,
        }

    try:
        raw = path.read_bytes()
    except OSError as exc:
        return fail_unknown("kernel-missing", f"cannot read {path}: {exc}")
    if not raw:
        return fail_unknown("kernel-truncated", f"{path} is empty")
    if not raw.endswith(b"\n"):
        return fail_unknown("kernel-truncated", f"{path} is cut off (missing trailing newline)")

    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        return fail_unknown("kernel-corrupt", f"{path} is not valid UTF-8: {exc}")

    records: list[dict[str, object]] = []
    for lineno, text in enumerate(lines, 1):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            return fail_unknown("kernel-corrupt", f"{path}:{lineno}: invalid JSON: {exc}")
        if not isinstance(obj, dict):
            return fail_unknown("kernel-corrupt", f"{path}:{lineno}: expected JSON object")
        records.append(obj)

    if len(records) < 3 or records[0].get("type") != "start":
        return fail_unknown("kernel-truncated", f"{path}: missing start record or samples")
    if records[-1].get("type") != "end":
        return fail_unknown("kernel-truncated", f"{path}: missing end record (file cut off)")

    start_rec, end_rec = records[0], records[-1]
    samples = records[1:-1]
    expected_samples = end_rec.get("sample_count")
    if not isinstance(expected_samples, int) or expected_samples != len(samples):
        return fail_unknown(
            "kernel-count-mismatch",
            f"{path}: parsed {len(samples)} samples but end record claims {expected_samples!r}",
        )
    if len(samples) < 1:
        return fail_unknown("kernel-too-few", f"{path}: zero kernel samples")

    start_mono = start_rec.get("mono_ns")
    start_boot = start_rec.get("boot_ns")
    start_wall = start_rec.get("wall_ns")
    interval_ms = start_rec.get("interval_ms")
    end_mono = end_rec.get("mono_ns")
    end_boot = end_rec.get("boot_ns")
    end_wall = end_rec.get("wall_ns")
    if not all(isinstance(v, int) for v in (start_mono, start_boot, start_wall, end_mono, end_boot, end_wall)):
        return fail_unknown("kernel-corrupt", f"{path}: missing integer timestamps in start/end")
    if not isinstance(interval_ms, int) or interval_ms <= 0:
        return fail_unknown("kernel-corrupt", f"{path}: missing or invalid interval_ms in start record")
    if interval_ms > MAX_OBSERVER_INTERVAL_MS:
        return fail_unknown(
            "kernel-interval-too-large",
            f"{path}: observer interval_ms={interval_ms} exceeds maximum {MAX_OBSERVER_INTERVAL_MS} ms",
        )

    assert isinstance(start_mono, int) and isinstance(start_boot, int) and isinstance(start_wall, int)
    assert isinstance(end_mono, int) and isinstance(end_boot, int) and isinstance(end_wall, int)
    max_gap_ns = max(gap_ns, 4 * interval_ms * 1_000_000)

    prev_m, prev_b, prev_w = start_mono, start_boot, start_wall
    slice_first_events: dict[str, int] | None = None
    slice_last_events: dict[str, int] = {}
    watched_prev: dict[str, bool] = {}
    watched_last_state: dict[str, object] = {}
    watched_stopped_names: set[str] = set()
    active_yards_prev: set[str] = set()
    max_concurrent_yards = 0
    concurrent_intervals: list[tuple[int, int]] = []
    # Track consecutive missing looks per memory number: (section, key) -> (first_idx, first_mono_ns, streak).
    missing_streak: dict[tuple[str, str | None], tuple[int, int, int]] = {}
    missing_failed: dict[tuple[str, str | None], tuple[int, int, int]] = {}
    section_keys: dict[str, tuple[str, ...] | None] = {}

    def record_metric(section: str, key: str | None, present: bool, idx_now: int, mono_now: int) -> None:
        token = (section, key)
        if present:
            missing_streak.pop(token, None)
            return
        cur = missing_streak.get(token)
        if cur is None:
            first_idx, first_mono, streak = idx_now, mono_now, 1
        else:
            first_idx, first_mono, streak = cur[0], cur[1], cur[2] + 1
        missing_streak[token] = (first_idx, first_mono, streak)
        if streak > MAX_MISSING_MEMORY_LOOKS:
            prev_fail = missing_failed.get(token)
            if prev_fail is None or prev_fail[0] == first_idx:
                missing_failed[token] = (first_idx, first_mono, streak)

    def check_scalar(section: str, ok: bool, idx_now: int, mono_now: int) -> None:
        section_keys.setdefault(section, None)
        record_metric(section, None, ok, idx_now, mono_now)

    def check_int_map(
        section: str, mapping: object, keys: tuple[str, ...], idx_now: int, mono_now: int
    ) -> None:
        section_keys.setdefault(section, keys)
        d = mapping if isinstance(mapping, dict) else None
        for k in keys:
            record_metric(section, k, d is not None and _is_int(d.get(k)), idx_now, mono_now)

    def check_pressure_map(
        section: str, mapping: object, keys: tuple[str, ...], idx_now: int, mono_now: int
    ) -> None:
        section_keys.setdefault(section, keys)
        d = mapping if isinstance(mapping, dict) else None
        for k in keys:
            val = d.get(k) if d is not None else None
            ok = _is_int(val) if k.endswith("_us") else _is_num(val)
            record_metric(section, k, ok, idx_now, mono_now)

    def clear_prefix(prefix: str) -> None:
        for token in [t for t in missing_streak if t[0] == prefix or t[0].startswith(f"{prefix}.")]:
            missing_streak.pop(token, None)

    for idx, sample in enumerate(samples):
        if sample.get("type") != "sample" or sample.get("seq") != idx:
            return fail_unknown("kernel-gap", f"{path}: expected sample seq {idx}, got {sample.get('seq')!r}")
        m, b, w = sample.get("mono_ns"), sample.get("boot_ns"), sample.get("wall_ns")
        if not (isinstance(m, int) and isinstance(b, int) and isinstance(w, int)):
            return fail_unknown("kernel-corrupt", f"{path}: sample {idx} missing timestamps")
        clk_err = _check_clock_step(prev_m, prev_b, prev_w, m, b, w, f"{path}:sample-{idx}")
        if clk_err:
            return fail_unknown(*clk_err)
        step_dt_ns = m - prev_m
        if step_dt_ns > max_gap_ns:
            return fail_unknown(
                "kernel-stalled",
                f"{path}: observer gap of {step_dt_ns / 1e9:.2f}s before sample {idx} "
                f"(limit {max_gap_ns / 1e9:.2f}s)",
            )
        prev_m, prev_b, prev_w = m, b, w

        meminfo = sample.get("meminfo_kib")
        check_int_map("host.meminfo_kib", meminfo, REQUIRED_MEMINFO_KEYS, idx, m)
        if isinstance(meminfo, dict):
            mt = meminfo.get("MemTotal")
            ma = meminfo.get("MemAvailable")
            if isinstance(mt, int):
                host_summary["mem_total_kib"] = mt
            if isinstance(ma, int):
                cur_min = host_summary["mem_available_min_kib"]
                if cur_min is None or ma < cur_min:
                    host_summary["mem_available_min_kib"] = ma

        mem_full_us: int | None = None
        io_full_us: int | None = None
        pressure = sample.get("pressure")
        for pkind, pfields in REQUIRED_PRESSURE_FIELDS.items():
            pobj_chk = pressure.get(pkind) if isinstance(pressure, dict) else None
            check_pressure_map(f"host.pressure.{pkind}", pobj_chk, pfields, idx, m)
        if isinstance(pressure, dict):
            for pkind, dst_some, dst_full in (
                ("memory", "peak_mem_pressure_some_avg10", "peak_mem_pressure_full_avg10"),
                ("cpu", "peak_cpu_pressure_some_avg10", None),
                ("io", "peak_io_pressure_some_avg10", None),
            ):
                pobj = pressure.get(pkind)
                if isinstance(pobj, dict):
                    sv = pobj.get("some_avg10")
                    if isinstance(sv, (int, float)) and sv > host_summary[dst_some]:  # type: ignore[operator]
                        host_summary[dst_some] = float(sv)
                    if dst_full:
                        fv = pobj.get("full_avg10")
                        if isinstance(fv, (int, float)) and fv > host_summary[dst_full]:  # type: ignore[operator]
                            host_summary[dst_full] = float(fv)
                    ft = pobj.get("full_total_us")
                    if isinstance(ft, int):
                        if pkind == "memory":
                            mem_full_us = ft
                        elif pkind == "io":
                            io_full_us = ft

        vmstat = sample.get("vmstat")
        check_int_map("host.vmstat", vmstat, REQUIRED_VMSTAT_KEYS, idx, m)
        refault_file = vmstat.get("workingset_refault_file") if isinstance(vmstat, dict) else None
        pgmajfault = vmstat.get("pgmajfault") if isinstance(vmstat, dict) else None
        timeline.append(
            {
                "mono_ns": m,
                "mem_full_us": mem_full_us,
                "io_full_us": io_full_us,
                "workingset_refault_file": refault_file if isinstance(refault_file, int) else None,
                "pgmajfault": pgmajfault if isinstance(pgmajfault, int) else None,
            }
        )

        sample_yards = sample.get("yards")
        check_scalar("yards", isinstance(sample_yards, dict), idx, m)
        valid_yards_in_sample: list[tuple[str, dict[str, object]]] = []
        if isinstance(sample_yards, dict):
            for unit, info in sample_yards.items():
                if isinstance(info, dict) and YARD_UNIT_RE.fullmatch(unit):
                    valid_yards_in_sample.append((unit, info))

        sl = sample.get("slice")
        if not isinstance(sl, dict) or not isinstance(sl.get("present"), bool):
            check_scalar("slice", False, idx, m)
        else:
            check_scalar("slice", True, idx, m)
            if sl.get("present") or valid_yards_in_sample:
                check_scalar("slice.memory_current", _is_int(sl.get("memory_current")), idx, m)
                check_int_map("slice.memory_stat", sl.get("memory_stat"), REQUIRED_MEM_STAT_KEYS, idx, m)
                check_int_map("slice.memory_events", sl.get("memory_events"), REQUIRED_MEM_EVENT_KEYS, idx, m)
                check_pressure_map(
                    "slice.memory_pressure", sl.get("memory_pressure"), REQUIRED_SLICE_PRESSURE_FIELDS, idx, m
                )
            else:
                clear_prefix("slice")
        if isinstance(sl, dict) and sl.get("present"):
            slice_summary["seen"] = True
            mc = sl.get("memory_current")
            if isinstance(mc, int) and mc > slice_summary["peak_memory_current"]:  # type: ignore[operator]
                slice_summary["peak_memory_current"] = mc
            ev = sl.get("memory_events")
            if isinstance(ev, dict):
                clean_ev = {k: int(v) for k, v in ev.items() if isinstance(v, int)}
                if slice_first_events is None:
                    slice_first_events = dict(clean_ev)
                slice_last_events = dict(clean_ev)

        active_now: set[str] = set()
        seen_yard_units: set[str] = set()
        if isinstance(sample_yards, dict):
            for unit, info in valid_yards_in_sample:
                seen_yard_units.add(unit)
                y_prefix = f"yard[{unit}]"
                check_scalar(f"{y_prefix}.memory_current", _is_int(info.get("memory_current")), idx, m)
                check_int_map(f"{y_prefix}.memory_stat", info.get("memory_stat"), REQUIRED_MEM_STAT_KEYS, idx, m)
                check_int_map(f"{y_prefix}.memory_events", info.get("memory_events"), REQUIRED_MEM_EVENT_KEYS, idx, m)
                check_int_map(
                    f"{y_prefix}.memory_events_local",
                    info.get("memory_events_local"),
                    REQUIRED_MEM_EVENT_KEYS,
                    idx,
                    m,
                )
                rec = yards.get(unit)
                if rec is None:
                    rec = {
                        "unit": unit,
                        "first_seen_mono_ns": m,
                        "last_seen_mono_ns": m,
                        "disappeared_at_mono_ns": None,
                        "peak_memory_current": 0,
                        "oom_local": 0,
                        "oom_kill_local": 0,
                        "oom_total": 0,
                        "oom_kill_total": 0,
                        "oom_group_kill": 0,
                        "pids_events_max": 0,
                        "still_populated_at_end": False,
                    }
                    yards[unit] = rec
                rec["last_seen_mono_ns"] = m
                mc = info.get("memory_current")
                if isinstance(mc, int) and mc > rec["peak_memory_current"]:  # type: ignore[operator]
                    rec["peak_memory_current"] = mc
                ev = info.get("memory_events") or {}
                ev_loc = info.get("memory_events_local") or {}
                main_ev = info.get("main_memory_events") or {}
                if isinstance(ev, dict):
                    rec["oom_total"] = max(int(rec["oom_total"]), int(ev.get("oom", 0)))  # type: ignore[arg-type]
                    rec["oom_kill_total"] = max(int(rec["oom_kill_total"]), int(ev.get("oom_kill", 0)))  # type: ignore[arg-type]
                    rec["oom_group_kill"] = max(int(rec["oom_group_kill"]), int(ev.get("oom_group_kill", 0)))  # type: ignore[arg-type]
                if isinstance(ev_loc, dict):
                    rec["oom_local"] = max(int(rec["oom_local"]), int(ev_loc.get("oom", 0)))  # type: ignore[arg-type]
                    rec["oom_kill_local"] = max(int(rec["oom_kill_local"]), int(ev_loc.get("oom_kill", 0)))  # type: ignore[arg-type]
                if isinstance(main_ev, dict):
                    rec["oom_group_kill"] = max(int(rec["oom_group_kill"]), int(main_ev.get("oom_group_kill", 0)))  # type: ignore[arg-type]
                pm = info.get("pids_events_max")
                if isinstance(pm, int):
                    rec["pids_events_max"] = max(int(rec["pids_events_max"]), pm)  # type: ignore[arg-type]
                pop = info.get("populated")
                main_pop = info.get("main_populated")
                # A yard whose main subgroup is empty (cleanup still running) is no longer alive.
                alive_now = pop == 1 and (main_pop is None or main_pop == 1)
                if alive_now:
                    active_now.add(unit)
                elif unit in active_yards_prev and rec["disappeared_at_mono_ns"] is None:
                    rec["disappeared_at_mono_ns"] = m

        if len(active_now) > max_concurrent_yards:
            max_concurrent_yards = len(active_now)
        concurrent_intervals.append((step_dt_ns, len(active_now)))
        for unit in active_yards_prev - active_now:
            rec = yards[unit]
            if rec["disappeared_at_mono_ns"] is None:
                rec["disappeared_at_mono_ns"] = m
        active_yards_prev = active_now
        for vanished_unit in set(yards.keys()) - seen_yard_units:
            clear_prefix(f"yard[{vanished_unit}]")

        watched = sample.get("watched_outside")
        if isinstance(watched, dict):
            seen_in_sample: set[str] = set()
            for name, winfo in watched.items():
                if not isinstance(winfo, dict):
                    continue
                if name == "systemd-oomd" and no_guard:
                    continue
                seen_in_sample.add(name)
                alive_val = winfo.get("alive")
                watched_last_state[name] = alive_val
                if name == "systemd-oomd":
                    if alive_val is True and host_summary["oomd_seen_alive"] is None:
                        host_summary["oomd_seen_alive"] = True
                    elif alive_val is False:
                        host_summary["oomd_seen_alive"] = False
                if idx == 0 and alive_val is not True:
                    unknown.append(
                        {
                            "code": "watched-dead-at-start",
                            "detail": f"watched outside {winfo.get('kind', 'entry')} {name!r} was not alive in the first sample",
                        }
                    )
                if name in watched_prev and watched_prev[name] and alive_val is False and name not in watched_stopped_names:
                    watched_stopped_names.add(name)
                    outside_stopped.append(
                        {
                            "source": "outside-watched-stopped",
                            "name": name,
                            "mono_ns": m,
                            "detail": f"watched outside {winfo.get('kind', 'process')} {name!r} stopped during run",
                        }
                    )
                if isinstance(alive_val, bool):
                    watched_prev[name] = alive_val
            for missing_name in set(watched_last_state.keys()) - seen_in_sample:
                watched_last_state[missing_name] = None

    clk_err = _check_clock_step(prev_m, prev_b, prev_w, end_mono, end_boot, end_wall, f"{path}:last->end")
    if clk_err:
        return fail_unknown(*clk_err)
    tail_dt_ns = end_mono - prev_m
    if tail_dt_ns > max_gap_ns:
        return fail_unknown(
            "kernel-stalled",
            f"{path}: observer gap of {tail_dt_ns / 1e9:.2f}s before end "
            f"(limit {max_gap_ns / 1e9:.2f}s)",
        )
    concurrent_intervals.append((tail_dt_ns, len(active_yards_prev)))

    for name, last_val in sorted(watched_last_state.items()):
        if not isinstance(last_val, bool):
            unknown.append(
                {
                    "code": "watched-state-unknown",
                    "detail": f"last state of watched outside entry {name!r} was unknown",
                }
            )

    for section in sorted(section_keys):
        keys = section_keys[section]
        if keys is None:
            info_m = missing_failed.get((section, None))
            if info_m is not None:
                f_idx, f_mono, streak = info_m
                unknown.append(
                    {
                        "code": "kernel-memory-missing",
                        "detail": f"{section} missing for {streak} consecutive looks "
                        f"(limit {MAX_MISSING_MEMORY_LOOKS}), from sample {f_idx} (+{(f_mono - start_mono) / 1e9:.2f}s)",
                    }
                )
            continue
        failed_here = [(k, missing_failed[(section, k)]) for k in keys if (section, k) in missing_failed]
        if not failed_here:
            continue
        unique_spans = {span for _, span in failed_here}
        if len(failed_here) == len(keys) and len(unique_spans) == 1:
            f_idx, f_mono, streak = failed_here[0][1]
            unknown.append(
                {
                    "code": "kernel-memory-missing",
                    "detail": f"{section} missing for {streak} consecutive looks "
                    f"(limit {MAX_MISSING_MEMORY_LOOKS}), from sample {f_idx} (+{(f_mono - start_mono) / 1e9:.2f}s)",
                }
            )
        else:
            for k, (f_idx, f_mono, streak) in failed_here:
                unknown.append(
                    {
                        "code": "kernel-memory-missing",
                        "detail": f"{section}.{k} missing for {streak} consecutive looks "
                        f"(limit {MAX_MISSING_MEMORY_LOOKS}), from sample {f_idx} (+{(f_mono - start_mono) / 1e9:.2f}s)",
                    }
                )

    for unit in active_yards_prev:
        yards[unit]["still_populated_at_end"] = True

    if slice_first_events is not None:
        slice_summary["oom_delta"] = max(0, slice_last_events.get("oom", 0) - slice_first_events.get("oom", 0))
        slice_summary["oom_kill_delta"] = max(
            0, slice_last_events.get("oom_kill", 0) - slice_first_events.get("oom_kill", 0)
        )
        slice_summary["oom_group_kill_delta"] = max(
            0, slice_last_events.get("oom_group_kill", 0) - slice_first_events.get("oom_group_kill", 0)
        )

    if timeline:
        def _delta(key: str) -> int | None:
            vals = [row[key] for row in timeline if isinstance(row.get(key), int)]
            return max(0, int(vals[-1]) - int(vals[0])) if len(vals) >= 2 else (0 if len(vals) == 1 else None)

        mf = _delta("mem_full_us")
        if mf is not None:
            host_summary["mem_pressure_full_us_delta"] = mf
        iof = _delta("io_full_us")
        if iof is not None:
            host_summary["io_pressure_full_us_delta"] = iof
        host_summary["workingset_refault_file_delta"] = _delta("workingset_refault_file")
        host_summary["pgmajfault_delta"] = _delta("pgmajfault")

    return {
        "path": str(path),
        "ok": True,
        "unknown_reasons": unknown,
        "start_mono_ns": start_mono,
        "end_mono_ns": end_mono,
        "start_wall_ns": start_wall,
        "end_wall_ns": end_wall,
        "interval_ms": interval_ms,
        "sample_count": len(samples),
        "max_concurrent_yards": max_concurrent_yards,
        "concurrent_intervals": concurrent_intervals,
        "host": host_summary,
        "slice": slice_summary,
        "yards": yards,
        "outside_stopped": outside_stopped,
        "timeline": timeline,
    }


def _entry_mono_ns(entry: dict[str, object]) -> int | None:
    raw = entry.get("__MONOTONIC_TIMESTAMP")
    if isinstance(raw, (int, str)):
        try:
            return int(raw) * 1000
        except ValueError:
            return None
    return None


def _entry_message(entry: dict[str, object]) -> str:
    msg = entry.get("MESSAGE")
    if isinstance(msg, str):
        return msg
    if isinstance(msg, list):
        try:
            return bytes(msg).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return ""
    return ""


def _entry_unit(entry: dict[str, object], msg: str) -> str | None:
    for field in ("UNIT", "USER_UNIT", "_SYSTEMD_USER_UNIT", "_SYSTEMD_UNIT"):
        val = entry.get(field)
        if isinstance(val, str) and val:
            return val
    m = YARD_UNIT_RE.search(msg)
    return m.group(1) if m else None


def _yard_parent_notice(entry: dict[str, object], unit: str | None, msg: str, now: int | None,
                        victims: list[tuple[int | None, str | None]]) -> bool:
    """systemd can repeat a child's OOM notice for its ancestors. A unit failure is a different event."""
    if (now is None or entry.get("SYSLOG_IDENTIFIER") != "systemd" or entry.get("UNIT_RESULT")
            or msg != f"{unit}: A process of this unit has been killed by the OOM killer."):
        return False
    # Only the kernel's named victim counts. Keep an unpaired or ambiguous notice in the verdict.
    recent = {path for when, path in victims if when is not None and 0 <= now - when <= 250_000_000}
    if len(recent) != 1 or not (path := recent.pop()):
        return False
    yard = YARD_CGROUP_RE.search(path)
    if not yard or path[yard.end():yard.end() + 1] not in ("", "/"):
        return False
    user = re.fullmatch(r"/user\.slice/user-(\d+)\.slice/(user@\1\.service)", path[:yard.start()])
    if not user:
        return False
    if unit == user[2]:
        return entry.get("UNIT") == unit
    return unit == "sandyard.slice" and entry.get("USER_UNIT") == unit and entry.get("_UID") == user[1]


def judge_journal(path: Path) -> dict[str, object]:
    """Parse and validate journal.jsonl for yard terminations and outside stops."""
    unknown: list[dict[str, str]] = []
    yard_events: dict[str, list[dict[str, object]]] = {}
    outside_stopped: list[dict[str, object]] = []

    def fail_unknown(code: str, detail: str) -> dict[str, object]:
        unknown.append({"code": code, "detail": detail})
        return {
            "path": str(path),
            "ok": False,
            "unknown_reasons": unknown,
            "entry_count": 0,
            "since_wall_ns": None,
            "until_wall_ns": None,
            "yard_events": yard_events,
            "outside_stopped": outside_stopped,
        }

    try:
        raw = path.read_bytes()
    except OSError as exc:
        return fail_unknown("journal-missing", f"cannot read {path}: {exc}")
    if not raw:
        return fail_unknown("journal-empty", f"{path} is empty")
    if not raw.endswith(b"\n"):
        return fail_unknown("journal-truncated", f"{path} is cut off (missing trailing newline)")

    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        return fail_unknown("journal-corrupt", f"{path} is not valid UTF-8: {exc}")

    parsed: list[dict[str, object]] = []
    for lineno, text in enumerate(lines, 1):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            return fail_unknown("journal-corrupt", f"{path}:{lineno}: invalid JSON: {exc}")
        if not isinstance(obj, dict):
            return fail_unknown("journal-corrupt", f"{path}:{lineno}: expected JSON object")
        parsed.append(obj)

    if len(parsed) < 2 or parsed[0].get("_meta") != "start":
        return fail_unknown("journal-truncated", f"{path}: missing _meta start envelope")
    if parsed[-1].get("_meta") != "end":
        return fail_unknown("journal-truncated", f"{path}: missing _meta end envelope (file cut off)")

    meta_start, meta_end = parsed[0], parsed[-1]
    entries = parsed[1:-1]
    if meta_start.get("system_readable") is not True:
        return fail_unknown(
            "journal-system-unreadable",
            f"{path}: system/kernel journal was not readable ({meta_start.get('system_error') or 'no permission'})",
        )
    if meta_end.get("exit_code") != 0:
        return fail_unknown(
            "journal-incomplete",
            f"{path}: journalctl failed with exit_code={meta_end.get('exit_code')!r}",
        )
    if meta_end.get("entry_count") != len(entries):
        return fail_unknown(
            "journal-count-mismatch",
            f"{path}: parsed {len(entries)} entries but footer claims {meta_end.get('entry_count')!r}",
        )

    # Track recent kernel oom-kill memcg so the immediately following "Killed process" line correlates.
    last_oom_memcg: tuple[int | None, str] | None = None
    # Which processes that line covers: the one it names, or all after the kernel said that it ends the whole group.
    last_oom_pid: int | None = None
    victims: list[tuple[int | None, str | None]] = []

    def add_yard_event(unit: str, kind: str, mono_ns: int | None, detail: str) -> None:
        yard_events.setdefault(unit, []).append({"kind": kind, "mono_ns": mono_ns, "detail": detail})

    for entry in entries:
        msg = _entry_message(entry)
        mono_ns = _entry_mono_ns(entry)
        transport = str(entry.get("_TRANSPORT", ""))
        ident = str(entry.get("SYSLOG_IDENTIFIER", ""))
        sys_unit = str(entry.get("_SYSTEMD_UNIT", ""))
        unit_result = str(entry.get("UNIT_RESULT", ""))

        # 1. systemd-oomd kills
        if ident == "systemd-oomd" or sys_unit == "systemd-oomd.service":
            m_oomd = OOMD_KILLED_RE.search(msg)
            if m_oomd:
                cg_path = m_oomd.group(1)
                m_yard = YARD_CGROUP_RE.search(cg_path)
                if m_yard:
                    add_yard_event(m_yard.group(1), "oom-guard", mono_ns, msg)
                else:
                    outside_stopped.append(
                        {
                            "source": "outside-oomd-kill",
                            "cgroup": cg_path,
                            "mono_ns": mono_ns,
                            "detail": msg,
                        }
                    )
                continue

        # 2. Linux kernel OOM killer
        if transport == "kernel" or ident == "kernel":
            m_ev = KERNEL_OOM_EVENT_RE.search(msg)
            if m_ev:
                cg_path = m_ev.group(1)
                victims.append((mono_ns, cg_path))
                last_oom_memcg = (mono_ns, cg_path)
                named = KERNEL_OOM_TASK_RE.search(msg)
                last_oom_pid = int(named.group(2)) if named else -1
                m_yard = YARD_CGROUP_RE.search(cg_path)
                if m_yard:
                    add_yard_event(m_yard.group(1), "oom-kernel", mono_ns, msg)
                else:
                    m_task = KERNEL_OOM_TASK_RE.search(msg)
                    outside_stopped.append(
                        {
                            "source": "outside-kernel-oom",
                            "cgroup": cg_path,
                            "task": m_task.group(1) if m_task else None,
                            "pid": int(m_task.group(2)) if m_task else None,
                            "mono_ns": mono_ns,
                            "detail": msg,
                        }
                    )
                continue

            if (m_group := KERNEL_OOM_GROUP_RE.search(msg)) and YARD_CGROUP_RE.search(m_group.group(1)):
                last_oom_memcg, last_oom_pid = (mono_ns, m_group.group(1)), None
                continue

            m_kill = KERNEL_OOM_KILLED_RE.search(msg)
            if m_kill:
                pid, comm = int(m_kill.group(1)), m_kill.group(2)
                # Correlate with recent oom-kill: line within 2 seconds if available.
                cg_path = None
                if last_oom_memcg is not None:
                    prev_t, prev_cg = last_oom_memcg
                    if prev_t is None or mono_ns is None or abs(mono_ns - prev_t) <= 2_000_000_000:
                        cg_path = prev_cg
                if cg_path and YARD_CGROUP_RE.search(cg_path) and last_oom_pid not in (None, pid):
                    # Another process than the one of the yard, and nobody said that it belongs to the yard.
                    cg_path = None
                if cg_path and YARD_CGROUP_RE.search(cg_path):
                    # Already attributed to that yard via oom-kill: line.
                    continue
                if cg_path is None:
                    # Standalone "Out of memory: Killed process ..." with no yard cgroup -> outside kill.
                    victims.append((mono_ns, None))
                    outside_stopped.append(
                        {
                            "source": "outside-kernel-oom",
                            "cgroup": None,
                            "task": comm,
                            "pid": pid,
                            "mono_ns": mono_ns,
                            "detail": msg,
                        }
                    )
                continue

        # 3. systemd unit lifecycle (yards and outside units)
        unit = _entry_unit(entry, msg)
        is_yard = bool(unit and YARD_UNIT_RE.fullmatch(unit))

        if is_yard:
            assert unit is not None
            if unit_result == "oom-kill" or "Failed with result 'oom-kill'" in msg or "killed by the OOM killer" in msg:
                add_yard_event(unit, "oom-unit", mono_ns, msg)
            elif unit_result == "signal" or "Failed with result 'signal'" in msg:
                add_yard_event(unit, "killed-signal", mono_ns, msg)
            else:
                m_exit = EXIT_CODE_RE.search(msg)
                if m_exit:
                    code_kind, status_text = m_exit.group(1), m_exit.group(2)
                    if code_kind == "killed":
                        add_yard_event(unit, "killed-signal", mono_ns, msg)
                    elif code_kind == "exited":
                        if status_text.startswith("0/"):
                            add_yard_event(unit, "exited-clean", mono_ns, msg)
                        else:
                            add_yard_event(unit, "exited-nonzero", mono_ns, msg)
                elif msg.startswith(f"Stopping {unit}") or msg.startswith(f"Stopped {unit}"):
                    add_yard_event(unit, "stopped-by-hand", mono_ns, msg)
                elif msg.startswith(f"Started {unit}") or msg.startswith(f"Starting {unit}"):
                    add_yard_event(unit, "started", mono_ns, msg)
                elif "Deactivated successfully" in msg or "Succeeded." in msg:
                    add_yard_event(unit, "deactivated", mono_ns, msg)
        else:
            if unit_result == "oom-kill" or "Failed with result 'oom-kill'" in msg or "killed by the OOM killer" in msg:
                if _yard_parent_notice(entry, unit, msg, mono_ns, victims):
                    continue
                outside_stopped.append(
                    {
                        "source": "outside-unit-oom",
                        "unit": unit,
                        "mono_ns": mono_ns,
                        "detail": msg,
                    }
                )

    return {
        "path": str(path),
        "ok": True,
        "unknown_reasons": unknown,
        "entry_count": len(entries),
        "since_wall_ns": meta_start.get("since_wall_ns"),
        "until_wall_ns": meta_start.get("until_wall_ns"),
        "yard_events": yard_events,
        "outside_stopped": outside_stopped,
    }


def _classify_yard_end(
    unit: str,
    kinfo: dict[str, object] | None,
    jevents: list[dict[str, object]],
    slice_oom_delta: int,
    run_start_mono_ns: int | None,
) -> dict[str, object] | None:
    """Return an ended-yard record if this yard ended during the run, else None."""
    disappeared_ns = kinfo.get("disappeared_at_mono_ns") if kinfo else None
    still_alive = bool(kinfo and kinfo.get("still_populated_at_end"))
    kinds = {str(e["kind"]) for e in jevents}

    # Any yard seen in kernel or journal that is not populated (service + main) in the last sample ended.
    ended = (not still_alive) or (disappeared_ns is not None) or bool(
        kinds & {"oom-guard", "oom-kernel", "oom-unit", "killed-signal", "stopped-by-hand", "exited-nonzero", "exited-clean"}
    )
    if not ended:
        return None

    # Determine end timestamp (prefer earliest terminal journal event, fallback to kernel disappearance).
    terminal_times = [
        int(e["mono_ns"])
        for e in jevents
        if isinstance(e.get("mono_ns"), int)
        and e.get("kind") in ("oom-guard", "oom-kernel", "oom-unit", "killed-signal", "stopped-by-hand", "exited-nonzero", "exited-clean")
    ]
    ended_mono_ns: int | None = min(terminal_times) if terminal_times else (
        int(disappeared_ns) if isinstance(disappeared_ns, int) else None
    )

    oom_local = int(kinfo.get("oom_local", 0) or 0) + int(kinfo.get("oom_kill_local", 0) or 0) if kinfo else 0
    oom_group = int(kinfo.get("oom_group_kill", 0) or 0) + int(kinfo.get("oom_kill_total", 0) or 0) if kinfo else 0

    if "oom-guard" in kinds:
        cause = "oom-guard"
    elif oom_local > 0:
        cause = "oom-own"
    elif oom_group > 0 and slice_oom_delta > 0:
        cause = "oom-shared"
    elif oom_group > 0 or "oom-kernel" in kinds or "oom-unit" in kinds:
        cause = "oom-kernel"
    elif "stopped-by-hand" in kinds:
        cause = "stopped-by-hand"
    elif "killed-signal" in kinds:
        cause = "killed-signal"
    elif "exited-nonzero" in kinds:
        cause = "exited-nonzero"
    elif "exited-clean" in kinds:
        cause = "exited-clean"
    else:
        cause = "vanished"

    offset_s = (
        round((ended_mono_ns - run_start_mono_ns) / 1e9, 3)
        if ended_mono_ns is not None and run_start_mono_ns is not None
        else None
    )
    return {
        "unit": unit,
        "ended_at_mono_ns": ended_mono_ns,
        "ended_at_s": offset_s,
        "cause": cause,
        "peak_memory_current": kinfo.get("peak_memory_current") if kinfo else None,
        "events": jevents,
    }


def _window_kernel_deltas(
    timeline: list[dict[str, int | None]],
    t0_ns: int,
    t1_ns: int,
) -> dict[str, int | None] | None:
    """Compute PSI full and vmstat deltas over the kernel samples spanning [t0_ns, t1_ns]."""
    if not timeline:
        return None
    before = [row for row in timeline if isinstance(row["mono_ns"], int) and row["mono_ns"] <= t0_ns]
    in_win = [row for row in timeline if isinstance(row["mono_ns"], int) and t0_ns <= row["mono_ns"] <= t1_ns]
    after = [row for row in timeline if isinstance(row["mono_ns"], int) and row["mono_ns"] >= t1_ns]
    start_row = before[-1] if before else (in_win[0] if in_win else None)
    end_row = in_win[-1] if in_win else (after[0] if after else None)
    if start_row is None or end_row is None:
        return None
    out: dict[str, int | None] = {}
    for key in ("mem_full_us", "io_full_us", "workingset_refault_file", "pgmajfault"):
        a, b = start_row.get(key), end_row.get(key)
        out[key] = max(0, b - a) if (isinstance(a, int) and isinstance(b, int)) else None
    return out


def judge_run(
    *,
    marks_no_fsync: Path | None,
    marks_fsync: Path | None,
    kernel_path: Path | None,
    journal_path: Path | None,
    expect_seconds: float,
    expect_yards: int,
    expect_yards_seconds: float | None = None,
    marks_canary: Path | None = None,
    decide: str = "both",
    soft_ms: float = DEFAULT_SOFT_MS,
    hard_ms: float = DEFAULT_HARD_MS,
    soft_pass_ratio: float = DEFAULT_SOFT_PASS_RATIO,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    window_pass_ratio: float = DEFAULT_WINDOW_PASS_RATIO,
    min_marks: int = 2,
    expected_ended: set[str] | None = None,
    no_guard: bool = False,
    allow_no_app_slice: bool = False,
    allow_unlocked_marker: bool = False,
    observer_gap_ns: int = MIN_OBSERVER_GAP_NS,
    align_ns: int = WINDOW_ALIGN_TOLERANCE_NS,
) -> dict[str, object]:
    """Judge a complete ten-yards evidence set. A caller with a watch of its own may allow the observer longer gaps,
    and one with quiet seconds at both ends a later start of the markers."""
    if expect_seconds <= 0:
        raise ValueError(f"expect_seconds must be > 0, got {expect_seconds}")
    if expect_yards < 0:
        raise ValueError(f"expect_yards must be >= 0, got {expect_yards}")
    req_yards_s = (
        0.0
        if expect_yards == 0
        else (max(0.0, expect_seconds - 2.0) if expect_yards_seconds is None else expect_yards_seconds)
    )
    if req_yards_s < 0:
        raise ValueError(f"expect_yards_seconds must be >= 0, got {req_yards_s}")
    unknown_reasons: list[dict[str, str]] = []
    bad_reasons: list[dict[str, str]] = []
    expect_ns = int(round(expect_seconds * 1e9))

    tracks: dict[str, dict[str, object] | None] = {"no_fsync": None, "fsync": None, "canary": None}
    if marks_no_fsync is not None:
        tracks["no_fsync"] = judge_marks(
            marks_no_fsync,
            expected_mode="no-fsync",
            soft_ms=soft_ms,
            hard_ms=hard_ms,
            soft_pass_ratio=soft_pass_ratio,
            window_seconds=window_seconds,
            window_pass_ratio=window_pass_ratio,
            min_marks=min_marks,
            allow_unlocked_marker=allow_unlocked_marker,
        )
    if marks_fsync is not None:
        tracks["fsync"] = judge_marks(
            marks_fsync,
            expected_mode="fsync",
            soft_ms=soft_ms,
            hard_ms=hard_ms,
            soft_pass_ratio=soft_pass_ratio,
            window_seconds=window_seconds,
            window_pass_ratio=window_pass_ratio,
            min_marks=min_marks,
            allow_unlocked_marker=allow_unlocked_marker,
        )
    if marks_canary is not None:
        tracks["canary"] = judge_marks(
            marks_canary,
            expected_mode="canary",
            soft_ms=soft_ms,
            hard_ms=hard_ms,
            soft_pass_ratio=soft_pass_ratio,
            window_seconds=window_seconds,
            window_pass_ratio=window_pass_ratio,
            min_marks=min_marks,
            allow_unlocked_marker=True,
        )

    deciding_keys = ("no_fsync", "fsync") if decide == "both" else ("no_fsync",) if decide == "no-fsync" else ("fsync",)
    for key in deciding_keys:
        tr = tracks[key]
        if tr is None:
            unknown_reasons.append({"code": f"marks-{key}-missing", "detail": f"required {key} marks file not provided"})
        else:
            for u in tr["unknown_reasons"]:  # type: ignore[union-attr]
                unknown_reasons.append(u)
            for b in tr["late_reasons"]:  # type: ignore[union-attr]
                bad_reasons.append(b)

    # Compute combined timing answer over deciding tracks.
    deciding_statuses = [tracks[k]["status"] if tracks[k] is not None else "unknown" for k in deciding_keys]  # type: ignore[index]
    if any(s == "unknown" for s in deciding_statuses):
        timing = "unknown"
    elif any(s == "late" for s in deciding_statuses):
        timing = "late"
    else:
        timing = "in-time"

    kernel_res = judge_kernel(kernel_path, no_guard=no_guard, gap_ns=observer_gap_ns) if kernel_path is not None else None
    if kernel_res is None:
        unknown_reasons.append({"code": "kernel-missing", "detail": "kernel.jsonl not provided"})
    else:
        unknown_reasons.extend(kernel_res["unknown_reasons"])  # type: ignore[arg-type]

    journal_res = judge_journal(journal_path) if journal_path is not None else None
    if journal_res is None:
        unknown_reasons.append({"code": "journal-missing", "detail": "journal.jsonl not provided"})
    else:
        unknown_reasons.extend(journal_res["unknown_reasons"])  # type: ignore[arg-type]

    # Verify required duration and time-window alignment across deciding markers, kernel, and journal.
    deciding_spans: list[tuple[str, int, int]] = []
    for key in deciding_keys:
        tr = tracks[key]
        if tr is None or tr["stats"] is None:
            continue
        st = tr["stats"]
        m_start = int(st["start_mono_ns"])  # type: ignore[index]
        m_end = int(st["end_mono_ns"])  # type: ignore[index]
        m_interval_ns = int(round(float(st["interval_ms"]) * 1e6))  # type: ignore[index]
        m_span = m_end - m_start
        if m_span < expect_ns - m_interval_ns:
            unknown_reasons.append(
                {
                    "code": "marks-too-short",
                    "detail": f"marks[{key}] covered {m_span / 1e9:.2f}s, need at least {expect_seconds:.2f}s",
                }
            )
            timing = "unknown"
        cg = str(st.get("cgroup") or "")  # type: ignore[union-attr]
        if not allow_no_app_slice and "/app.slice/" not in cg:
            unknown_reasons.append(
                {
                    "code": "marker-outside-app-slice",
                    "detail": f"marks[{key}] ran in cgroup {cg!r}, expected under /app.slice/ "
                    "(pass --allow-no-app-slice for runs without a user bus)",
                }
            )
            timing = "unknown"
        deciding_spans.append((key, m_start, m_end))

    if len(deciding_spans) == 2:
        (k0, s0, e0), (k1, s1, e1) = deciding_spans
        if abs(s0 - s1) > align_ns or abs(e0 - e1) > align_ns:
            unknown_reasons.append(
                {
                    "code": "window-mismatch",
                    "detail": f"marks[{k0}] and marks[{k1}] start/end differ by more than {align_ns / 1e9:g}s "
                    f"(start diff {abs(s0 - s1) / 1e9:.2f}s, end diff {abs(e0 - e1) / 1e9:.2f}s)",
                }
            )
            timing = "unknown"

    if kernel_res is not None and kernel_res["ok"]:
        k_start = int(kernel_res["start_mono_ns"])  # type: ignore[arg-type]
        k_end = int(kernel_res["end_mono_ns"])  # type: ignore[arg-type]
        k_interval_ns = int(kernel_res["interval_ms"]) * 1_000_000  # type: ignore[arg-type]
        k_span = k_end - k_start
        if k_span < expect_ns - k_interval_ns:
            unknown_reasons.append(
                {
                    "code": "kernel-too-short",
                    "detail": f"kernel.jsonl covered {k_span / 1e9:.2f}s, need at least {expect_seconds:.2f}s",
                }
            )
        for key, m_start, m_end in deciding_spans:
            if abs(m_start - k_start) > align_ns or abs(m_end - k_end) > align_ns:
                unknown_reasons.append(
                    {
                        "code": "window-mismatch",
                        "detail": f"marks[{key}] and kernel.jsonl windows differ by more than {align_ns / 1e9:g}s "
                        f"(start diff {abs(m_start - k_start) / 1e9:.2f}s, end diff {abs(m_end - k_end) / 1e9:.2f}s)",
                    }
                )
        if journal_res is not None and journal_res["ok"]:
            if (
                journal_res["since_wall_ns"] != kernel_res["start_wall_ns"]
                or journal_res["until_wall_ns"] != kernel_res["end_wall_ns"]
            ):
                unknown_reasons.append(
                    {
                        "code": "journal-window-mismatch",
                        "detail": "journal.jsonl since/until_wall_ns do not match kernel.jsonl start/end_wall_ns",
                    }
                )

    # Combine ended yards from kernel + journal.
    k_yards: dict[str, dict[str, object]] = kernel_res["yards"] if kernel_res else {}  # type: ignore[assignment]
    j_yards: dict[str, list[dict[str, object]]] = journal_res["yard_events"] if journal_res else {}  # type: ignore[assignment]
    slice_oom_delta = int(kernel_res["slice"]["oom_delta"]) if (kernel_res and kernel_res["ok"]) else 0  # type: ignore[index]
    run_start_mono_ns = kernel_res["start_mono_ns"] if kernel_res else None

    all_units = sorted(set(k_yards.keys()) | set(j_yards.keys()))
    ended_yards: list[dict[str, object]] = []
    for unit in all_units:
        rec = _classify_yard_end(unit, k_yards.get(unit), j_yards.get(unit, []), slice_oom_delta, run_start_mono_ns)  # type: ignore[arg-type]
        if rec is not None:
            ended_yards.append(rec)

    expected_set = set(expected_ended or ())
    actual_ended_map = {str(y["unit"]): y for y in ended_yards}
    actual_ended_set = set(actual_ended_map.keys())
    unexpected = sorted(actual_ended_set - expected_set)
    missing_expected = sorted(expected_set - actual_ended_set)
    if unexpected:
        names = ", ".join(f"{u} ({actual_ended_map[u]['cause']})" for u in unexpected)
        bad_reasons.append(
            {
                "code": "unexpected-yard-ended",
                "detail": f"unexpected ended yard(s): {names}",
            }
        )
    if missing_expected:
        bad_reasons.append(
            {
                "code": "expected-yard-not-ended",
                "detail": f"expected ended yard(s) did not end: {', '.join(missing_expected)}",
            }
        )

    max_concurrent = int(kernel_res["max_concurrent_yards"]) if (kernel_res and kernel_res["ok"]) else 0  # type: ignore[arg-type]
    intervals = kernel_res.get("concurrent_intervals", []) if (kernel_res and kernel_res["ok"]) else []
    yards_at_target_ns = (
        sum(int(dt) for dt, cnt in intervals if int(cnt) >= expect_yards)  # type: ignore[misc]
        if (kernel_res and kernel_res["ok"] and expect_yards > 0)
        else 0
    )
    seconds_at_expect_yards = round(yards_at_target_ns / 1e9, 3)
    if kernel_res is not None and kernel_res["ok"] and expect_yards > 0:
        if max_concurrent < expect_yards:
            bad_reasons.append(
                {
                    "code": "too-few-concurrent-yards",
                    "detail": f"expected at least {expect_yards} concurrent yard(s), max populated in one sample was {max_concurrent}",
                }
            )
        elif yards_at_target_ns < int(round(req_yards_s * 1e9)):
            bad_reasons.append(
                {
                    "code": "yards-not-concurrent-long-enough",
                    "detail": f"at least {expect_yards} yard(s) were populated for {yards_at_target_ns / 1e9:.2f}s, "
                    f"need >= {req_yards_s:.2f}s",
                }
            )

    outside_stopped: list[dict[str, object]] = []
    if kernel_res:
        outside_stopped.extend(kernel_res["outside_stopped"])  # type: ignore[arg-type]
    if journal_res:
        outside_stopped.extend(journal_res["outside_stopped"])  # type: ignore[arg-type]
    if outside_stopped:
        bad_reasons.append(
            {
                "code": "outside-stopped",
                "detail": f"{len(outside_stopped)} program(s) outside yards were stopped",
            }
        )

    if not no_guard and kernel_res and kernel_res["ok"]:
        oomd_state = kernel_res["host"]["oomd_seen_alive"]  # type: ignore[index]
        if oomd_state is None:
            unknown_reasons.append(
                {
                    "code": "guard-missing",
                    "detail": "systemd-oomd was not observed in kernel.jsonl (pass --no-guard to judge without it)",
                }
            )
        elif oomd_state is False:
            bad_reasons.append(
                {
                    "code": "oomd-not-running",
                    "detail": "systemd-oomd was not running throughout the run",
                }
            )

    if unknown_reasons:
        verdict = "unknown"
    elif bad_reasons:
        verdict = "bad"
    else:
        verdict = "good"

    # Apply the same duration and kernel-alignment checks to the advisory canary track.
    canary_res = tracks["canary"]
    if canary_res is not None and canary_res.get("stats") is not None:
        cst = canary_res["stats"]
        c_start = int(cst["start_mono_ns"])  # type: ignore[index]
        c_end = int(cst["end_mono_ns"])  # type: ignore[index]
        c_interval_ns = int(round(float(cst["interval_ms"]) * 1e6))  # type: ignore[index]
        c_span = c_end - c_start
        c_unknown: list[dict[str, str]] = list(canary_res.get("unknown_reasons") or [])  # type: ignore[arg-type]
        if c_span < expect_ns - c_interval_ns:
            c_unknown.append(
                {
                    "code": "marks-too-short",
                    "detail": f"marks[canary] covered {c_span / 1e9:.2f}s, need at least {expect_seconds:.2f}s",
                }
            )
        if kernel_res is not None and kernel_res["ok"]:
            k_start = int(kernel_res["start_mono_ns"])  # type: ignore[arg-type]
            k_end = int(kernel_res["end_mono_ns"])  # type: ignore[arg-type]
            if abs(c_start - k_start) > align_ns or abs(c_end - k_end) > align_ns:
                c_unknown.append(
                    {
                        "code": "window-mismatch",
                        "detail": f"marks[canary] and kernel.jsonl windows differ by more than {align_ns / 1e9:g}s "
                        f"(start diff {abs(c_start - k_start) / 1e9:.2f}s, end diff {abs(c_end - k_end) / 1e9:.2f}s)",
                    }
                )
        if c_unknown:
            canary_res["unknown_reasons"] = c_unknown
            canary_res["status"] = "unknown"

    # Compute PSI full and vmstat deltas for the worst window (prefer canary if present, else deciding track).
    worst_window_kernel: dict[str, object] | None = None
    if kernel_res is not None and kernel_res["ok"]:
        timeline = kernel_res.get("timeline") or []
        chosen_track = None
        for cand_key in ("canary", *deciding_keys):
            tr = tracks.get(cand_key)
            if tr is not None and tr.get("stats") is not None:
                chosen_track = (cand_key, tr["stats"])
                if cand_key != "canary" or tr["status"] == "late":
                    break
        if chosen_track is not None:
            ckey, cst = chosen_track
            ww = cst["worst_window"]  # type: ignore[index]
            t0_ns = int(cst["start_mono_ns"]) + int(round(float(ww["start_s"]) * 1e9))  # type: ignore[index]
            t1_ns = int(cst["start_mono_ns"]) + int(round(float(ww["end_s"]) * 1e9))  # type: ignore[index]
            deltas = _window_kernel_deltas(timeline, t0_ns, t1_ns)  # type: ignore[arg-type]
            if deltas is not None:
                worst_window_kernel = {
                    "track": ckey,
                    "start_s": ww["start_s"],
                    "end_s": ww["end_s"],
                    **deltas,
                }

    canary_res = tracks["canary"]
    canary_summary = (
        {
            "status": canary_res["status"],
            "cgroup": canary_res.get("cgroup"),
            "stats": canary_res.get("stats"),
            "late_reasons": canary_res.get("late_reasons"),
            "unknown_reasons": canary_res.get("unknown_reasons"),
        }
        if canary_res is not None
        else None
    )

    return {
        "verdict": verdict,
        "timing": timing,
        "decide": decide,
        "canary": canary_summary,
        "limits": {
            "expect_seconds": expect_seconds,
            "soft_ms": soft_ms,
            "hard_ms": hard_ms,
            "soft_pass_ratio": soft_pass_ratio,
            "window_seconds": window_seconds,
            "window_pass_ratio": window_pass_ratio,
            "expect_yards": expect_yards,
            "expect_yards_seconds": req_yards_s,
            "expected_ended": sorted(expected_set),
            "guard_checked": not no_guard,
            "app_slice_checked": not allow_no_app_slice,
        },
        "yards_seen": all_units,
        "max_concurrent_yards": max_concurrent,
        "seconds_at_expect_yards": seconds_at_expect_yards,
        "ended_yards": ended_yards,
        "outside_stopped": outside_stopped,
        "unknown_reasons": unknown_reasons,
        "bad_reasons": bad_reasons,
        "marks": tracks,
        "kernel": {
            "ok": kernel_res["ok"] if kernel_res else False,
            "sample_count": kernel_res["sample_count"] if kernel_res else 0,
            "interval_ms": kernel_res["interval_ms"] if kernel_res else None,
            "host": kernel_res["host"] if kernel_res else None,
            "slice": kernel_res["slice"] if kernel_res else None,
            "worst_window_metrics": worst_window_kernel,
        },
        "journal": {
            "ok": journal_res["ok"] if journal_res else False,
            "entry_count": journal_res["entry_count"] if journal_res else 0,
        },
    }


def format_report(report: dict[str, object]) -> str:
    lim = report["limits"]
    guard_checked = bool(lim.get("guard_checked", True))  # type: ignore[union-attr]
    app_slice_checked = bool(lim.get("app_slice_checked", True))  # type: ignore[union-attr]
    notes: list[str] = []
    if not guard_checked:
        notes.append("no guard")
    if not app_slice_checked:
        notes.append("no app.slice")
    verdict_line = f"verdict: {report['verdict']}" + (f" ({', '.join(notes)})" if notes else "")
    canary = report.get("canary")
    if isinstance(canary, dict):
        verdict_line += f" | canary: {canary['status']} (advisory)"
    else:
        verdict_line += " | canary: missing"
    lines = [
        verdict_line,
        f"limits: expect_seconds={lim['expect_seconds']:.1f}s expect_yards={lim['expect_yards']} "  # type: ignore[index]
        f"guard={'required' if guard_checked else 'disabled'} "
        f"app_slice={'required' if app_slice_checked else 'disabled'} "
        f"soft={lim['soft_ms']:.0f}ms (>={lim['soft_pass_ratio'] * 100:.2f}% overall, "  # type: ignore[index]
        f">={lim['window_pass_ratio'] * 100:.2f}% per {lim['window_seconds']:.0f}s window) "  # type: ignore[index]
        f"hard={lim['hard_ms']:.0f}ms",  # type: ignore[index]
        f"timing ({report['decide']}): {report['timing']}",
    ]
    for key in ("no_fsync", "fsync", "canary"):
        tr = report["marks"].get(key)  # type: ignore[union-attr]
        if tr is None:
            if key == "canary":
                lines.append("marks[canary]: missing")
            continue
        stats = tr.get("stats")
        if stats:
            ww = stats["worst_window"]
            cg = f" cgroup={stats['cgroup']}" if stats.get("cgroup") else ""
            faults = (
                f" majflt={stats['majflt_delta']} minflt={stats['minflt_delta']}"
                if key == "canary"
                else ""
            )
            lines.append(
                f"marks[{key}]: {tr['status']} "
                f"(n={stats['count']} slots={stats['total_slots']} late_slots={stats['late_slots']} "
                f"p50={stats['p50_ms']:.1f}ms p99={stats['p99_ms']:.1f}ms max={stats['max_ms']:.1f}ms "
                f"over_hard={stats['over_hard']} "
                f"worst_{ww['window_s']:.0f}s=+{ww['start_s']}s..+{ww['end_s']}s:"
                f"{ww['within_soft_ratio'] * 100:.2f}%{faults}{cg})"
            )
        else:
            lines.append(f"marks[{key}]: {tr['status']}")
    k = report.get("kernel")
    if isinstance(k, dict) and k.get("ok") and isinstance(k.get("host"), dict):
        host = k["host"]
        lines.append(
            f"kernel: interval={k.get('interval_ms')}ms "
            f"mem_full_psi=+{host.get('mem_pressure_full_us_delta', 0) / 1000.0:.1f}ms "
            f"io_full_psi=+{host.get('io_pressure_full_us_delta', 0) / 1000.0:.1f}ms "
            f"refault_file={host.get('workingset_refault_file_delta')} "
            f"pgmajfault={host.get('pgmajfault_delta')}"
        )
        wwm = k.get("worst_window_metrics")
        if isinstance(wwm, dict):
            mf = wwm.get("mem_full_us")
            iof = wwm.get("io_full_us")
            mf_s = f"+{mf / 1000.0:.1f}ms" if isinstance(mf, int) else "n/a"
            iof_s = f"+{iof / 1000.0:.1f}ms" if isinstance(iof, int) else "n/a"
            lines.append(
                f"worst window kernel ({wwm['track']} +{wwm['start_s']}s..+{wwm['end_s']}s): "
                f"mem_full_psi={mf_s} io_full_psi={iof_s} "
                f"refault_file={wwm.get('workingset_refault_file')} pgmajfault={wwm.get('pgmajfault')}"
            )
    yards_line = f"yards seen: {len(report['yards_seen'])} (max concurrent: {report['max_concurrent_yards']}"  # type: ignore[arg-type]
    if int(lim["expect_yards"]) > 0:  # type: ignore[index]
        yards_line += (
            f", >={lim['expect_yards']} for {report['seconds_at_expect_yards']:.2f}s/"  # type: ignore[index]
            f"{lim['expect_yards_seconds']:.1f}s"  # type: ignore[index]
        )
    yards_line += ")"
    lines.append(yards_line)
    ended = report["ended_yards"]
    if ended:
        for y in ended:  # type: ignore[attr-defined]
            at = f" at +{y['ended_at_s']}s" if y["ended_at_s"] is not None else ""
            lines.append(f"  ended: {y['unit']}{at} ({y['cause']})")
    else:
        lines.append("  ended: none")
    outside = report["outside_stopped"]
    if outside:
        for item in outside:  # type: ignore[attr-defined]
            lines.append(f"  outside stopped: {item['source']} — {item['detail']}")
    else:
        lines.append("  outside stopped: none")
    for u in report["unknown_reasons"]:  # type: ignore[attr-defined]
        lines.append(f"unknown: [{u['code']}] {u['detail']}")
    for b in report["bad_reasons"]:  # type: ignore[attr-defined]
        lines.append(f"bad: [{b['code']}] {b['detail']}")
    return "\n".join(lines)


class _JudgeParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def _parser() -> argparse.ArgumentParser:
    p = _JudgeParser(
        description="Judge a ten-yards run from marks, kernel samples, and journal (never Sandyard)."
    )
    p.add_argument("--dir", dest="run_dir", type=Path, help="Run directory with marks_*.tsv, kernel.jsonl, journal.jsonl")
    p.add_argument("--marks-no-fsync", type=Path, help="Path to no-fsync marks TSV")
    p.add_argument("--marks-fsync", type=Path, help="Path to fsync marks TSV")
    p.add_argument("--marks-canary", type=Path, help="Path to advisory unlocked canary marks TSV")
    p.add_argument("--kernel", type=Path, help="Path to kernel.jsonl")
    p.add_argument("--journal", type=Path, help="Path to journal.jsonl")
    p.add_argument(
        "--expect-seconds",
        type=float,
        required=True,
        help="Minimum run duration in seconds that deciding markers and kernel.jsonl must cover",
    )
    p.add_argument(
        "--decide",
        choices=("both", "no-fsync", "fsync"),
        default="both",
        help="Which marker track(s) decide timing (default: both)",
    )
    p.add_argument("--soft-ms", type=float, default=DEFAULT_SOFT_MS, help="Soft latency limit in ms (default: 200)")
    p.add_argument("--hard-ms", type=float, default=DEFAULT_HARD_MS, help="Hard latency limit in ms (default: 1000)")
    p.add_argument(
        "--soft-pass-ratio",
        type=float,
        default=DEFAULT_SOFT_PASS_RATIO,
        help="Minimum fraction of 100ms slots within --soft-ms over whole run (default: 0.99)",
    )
    p.add_argument(
        "--window-seconds",
        type=float,
        default=DEFAULT_WINDOW_SECONDS,
        help="Sliding whole-second window length in seconds (default: 60)",
    )
    p.add_argument(
        "--window-pass-ratio",
        type=float,
        default=DEFAULT_WINDOW_PASS_RATIO,
        help="Minimum fraction of slots within --soft-ms in every window (default: 0.99)",
    )
    p.add_argument("--min-marks", type=int, default=2, help="Minimum number of marks required (default: 2)")
    p.add_argument(
        "--expect-yards",
        type=int,
        required=True,
        help="Required minimum number of concurrent populated yards (0 for baseline)",
    )
    p.add_argument(
        "--expect-yards-seconds",
        type=float,
        help="Minimum cumulative seconds with >= --expect-yards populated (default: expect_seconds - 2)",
    )
    p.add_argument(
        "--expected-ended",
        action="append",
        default=[],
        help="Exact yard unit name expected to end (repeatable; actual ended set must equal expected)",
    )
    p.add_argument(
        "--no-guard",
        action="store_true",
        help="Do not require systemd-oomd to be running (reported in the first line)",
    )
    p.add_argument(
        "--allow-no-app-slice",
        action="store_true",
        help="Allow deciding markers outside /app.slice/ (for runs without a user bus; reported in first lines)",
    )
    p.add_argument("--allow-unlocked-marker", action="store_true", help="Allow marks recorded with mlock=no")
    p.add_argument("--json", action="store_true", help="Print structured JSON report")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.expect_seconds <= 0:
        parser.error("--expect-seconds must be > 0")
    if args.expect_yards < 0:
        parser.error("--expect-yards must be >= 0")
    if args.expect_yards_seconds is not None and args.expect_yards_seconds < 0:
        parser.error("--expect-yards-seconds must be >= 0")

    marks_no_fsync = args.marks_no_fsync
    marks_fsync = args.marks_fsync
    marks_canary = args.marks_canary
    kernel_path = args.kernel
    journal_path = args.journal

    if args.run_dir is not None:
        if marks_no_fsync is None:
            cand = args.run_dir / "marks_no_fsync.tsv"
            if cand.exists() or args.decide in ("both", "no-fsync"):
                marks_no_fsync = cand
        if marks_fsync is None:
            cand = args.run_dir / "marks_fsync.tsv"
            if cand.exists() or args.decide in ("both", "fsync"):
                marks_fsync = cand
        if marks_canary is None:
            cand = args.run_dir / "marks_canary.tsv"
            if cand.exists():
                marks_canary = cand
        if kernel_path is None:
            kernel_path = args.run_dir / "kernel.jsonl"
        if journal_path is None:
            journal_path = args.run_dir / "journal.jsonl"

    report = judge_run(
        marks_no_fsync=marks_no_fsync,
        marks_fsync=marks_fsync,
        marks_canary=marks_canary,
        kernel_path=kernel_path,
        journal_path=journal_path,
        expect_seconds=args.expect_seconds,
        expect_yards=args.expect_yards,
        expect_yards_seconds=args.expect_yards_seconds,
        decide=args.decide,
        soft_ms=args.soft_ms,
        hard_ms=args.hard_ms,
        soft_pass_ratio=args.soft_pass_ratio,
        window_seconds=args.window_seconds,
        window_pass_ratio=args.window_pass_ratio,
        min_marks=args.min_marks,
        expected_ended=set(args.expected_ended),
        no_guard=args.no_guard,
        allow_no_app_slice=args.allow_no_app_slice,
        allow_unlocked_marker=args.allow_unlocked_marker,
    )

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_report(report))

    verdict = report["verdict"]
    if verdict == "good":
        return 0
    if verdict == "bad":
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
