#!/usr/bin/env python3
"""Kernel and journal observer for ten-yards tests.

Snapshots Linux kernel memory, PSI pressure, cgroup v2 slice/yard stats and
events, watched outside processes/services, and captures the system+user
journal window via journalctl. Never invokes or queries Sandyard.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path

SLICE_NAME = "sandyard.slice"
YARD_PREFIX = "sandyard-"
PROBE_PREFIX = "sandyard-probe:"
OFFLINE_PREFIX = "sandyard-offline-"
MEMINFO_KEYS = frozenset({"MemTotal", "MemFree", "MemAvailable", "SwapTotal", "SwapFree"})
VMSTAT_KEYS = frozenset({"workingset_refault_file", "pgmajfault"})
MEM_STAT_KEYS = frozenset({
    "anon",
    "shmem",
    "file",
    "active_file",
    "inactive_file",
    "kernel",
    "slab_reclaimable",
    "slab_unreclaimable",
})
MEM_EVENT_KEYS = frozenset({"low", "high", "max", "oom", "oom_kill", "oom_group_kill"})


def default_slice_path(uid: int | None = None) -> Path:
    u = os.getuid() if uid is None else uid
    return Path(f"/sys/fs/cgroup/user.slice/user-{u}.slice/user@{u}.service/{SLICE_NAME}")


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _parse_kv_ints(text: str | None, wanted: frozenset[str] | None = None) -> dict[str, int]:
    out: dict[str, int] = {}
    if not text:
        return out
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        key = parts[0]
        if wanted is not None and key not in wanted:
            continue
        try:
            out[key] = int(parts[1])
        except ValueError:
            continue
    return out


def _parse_single_int(text: str | None) -> int | None:
    if text is None:
        return None
    raw = text.strip()
    if raw == "max" or not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def read_meminfo_kib(proc_root: Path = Path("/proc")) -> dict[str, int]:
    text = _read_text(proc_root / "meminfo")
    out: dict[str, int] = {}
    if not text:
        return out
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        if key not in MEMINFO_KEYS:
            continue
        parts = rest.split()
        if parts:
            try:
                out[key] = int(parts[0])
            except ValueError:
                pass
    return out


def parse_pressure_text(text: str | None) -> dict[str, float | int]:
    out: dict[str, float | int] = {}
    if not text:
        return out
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ("some", "full"):
            continue
        kind = parts[0]
        for token in parts[1:]:
            k, sep, v = token.partition("=")
            if not sep:
                continue
            if k == "total":
                try:
                    out[f"{kind}_total_us"] = int(v)
                except ValueError:
                    pass
            elif k in ("avg10", "avg60", "avg300"):
                try:
                    out[f"{kind}_{k}"] = float(v)
                except ValueError:
                    pass
    return out


def read_host_pressure(proc_root: Path = Path("/proc")) -> dict[str, dict[str, float | int]]:
    return {
        name: parse_pressure_text(_read_text(proc_root / "pressure" / name))
        for name in ("cpu", "memory", "io")
    }


def read_vmstat(proc_root: Path = Path("/proc")) -> dict[str, int]:
    return _parse_kv_ints(_read_text(proc_root / "vmstat"), VMSTAT_KEYS)


def _inner_dirs(group_dir: Path) -> list[Path]:
    try:
        with os.scandir(group_dir) as entries:
            return sorted(
                (Path(e.path) for e in entries if e.is_dir(follow_symlinks=False)),
                key=lambda p: p.name,
            )
    except OSError:
        return []


def _combine_group_memory(
    group_dir: Path, child_readings: list[tuple[dict[str, int], int, int]]
) -> tuple[dict[str, int], int, int | None]:
    current = _parse_single_int(_read_text(group_dir / "memory.current"))
    if not child_readings:
        # Never fall back to stale outer memory.stat when this group delegates memory to subgroups.
        if "memory" in (_read_text(group_dir / "cgroup.subtree_control") or "").split():
            if current is None:
                return {}, 0, None
            return {key: 0 for key in MEM_STAT_KEYS}, current, current
        # Leaf group (or before memory is delegated to subgroups): read this group directly.
        return (
            _parse_kv_ints(_read_text(group_dir / "memory.stat"), MEM_STAT_KEYS),
            0,
            current,
        )
    merged = {key: sum(st.get(key, 0) for st, _, _ in child_readings) for key in MEM_STAT_KEYS}
    child_own = sum(own for _, own, _ in child_readings)
    child_current = sum(cur for _, _, cur in child_readings)
    own_here = max(0, current - child_current) if current is not None else 0
    return merged, child_own + own_here, current


def _read_group_memory(group_dir: Path) -> tuple[dict[str, int], int, int | None]:
    """Read fresh memory.stat from leaf subgroups, plus `own` (beyond leaves) and memory.current.

    On Linux 7.0, memory.stat of an outer cgroup (a yard service or the slice above it) can lag
    by up to 1.7s, while leaf memory.stat (`main`, `.control`) and memory.current stay fresh.
    Sum leaf memory.stat and record `own = max(0, current - sum(child_current))`.
    """
    child_readings: list[tuple[dict[str, int], int, int]] = []
    for child in _inner_dirs(group_dir):
        st, own, cur = _read_group_memory(child)
        if st and cur is not None:
            # Transient subgroups (e.g. `.control`) that vanish mid-read stay accounted in `own`.
            child_readings.append((st, own, cur))
    return _combine_group_memory(group_dir, child_readings)


def _read_cgroup_yard(unit_dir: Path) -> dict[str, object] | None:
    """Read one yard cgroup.

    Outer-group-only counters (`memory.current`, `memory.events`, `memory.events.local`,
    `cgroup.events`, `pids.current`, `pids.events`) are synchronous atomic kernel counters, not
    rstat-buffered. `cpu.stat` uses rstat and is advisory only (unused by judge.py).
    """
    try:
        st = unit_dir.stat()
    except OSError:
        return None
    cg_events = _parse_kv_ints(_read_text(unit_dir / "cgroup.events"))
    mem_events = _parse_kv_ints(_read_text(unit_dir / "memory.events"), MEM_EVENT_KEYS)
    mem_events_local = _parse_kv_ints(_read_text(unit_dir / "memory.events.local"), MEM_EVENT_KEYS)
    pids_events = _parse_kv_ints(_read_text(unit_dir / "pids.events"))
    cpu_stat = _parse_kv_ints(_read_text(unit_dir / "cpu.stat"))
    main_dir = unit_dir / "main"
    main_events = _parse_kv_ints(_read_text(main_dir / "memory.events"), MEM_EVENT_KEYS) if main_dir.is_dir() else {}
    main_cg_events = _parse_kv_ints(_read_text(main_dir / "cgroup.events")) if main_dir.is_dir() else {}
    mem_stat, mem_own, mem_current = _read_group_memory(unit_dir)
    return {
        "cgroup_ino": st.st_ino,
        "populated": cg_events.get("populated", 0),
        "main_populated": main_cg_events.get("populated"),
        "memory_current": mem_current,
        "memory_own": mem_own,
        "memory_low": _parse_single_int(_read_text(unit_dir / "memory.low")),
        "memory_max": _parse_single_int(_read_text(unit_dir / "memory.max")),
        "memory_stat": mem_stat,
        "memory_events": mem_events,
        "memory_events_local": mem_events_local,
        "main_memory_events": main_events,
        "pids_current": _parse_single_int(_read_text(unit_dir / "pids.current")),
        "pids_events_max": pids_events.get("max", 0),
        "cpu_usage_usec": cpu_stat.get("usage_usec"),
    }


def read_slice_and_yards(slice_path: Path) -> tuple[dict[str, object], dict[str, dict[str, object]]]:
    if not slice_path.is_dir():
        return {"present": False}, {}
    yards: dict[str, dict[str, object]] = {}
    child_readings: list[tuple[dict[str, int], int, int]] = []
    for child in _inner_dirs(slice_path):
        name = child.name
        is_yard = (
            name.startswith(YARD_PREFIX)
            and name.endswith(".service")
            and not name.startswith(PROBE_PREFIX)
            and not name.startswith(OFFLINE_PREFIX)
        )
        if is_yard:
            info = _read_cgroup_yard(child)
            if info is not None:
                yards[name] = info
                ystat = info.get("memory_stat")
                ycur = info.get("memory_current")
                if isinstance(ystat, dict) and ystat and isinstance(ycur, int):
                    child_readings.append((ystat, int(info.get("memory_own") or 0), ycur))  # type: ignore[arg-type]
        else:
            st, own, cur = _read_group_memory(child)
            if st and cur is not None:
                child_readings.append((st, own, cur))

    slice_stat, slice_own, slice_current = _combine_group_memory(slice_path, child_readings)

    slice_info: dict[str, object] = {
        "present": True,
        "memory_current": slice_current,
        "memory_own": slice_own,
        "memory_max": _parse_single_int(_read_text(slice_path / "memory.max")),
        "memory_stat": slice_stat,
        "memory_events": _parse_kv_ints(_read_text(slice_path / "memory.events"), MEM_EVENT_KEYS),
        "memory_pressure": parse_pressure_text(_read_text(slice_path / "memory.pressure")),
    }
    return slice_info, yards


DEAD_PID_STATES = frozenset({"Z", "X", "x"})


def _read_pid_state_and_starttime(pid: int, proc_root: Path = Path("/proc")) -> tuple[str, int] | None:
    text = _read_text(proc_root / str(pid) / "stat")
    if not text:
        return None
    close_paren = text.rfind(")")
    if close_paren < 0:
        return None
    fields = text[close_paren + 2 :].split()
    # After comm (field 2): fields[0] is state (field 3), fields[19] is starttime (field 22).
    if len(fields) <= 19:
        return None
    try:
        return fields[0], int(fields[19])
    except ValueError:
        return None


def _is_pid_alive(info: tuple[str, int] | None, expected_starttime: int) -> bool:
    if info is None:
        return False
    state, starttime = info
    return state not in DEAD_PID_STATES and starttime == expected_starttime


def _unit_cgroup_populated(unit: str, *, system: bool) -> bool | None:
    if system:
        base = Path("/sys/fs/cgroup/system.slice") / unit
    else:
        u = os.getuid()
        base = Path(f"/sys/fs/cgroup/user.slice/user-{u}.slice/user@{u}.service") / unit
    text = _read_text(base / "cgroup.events")
    if text is None:
        return None
    return _parse_kv_ints(text).get("populated", 0) > 0


def _check_unit_active(unit: str, *, system: bool) -> bool | None:
    pop = _unit_cgroup_populated(unit, system=system)
    if pop is not None:
        return pop
    cmd = ["systemctl", "is-active", "--quiet", unit] if system else ["systemctl", "--user", "is-active", "--quiet", unit]
    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return None


def capture_journal(
    out_path: Path,
    *,
    since_wall_ns: int,
    until_wall_ns: int,
    pad_seconds: float = 2.0,
) -> dict[str, object]:
    """Capture kernel, systemd-oomd, and systemd lifecycle journal entries for the window."""
    pad_ns = int(pad_seconds * 1_000_000_000)
    since_s = max(0.0, (since_wall_ns - pad_ns) / 1e9)
    until_s = (until_wall_ns + pad_ns) / 1e9
    since_arg = f"@{since_s:.6f}"
    until_arg = f"@{until_s:.6f}"

    # Verify whether the system/kernel journal is actually readable by this user.
    system_readable = False
    system_error = ""
    try:
        probe = subprocess.run(
            ["journalctl", "--system", "-n", "1", "--no-pager", "-o", "json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        stderr_lower = probe.stderr.lower()
        if probe.returncode == 0 and "not seeing messages from other users" not in stderr_lower:
            system_readable = True
        else:
            system_error = probe.stderr.strip() or f"exit {probe.returncode}"
    except OSError as exc:
        system_error = str(exc)

    matches = [
        "_TRANSPORT=kernel",
        "+",
        "SYSLOG_IDENTIFIER=systemd-oomd",
        "+",
        "_SYSTEMD_UNIT=systemd-oomd.service",
        "+",
        "SYSLOG_IDENTIFIER=systemd",
        "+",
        "_COMM=systemd",
    ]
    cmd = [
        "journalctl",
        "--no-pager",
        "--output=json",
        f"--since={since_arg}",
        f"--until={until_arg}",
        *matches,
    ]
    exit_code = -1
    entries: list[str] = []
    err_text = ""
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        exit_code = proc.returncode
        err_text = proc.stderr.strip()
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                stripped = line.strip()
                if stripped:
                    entries.append(stripped)
    except (OSError, subprocess.TimeoutExpired) as exc:
        err_text = str(exc)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    meta_start = {
        "_meta": "start",
        "format": 1,
        "source": "journalctl",
        "since_wall_ns": since_wall_ns,
        "until_wall_ns": until_wall_ns,
        "system_readable": system_readable,
        "system_error": system_error,
    }
    meta_end = {
        "_meta": "end",
        "entry_count": len(entries),
        "exit_code": exit_code,
        "error": err_text,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(meta_start) + "\n")
        for line in entries:
            fh.write(line + "\n")
        fh.write(json.dumps(meta_end) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return {**meta_start, **meta_end}


def _parse_named_arg(raw: str) -> tuple[str, str]:
    name, sep, value = raw.partition("=")
    if not sep or not name or not value:
        raise ValueError(f"expected NAME=VALUE, got {raw!r}")
    return name, value


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Record kernel memory/pressure/cgroup samples and journal for ten-yards runs."
    )
    p.add_argument("--out-dir", type=Path, required=True, help="Output directory for kernel.jsonl and journal.jsonl")
    p.add_argument("--interval-ms", type=int, default=250, help="Kernel sample interval in ms (default: 250)")
    p.add_argument("--duration", type=float, default=0.0, help="Run duration in seconds (0 = until SIGTERM/SIGINT)")
    p.add_argument("--slice-path", type=Path, help="Override cgroup v2 path to sandyard.slice")
    p.add_argument(
        "--watch-pid",
        action="append",
        default=[],
        help="Watch an outside process as NAME=PID (repeatable)",
    )
    p.add_argument(
        "--watch-system-unit",
        action="append",
        default=[],
        help="Watch a system systemd unit as NAME=UNIT (repeatable; e.g. oomd=systemd-oomd.service)",
    )
    p.add_argument(
        "--watch-user-unit",
        action="append",
        default=[],
        help="Watch a user systemd unit as NAME=UNIT (repeatable)",
    )
    p.add_argument("--no-watch-oomd", action="store_true", help="Do not watch systemd-oomd.service by default")
    p.add_argument("--skip-journal", action="store_true", help="Skip journalctl capture at exit")
    return p


def stay_in_memory() -> bool:
    """Keeps this process out of the swap, so that it still looks while memory is short. Only where the limit allows
    it: below the usual limit of some MiB a later request for memory would fail."""
    if resource.getrlimit(resource.RLIMIT_MEMLOCK)[0] != resource.RLIM_INFINITY:
        return False
    # MCL_CURRENT and MCL_FUTURE. The programs and libraries are loaded for it too, some ten MiB.
    return ctypes.CDLL(None, use_errno=True).mlockall(1 | 2) == 0


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.interval_ms <= 0:
        parser.error("--interval-ms must be > 0")
    if args.duration < 0:
        parser.error("--duration must be >= 0")

    watched_pids: dict[str, tuple[int, int]] = {}
    for item in args.watch_pid:
        try:
            name, pid_s = _parse_named_arg(item)
            pid = int(pid_s)
        except ValueError as exc:
            parser.error(f"invalid --watch-pid {item!r}: {exc}")
        info = _read_pid_state_and_starttime(pid)
        if info is None or info[0] in DEAD_PID_STATES:
            parser.error(f"--watch-pid {item!r}: PID {pid} is not running or is a zombie")
        watched_pids[name] = (pid, info[1])

    watched_system_units: dict[str, str] = {}
    if not args.no_watch_oomd:
        watched_system_units["systemd-oomd"] = "systemd-oomd.service"
    for item in args.watch_system_unit:
        try:
            name, unit = _parse_named_arg(item)
        except ValueError as exc:
            parser.error(f"invalid --watch-system-unit {item!r}: {exc}")
        watched_system_units[name] = unit

    watched_user_units: dict[str, str] = {}
    for item in args.watch_user_unit:
        try:
            name, unit = _parse_named_arg(item)
        except ValueError as exc:
            parser.error(f"invalid --watch-user-unit {item!r}: {exc}")
        watched_user_units[name] = unit

    stay_in_memory()
    slice_path = args.slice_path if args.slice_path is not None else default_slice_path()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    kernel_path = args.out_dir / "kernel.jsonl"
    journal_path = args.out_dir / "journal.jsonl"

    stop_flag = [False]

    def _on_sig(_signum: int, _frame: object) -> None:
        stop_flag[0] = True

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    start_mono = time.monotonic_ns()
    start_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    start_wall = time.time_ns()
    end_mono_limit = start_mono + int(round(args.duration * 1e9)) if args.duration > 0 else 0
    interval_s = args.interval_ms / 1000.0
    sample_count = 0

    with open(kernel_path, "w", encoding="utf-8") as fh:
        start_rec = {
            "type": "start",
            "format": 1,
            "mono_ns": start_mono,
            "boot_ns": start_boot,
            "wall_ns": start_wall,
            "uid": os.getuid(),
            "slice_path": str(slice_path),
            "interval_ms": args.interval_ms,
        }
        fh.write(json.dumps(start_rec) + "\n")
        fh.flush()

        next_tick = time.monotonic()
        while not stop_flag[0]:
            now_mono = time.monotonic_ns()
            if end_mono_limit > 0 and sample_count > 0 and now_mono >= end_mono_limit:
                break
            now_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            now_wall = time.time_ns()
            slice_info, yards = read_slice_and_yards(slice_path)

            watched: dict[str, dict[str, object]] = {}
            for name, (pid, start_t) in watched_pids.items():
                alive = _is_pid_alive(_read_pid_state_and_starttime(pid), start_t)
                watched[name] = {"kind": "pid", "pid": pid, "alive": alive}
            for name, unit in watched_system_units.items():
                watched[name] = {"kind": "system-unit", "unit": unit, "alive": _check_unit_active(unit, system=True)}
            for name, unit in watched_user_units.items():
                watched[name] = {"kind": "user-unit", "unit": unit, "alive": _check_unit_active(unit, system=False)}

            sample = {
                "type": "sample",
                "seq": sample_count,
                "mono_ns": now_mono,
                "boot_ns": now_boot,
                "wall_ns": now_wall,
                "meminfo_kib": read_meminfo_kib(),
                "vmstat": read_vmstat(),
                "pressure": read_host_pressure(),
                "slice": slice_info,
                "yards": yards,
                "watched_outside": watched,
            }
            fh.write(json.dumps(sample) + "\n")
            fh.flush()
            sample_count += 1

            next_tick += interval_s
            while not stop_flag[0]:
                rem = next_tick - time.monotonic()
                if rem <= 0:
                    break
                if end_mono_limit > 0 and time.monotonic_ns() >= end_mono_limit:
                    break
                time.sleep(min(rem, 0.05))
            if end_mono_limit > 0 and time.monotonic_ns() >= end_mono_limit:
                break

        end_mono = time.monotonic_ns()
        end_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        end_wall = time.time_ns()
        end_rec = {
            "type": "end",
            "mono_ns": end_mono,
            "boot_ns": end_boot,
            "wall_ns": end_wall,
            "sample_count": sample_count,
        }
        fh.write(json.dumps(end_rec) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    if not args.skip_journal:
        capture_journal(journal_path, since_wall_ns=start_wall, until_wall_ns=end_wall)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
