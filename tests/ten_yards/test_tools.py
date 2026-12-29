#!/usr/bin/env python3
"""Tests for the ten-yards player, marker, observer, and judge.

All tests here run in a few seconds and use at most 128 MiB of memory, so they
are safe on a shared machine. Heavy controls (CPU saturation, full host memory)
live in controls.py and run in the disposable test computer.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import controls  # noqa: E402
import judge  # noqa: E402
import marker  # noqa: E402
import observe  # noqa: E402
import player  # noqa: E402

PYTHON = sys.executable
INTERVAL_NS = 100_000_000  # 100 ms
T0_MONO = 500_000_000_000
T0_BOOT = 500_000_000_000
T0_WALL = 1_766_450_000_000_000_000


def _test_root() -> Path:
    target = os.environ.get("CARGO_TARGET_DIR")
    base = Path(target) if target else (REPO / "target")
    root = base / "ten_yards_test_tmp"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _write_synthetic_marks(
    path: Path,
    *,
    mode: str = "no-fsync",
    count: int = 100,
    interval_ns: int = INTERVAL_NS,
    start_offset_ns: int = 0,
    mlock: str = "yes",
    wake_delays_ns: dict[int, int] | None = None,
    write_durations_ns: dict[int, int] | None = None,
    boot_offsets_ns: dict[int, int] | None = None,
    wall_offsets_ns: dict[int, int] | None = None,
    skip_seqs: set[int] | None = None,
    renumber_after_skip: bool = False,
    omit_end: bool = False,
    truncate_newline: bool = False,
    corrupt_footer_count: int | None = None,
    majflt_delta: int = 0,
    rss_start_kib: int = 2620,
    rss_end_kib: int = 2620,
    cgroup: str = "/user.slice/user-1000.slice/user@1000.service/app.slice/run-1.scope",
    backwards_seq: int | None = None,
    tail_stall_ns: int = 100_000,
) -> None:
    wake_delays = wake_delays_ns or {}
    write_durs = write_durations_ns or {}
    boot_offs = boot_offsets_ns or {}
    wall_offs = wall_offsets_ns or {}
    skips = skip_seqs or set()

    t0_mono = T0_MONO + start_offset_ns
    t0_boot = T0_BOOT + start_offset_ns
    t0_wall = T0_WALL + start_offset_ns

    lines = [
        f"# marks v1 mode={mode} interval_ns={interval_ns} mlock={mlock} pid=12345 cgroup={cgroup} "
        f"start_mono_ns={t0_mono} start_boot_ns={t0_boot} start_wall_ns={t0_wall} "
        f"rss_start_kib={rss_start_kib} lck_kib={rss_start_kib - 8}",
        "\t".join(judge.EXPECTED_MARK_COLUMNS),
    ]

    target = t0_mono + interval_ns
    prev_done = 0
    prev_write = 0
    last_done = 0
    last_write = 0
    emitted = 0
    last_seq = -1
    last_wake = t0_mono
    last_boot = t0_boot
    last_wall = t0_wall

    for seq in range(count):
        wake_delay = wake_delays.get(seq, 50_000)
        write_dur = write_durs.get(seq, 40_000 if mode == "no-fsync" else 600_000)
        wake = target + wake_delay
        if backwards_seq is not None and seq == backwards_seq:
            wake = last_wake - 10_000_000
        boot = t0_boot + (wake - t0_mono) + boot_offs.get(seq, 0)
        wall = t0_wall + (wake - t0_mono) + wall_offs.get(seq, 0)
        done = wake + write_dur

        if seq not in skips:
            out_seq = emitted if renumber_after_skip else seq
            lines.append(f"{out_seq}\t{target}\t{wake}\t{boot}\t{wall}\t{prev_done}\t{prev_write}")
            emitted += 1
            last_seq = out_seq
            last_done = done
            last_write = write_dur
            last_wake, last_boot, last_wall = wake, boot, wall

        prev_done = done
        prev_write = write_dur
        next_grid = target + interval_ns
        target = next_grid if done < next_grid else (done + interval_ns)

    if not omit_end:
        end_mono = last_done + tail_stall_ns
        end_boot = last_boot + (end_mono - last_wake)
        end_wall = last_wall + (end_mono - last_wake)
        fc = emitted if corrupt_footer_count is None else corrupt_footer_count
        lines.append(
            f"# end count={fc} last_seq={last_seq} last_done_mono_ns={last_done} last_write_ns={last_write} "
            f"end_mono_ns={end_mono} end_boot_ns={end_boot} end_wall_ns={end_wall} "
            f"minflt_delta=0 majflt_delta={majflt_delta} rss_end_kib={rss_end_kib} lck_end_kib={rss_end_kib - 8}"
        )

    payload = "\n".join(lines) + ("" if truncate_newline else "\n")
    path.write_text(payload, encoding="utf-8")


def _mk_mem_stat(anon_mib: int = 100) -> dict[str, int]:
    mib = player.MIB
    return {
        "anon": anon_mib * mib,
        "shmem": 0,
        "file": 15 * mib,
        "active_file": 10 * mib,
        "inactive_file": 5 * mib,
        "kernel": 5 * mib,
        "slab_reclaimable": 2 * mib,
        "slab_unreclaimable": 1 * mib,
    }


def _mk_mem_events(
    *, low: int = 0, high: int = 0, max_: int = 0, oom: int = 0, oom_kill: int = 0, oom_group_kill: int = 0
) -> dict[str, int]:
    return {
        "low": low,
        "high": high,
        "max": max_,
        "oom": oom,
        "oom_kill": oom_kill,
        "oom_group_kill": oom_group_kill,
    }


def _mk_yard(
    *,
    populated: int = 1,
    main_populated: int | None = 1,
    memory_mib: int = 120,
    cgroup_ino: int = 1001,
    memory_events: dict[str, int] | None = None,
    memory_events_local: dict[str, int] | None = None,
) -> dict[str, object]:
    rec: dict[str, object] = {
        "cgroup_ino": cgroup_ino,
        "populated": populated,
        "memory_current": memory_mib * player.MIB,
        "memory_own": 0,
        "memory_low": 691 * player.MIB,
        "memory_max": 3072 * player.MIB,
        "memory_stat": _mk_mem_stat(max(0, memory_mib - 20)),
        "memory_events": _mk_mem_events() if memory_events is None else memory_events,
        "memory_events_local": _mk_mem_events() if memory_events_local is None else memory_events_local,
        "main_memory_events": _mk_mem_events(),
        "pids_current": 6,
        "pids_events_max": 0,
        "cpu_usage_usec": 50_000,
    }
    if main_populated is not None:
        rec["main_populated"] = main_populated
    return rec


def _write_synthetic_kernel(
    path: Path,
    *,
    samples: int = 20,
    interval_ms: int = 500,
    yards_per_sample: dict[int, dict[str, dict[str, object]]] | None = None,
    slice_events_per_sample: dict[int, dict[str, int]] | None = None,
    watched_per_sample: dict[int, dict[str, dict[str, object]]] | None = None,
    omit_end: bool = False,
    skip_seq: int | None = None,
    boot_jump_at: int | None = None,
    stall_before_sample: tuple[int, int] | None = None,
    tail_gap_ns: int = 10_000_000,
    vmstat_per_sample: dict[int, dict[str, int]] | None = None,
    pressure_per_sample: dict[int, dict[str, dict[str, float | int]]] | None = None,
) -> tuple[int, int]:
    step = interval_ms * 1_000_000
    lines = [
        json.dumps(
            {
                "type": "start",
                "format": 1,
                "mono_ns": T0_MONO,
                "boot_ns": T0_BOOT,
                "wall_ns": T0_WALL,
                "uid": 1000,
                "slice_path": "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/sandyard.slice",
                "interval_ms": interval_ms,
            }
        )
    ]
    default_yards = {f"sandyard-run{i}.service": _mk_yard(cgroup_ino=1000 + i) for i in range(1, 11)}

    emitted = 0
    last_m = T0_MONO
    last_b = T0_BOOT
    last_w = T0_WALL
    extra_ns = 0
    for s in range(samples):
        if skip_seq is not None and s == skip_seq:
            continue
        if stall_before_sample is not None and s == stall_before_sample[0]:
            extra_ns += stall_before_sample[1]
        m = T0_MONO + (s + 1) * step + extra_ns
        b = T0_BOOT + (s + 1) * step + extra_ns + (3_000_000_000 if (boot_jump_at is not None and s >= boot_jump_at) else 0)
        w = T0_WALL + (s + 1) * step + extra_ns
        yards = default_yards if yards_per_sample is None else yards_per_sample.get(s, {})
        sl_ev = (
            _mk_mem_events()
            if slice_events_per_sample is None
            else slice_events_per_sample.get(s, _mk_mem_events())
        )
        watched = (
            {
                "systemd-oomd": {"kind": "system-unit", "unit": "systemd-oomd.service", "alive": True},
                "browser": {"kind": "pid", "pid": 4242, "alive": True},
            }
            if watched_per_sample is None
            else watched_per_sample.get(s, {})
        )
        vmstat = (
            {"workingset_refault_file": 1000 + s, "pgmajfault": 500}
            if vmstat_per_sample is None
            else vmstat_per_sample.get(s, {"workingset_refault_file": 1000, "pgmajfault": 500})
        )
        pressure = (
            {
                "cpu": {"some_avg10": 1.0, "some_total_us": 1000},
                "memory": {"some_avg10": 0.0, "some_total_us": 0, "full_avg10": 0.0, "full_total_us": 0},
                "io": {"some_avg10": 0.5, "some_total_us": 500, "full_avg10": 0.0, "full_total_us": 0},
            }
            if pressure_per_sample is None
            else pressure_per_sample.get(
                s,
                {
                    "cpu": {"some_avg10": 1.0, "some_total_us": 1000},
                    "memory": {"some_avg10": 0.0, "some_total_us": 0, "full_avg10": 0.0, "full_total_us": 0},
                    "io": {"some_avg10": 0.5, "some_total_us": 500, "full_avg10": 0.0, "full_total_us": 0},
                },
            )
        )
        slice_rec: dict[str, object] = (
            {
                "present": True,
                "memory_current": len(yards) * 120 * player.MIB,
                "memory_own": 0,
                "memory_stat": _mk_mem_stat(len(yards) * 100),
                "memory_events": sl_ev,
                "memory_pressure": {"some_avg10": 0.0, "some_total_us": 0, "full_avg10": 0.0, "full_total_us": 0},
            }
            if yards
            else {"present": False}
        )
        lines.append(
            json.dumps(
                {
                    "type": "sample",
                    "seq": s,
                    "mono_ns": m,
                    "boot_ns": b,
                    "wall_ns": w,
                    "meminfo_kib": {"MemTotal": 16_000_000, "MemFree": 4_000_000, "MemAvailable": 9_000_000, "SwapTotal": 0, "SwapFree": 0},
                    "vmstat": vmstat,
                    "pressure": pressure,
                    "slice": slice_rec,
                    "yards": yards,
                    "watched_outside": watched,
                }
            )
        )
        emitted += 1
        last_m, last_b, last_w = m, b, w

    end_w = last_w + tail_gap_ns
    if not omit_end:
        lines.append(
            json.dumps(
                {
                    "type": "end",
                    "mono_ns": last_m + tail_gap_ns,
                    "boot_ns": last_b + tail_gap_ns,
                    "wall_ns": end_w,
                    "sample_count": emitted,
                }
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return T0_WALL, end_w


def _write_synthetic_journal(
    path: Path,
    entries: list[dict[str, object]] | None = None,
    *,
    since_wall_ns: int = T0_WALL,
    until_wall_ns: int = T0_WALL + 20 * 500_000_000 + 10_000_000,
    system_readable: bool = True,
    exit_code: int = 0,
    omit_end: bool = False,
) -> None:
    items = entries or []
    lines = [
        json.dumps(
            {
                "_meta": "start",
                "format": 1,
                "source": "journalctl",
                "since_wall_ns": since_wall_ns,
                "until_wall_ns": until_wall_ns,
                "system_readable": system_readable,
                "system_error": "" if system_readable else "permission denied",
            }
        )
    ]
    for item in items:
        lines.append(json.dumps(item))
    if not omit_end:
        lines.append(json.dumps({"_meta": "end", "entry_count": len(items), "exit_code": exit_code, "error": ""}))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _build_quiet_run(run_dir: Path, *, seconds: int = 10) -> None:
    marks = seconds * 10
    samples = seconds * 2
    _write_synthetic_marks(run_dir / "marks_no_fsync.tsv", mode="no-fsync", count=marks)
    _write_synthetic_marks(run_dir / "marks_fsync.tsv", mode="fsync", count=marks)
    since_w, until_w = _write_synthetic_kernel(run_dir / "kernel.jsonl", samples=samples)
    _write_synthetic_journal(run_dir / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)


class CurveParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="curve-", dir=_test_root())
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_curve_and_interpolation(self) -> None:
        curve = self.tmp / "c.tsv"
        curve.write_text(
            "# comment line\n\n"
            "time_s\tanon_mib\tshmem_mib\tfile_mib\tsmall_files\tphase\n"
            "0.0\t40.0\t0.0\t0.0\t0\twaiting\n"
            "10.0\t140.0\t20.0\t10.0\t100\tbuilding\n",
            encoding="utf-8",
        )
        pts = player.load_curve(curve)
        self.assertEqual(len(pts), 2)
        mid = player.sample_curve(pts, 5.0, interp="linear")
        self.assertAlmostEqual(mid.anon_mib, 90.0)
        self.assertAlmostEqual(mid.shmem_mib, 10.0)
        self.assertAlmostEqual(mid.file_mib, 5.0)
        self.assertEqual(mid.small_files, 50)
        step = player.sample_curve(pts, 5.0, interp="step")
        self.assertAlmostEqual(step.anon_mib, 40.0)
        wrapped = player.sample_curve(pts, 15.0, interp="linear", loop=True)
        self.assertAlmostEqual(wrapped.anon_mib, 90.0)

    def test_invalid_curves_are_refused(self) -> None:
        bad_cases = [
            "anon_mib\n10\n",  # missing time_s
            "time_s\tanon_mb\n0\t10\n",  # unknown column typo
            "time_s\tanon_mib\n2.0\t10\n1.0\t20\n",  # decreasing time
            "time_s\tanon_mib\n1.0\t10\n1.0\t20\n",  # duplicate time
            "time_s\tanon_mib\n0.0\t-5.0\n",  # negative memory
            "time_s\tanon_mib\n0.0\tnan\n",  # NaN
            "# only comments\n",  # no data
        ]
        for idx, text in enumerate(bad_cases):
            p = self.tmp / f"bad_{idx}.tsv"
            p.write_text(text, encoding="utf-8")
            with self.assertRaises(ValueError, msg=f"case {idx} should fail"):
                player.load_curve(p)


def _poll_until(fn, *, timeout: float = 3.0, step: float = 0.05):
    """Poll fn() until it returns a truthy value or timeout expires; returns the last value."""
    deadline = time.monotonic() + timeout
    last = None
    while True:
        last = fn()
        if last:
            return last
        if time.monotonic() >= deadline:
            return last
        time.sleep(step)


class PlayerLiveTests(unittest.TestCase):
    """Lightweight live tests of player.py (<= 128 MiB, a few seconds)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="player-", dir=_test_root())
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_player_curve_anon_and_shmem_within_5_percent(self) -> None:
        curve = self.tmp / "curve.tsv"
        curve.write_text(
            "time_s\tanon_mib\tshmem_mib\n"
            "0.0\t40.0\t0.0\n"
            "0.3\t120.0\t48.0\n"
            "1.8\t120.0\t48.0\n"
            "2.1\t40.0\t0.0\n"
            "3.6\t40.0\t0.0\n",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [
                PYTHON,
                "-B",
                str(HERE / "player.py"),
                "--curve",
                str(curve),
                "--interp",
                "step",
                "--tick-ms",
                "50",
                "--work-dir",
                str(self.tmp),
            ]
        )
        try:
            def _at_high() -> dict[str, int] | None:
                rss = player.read_proc_rss_bytes(proc.pid)
                a = rss["RssAnon"] / player.MIB
                s = rss["RssShmem"] / player.MIB
                if abs(a - 120.0) <= 120.0 * 0.05 and abs(s - 48.0) <= 48.0 * 0.05:
                    return rss
                return None

            high = _poll_until(_at_high, timeout=2.5)
            self.assertIsNotNone(high, f"player never reached 120 MiB anon / 48 MiB shmem")

            def _at_low() -> dict[str, int] | None:
                rss = player.read_proc_rss_bytes(proc.pid)
                a = rss["RssAnon"] / player.MIB
                s = rss["RssShmem"] / player.MIB
                if abs(a - 40.0) <= 40.0 * 0.05 and s <= 1.0:
                    return rss
                return None

            low = _poll_until(_at_low, timeout=3.0)
            self.assertIsNotNone(low, f"player never dropped back to 40 MiB anon / 0 MiB shmem")
            rc = proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
        self.assertEqual(rc, 0)

    def test_player_file_cache_and_small_files_and_cleanup(self) -> None:
        p = player.Player(mode="total", work_dir=self.tmp)
        try:
            base = player.read_proc_rss_bytes()["RssFile"] / player.MIB
            p.apply(anon_mib=0.0, shmem_mib=0.0, file_mib=32.0, small_files=400)
            after = player.read_proc_rss_bytes()["RssFile"] / player.MIB
            delta = after - base
            self.assertLessEqual(abs(delta - 32.0), 32.0 * 0.05, f"file RSS delta={delta:.2f} MiB")
            self.assertEqual(p.small_files.count, 400)
            found_files = sum(1 for _ in (p._work_dir / "small_files").rglob("f_*"))
            self.assertEqual(found_files, 400)

            # Give back half of file cache and shrink small files.
            p.apply(anon_mib=0.0, shmem_mib=0.0, file_mib=0.0, small_files=100)
            after_drop = player.read_proc_rss_bytes()["RssFile"] / player.MIB
            self.assertLessEqual(abs(after_drop - base), 4.0, f"file RSS did not drop: {after_drop:.2f} vs {base:.2f}")
            found_after = sum(1 for _ in (p._work_dir / "small_files").rglob("f_*"))
            self.assertEqual(found_after, 100)
        finally:
            work_dir = p._work_dir
            p.close()
        self.assertFalse(work_dir.exists(), "player did not clean up its working directory")

    def test_player_refuses_tmpfs_for_file_mib(self) -> None:
        tmp_path = Path("/tmp")
        if player._filesystem_type(tmp_path) not in (player.TMPFS_MAGIC, player.RAMFS_MAGIC):
            return
        with tempfile.TemporaryDirectory(prefix="ten-yards-tmpfs-", dir=tmp_path) as d:
            p = player.Player(mode="total", work_dir=Path(d), allow_tmpfs_file=False)
            try:
                with self.assertRaises(RuntimeError):
                    p.apply(anon_mib=0.0, shmem_mib=0.0, file_mib=4.0, small_files=0)
            finally:
                p.close()

    def test_player_steady_growth(self) -> None:
        proc = subprocess.Popen(
            [
                PYTHON,
                "-B",
                str(HERE / "player.py"),
                "--grow-mib-per-sec",
                "80",
                "--start-mib",
                "20",
                "--max-mib",
                "100",
                "--hold-after",
                "0.6",
                "--tick-ms",
                "50",
            ]
        )
        try:
            def _at_peak() -> float | None:
                val = player.read_proc_rss_bytes(proc.pid)["RssAnon"] / player.MIB
                return val if abs(val - 100.0) <= 100.0 * 0.05 else None

            peak = _poll_until(_at_peak, timeout=3.0)
            self.assertIsNotNone(peak, "steady growth never reached 100 MiB within 5%")
            rc = proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
        self.assertEqual(rc, 0)

    def test_file_cache_pool_closes_fds_and_raises_nofile(self) -> None:
        # Lower soft RLIMIT_NOFILE in a child process first so raise_nofile_limit() actually raises it.
        child = subprocess.run(
            [
                PYTHON,
                "-B",
                "-c",
                "import resource, sys; "
                f"sys.path.insert(0, {str(HERE)!r}); import player; "
                "_, hard = resource.getrlimit(resource.RLIMIT_NOFILE); "
                "resource.setrlimit(resource.RLIMIT_NOFILE, (min(64, hard), hard)); "
                "before = resource.getrlimit(resource.RLIMIT_NOFILE)[0]; "
                "after, _ = player.raise_nofile_limit(); "
                "assert after > before, f'{before} -> {after}'",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(child.returncode, 0, child.stderr)

        pool = player.FileCachePool(self.tmp, chunk_bytes=256 * 1024)
        try:
            soft, hard = player.raise_nofile_limit()
            self.assertGreaterEqual(soft, min(hard, 65536))
            before_fds = len(os.listdir("/proc/self/fd"))
            # 24 chunks of 256 KiB = 6 MiB; closing os.open fd leaves only mmap's 1 fd per chunk (not 2).
            pool.set_target_bytes(24 * 256 * 1024)
            after_fds = len(os.listdir("/proc/self/fd"))
            self.assertLessEqual(after_fds - before_fds, 24, f"leaked extra fds: {after_fds - before_fds}")
        finally:
            pool.close()
        self.assertLessEqual(len(os.listdir("/proc/self/fd")) - before_fds, 1)

    def test_player_applies_last_curve_row(self) -> None:
        curve = self.tmp / "short.tsv"
        stats_path = self.tmp / "stats.jsonl"
        curve.write_text(
            "time_s\tanon_mib\n"
            "0.0\t24.0\n"
            "0.25\t64.0\n",
            encoding="utf-8",
        )
        res = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "player.py"),
                "--curve",
                str(curve),
                "--interp",
                "step",
                "--tick-ms",
                "100",
                "--stats-out",
                str(stats_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        rows = [json.loads(line) for line in stats_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertGreaterEqual(len(rows), 2)
        self.assertAlmostEqual(rows[-1]["target_anon_mib"], 64.0)
        self.assertLessEqual(abs(rows[-1]["rss_anon_mib"] - 64.0), 64.0 * 0.05)


# A live marker writes so many marks, however long a slow disk makes that. Only one that does not count
# would run until the duration ends, and then it has another number of marks.
MARKS = 15
MARKS_AND_END = ("--count", str(MARKS), "--duration", "300")


class SecondLook(threading.Thread):
    """Does what a canary does, at the same time and beside it, with code of its own: every 100 ms it
    computes for 3 ms and writes a line to the same disk. So a turn that is late here says that the
    computer held it up, and not the canary itself."""

    def __init__(self, path: Path) -> None:
        super().__init__(daemon=True)
        self.path = path
        self.turns: list[tuple[int, int]] = []
        self.ended = threading.Event()

    def __enter__(self) -> SecondLook:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.ended.set()
        self.join()

    def run(self) -> None:
        with open(self.path, "wb", buffering=0) as out:
            due = time.monotonic_ns()
            while not self.ended.is_set():
                due = max(due + INTERVAL_NS, time.monotonic_ns())
                while (left := due - time.monotonic_ns()) > 0:
                    time.sleep(left / 1e9)
                busy_until = time.thread_time_ns() + 3_000_000
                while time.thread_time_ns() < busy_until:
                    pass
                out.write(b"%d\n" % due)
                self.turns.append((due, time.monotonic_ns()))


def late_by_itself(marks: Path, turns: list[tuple[int, int]]) -> tuple[int, list[str]]:
    """How many marks were in time, and each late one that the computer does not explain. A mark may
    be late only by as much as a turn of SecondLook at the same time was late too. The wait after
    the last mark counts like one more."""
    lines = marks.read_text(encoding="utf-8").splitlines()
    rows = [[int(value) for value in line.split("\t")] for line in lines[2:-1]]
    end = dict(word.split("=") for word in lines[-1].split() if "=" in word)
    dones = [row[5] for row in rows[1:]] + [int(end["last_done_mono_ns"])]
    soft_ns = int(judge.DEFAULT_SOFT_MS * 1e6)
    # The judge counts from the mark before, so the first interval is a part of the limit.
    waits = [(f"mark {row[0]}", row[1], done, done - row[1] + INTERVAL_NS) for row, done in zip(rows, dones)]
    waits.append(("the end", dones[-1], int(end["end_mono_ns"]), int(end["end_mono_ns"]) - dones[-1]))
    late = [(what, start, done, wait - soft_ns) for what, start, done, wait in waits if wait > soft_ns]
    unexplained = []
    for what, start, done, too_long in late:
        held_up = max((stop - due for due, stop in turns if due <= done and stop >= start), default=0)
        if held_up < too_long:
            unexplained.append(f"{what}: {too_long / 1e6:.1f} ms too late, beside it {held_up / 1e6:.1f} ms")
    return len(rows) - len(late), unexplained


class LateByItselfTests(unittest.TestCase):
    """What explains a late canary, with made-up marks."""

    def judged(self, delays: dict[int, int], turns: list[tuple[int, int]]) -> tuple[str, int, list[str]]:
        with tempfile.TemporaryDirectory(prefix="late-", dir=_test_root()) as tmp:
            path = Path(tmp) / "marks.tsv"
            _write_synthetic_marks(path, mode="canary", mlock="no", count=MARKS, wake_delays_ns=delays)
            return str(judge.judge_marks(path, expected_mode="canary")["status"]), *late_by_itself(path, turns)

    def test_only_a_hold_up_at_the_same_time_and_as_long_explains_a_late_mark(self) -> None:
        def turn(at_ms: int, late_ms: int) -> tuple[int, int]:
            due = T0_MONO + at_ms * 1_000_000
            return due, due + late_ms * 1_000_000

        self.assertEqual(self.judged({}, []), ("in-time", MARKS, []))
        late = {5: 400_000_000}  # Due at 600 ms.
        for turns, explained in (
            ([turn(650, 350)], True),
            ([turn(300, 350)], True),
            ([turn(650, 200)], False),
            ([turn(100, 450)], False),
            ([turn(1200, 450)], False),
            ([turn(650, 4)], False),
            ([], False),
        ):
            status, in_time, unexplained = self.judged(late, turns)
            self.assertEqual((status, in_time, not unexplained), ("late", MARKS - 1, explained), turns)
        # A canary that is always late does not get through while the computer is slow now and then.
        status, in_time, unexplained = self.judged({mark: 400_000_000 for mark in range(MARKS)}, [turn(650, 350)])
        self.assertEqual((status, in_time), ("late", 0))
        self.assertGreater(len(unexplained), MARKS // 2)


class MarkerAndObserverLiveTests(unittest.TestCase):
    """Lightweight live tests of marker (both modes) and observer (~1.5 s)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="marker-", dir=_test_root())
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_marker_both_modes_separate_processes_zero_faults_and_flat_rss(self) -> None:
        proc = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "marker.py"),
                "--mode",
                "both",
                "--out-dir",
                str(self.tmp),
                "--interval-ms",
                "100",
                *MARKS_AND_END,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        mem_path = self.tmp / "marks_no_fsync.tsv"
        disk_path = self.tmp / "marks_fsync.tsv"
        self.assertTrue(mem_path.exists())
        self.assertTrue(disk_path.exists())

        # Verify distinct OS PIDs so fsync cannot block no-fsync.
        pid_mem = mem_path.read_text(encoding="utf-8").splitlines()[0]
        pid_disk = disk_path.read_text(encoding="utf-8").splitlines()[0]
        self.assertNotEqual(pid_mem.split("pid=")[1].split()[0], pid_disk.split("pid=")[1].split()[0])

        for expected_mode, path in (("no-fsync", mem_path), ("fsync", disk_path)):
            res = judge.judge_marks(path, expected_mode=expected_mode)
            self.assertEqual(res["unknown_reasons"], [], f"{expected_mode}: {res['unknown_reasons']}")
            stats = res["stats"]
            self.assertIsNotNone(stats)
            self.assertEqual(stats["count"], MARKS)  # type: ignore[index]
            self.assertEqual(stats["mlock"], "yes")  # type: ignore[index]
            self.assertEqual(stats["majflt_delta"], 0)  # type: ignore[index]
            self.assertLessEqual(stats["minflt_delta"], 2)  # type: ignore[index]
            self.assertLessEqual(
                stats["rss_end_kib"] - stats["rss_start_kib"],  # type: ignore[index]
                64,
                f"marker RSS grew in {expected_mode}: {stats}",
            )

    def test_observer_captures_intact_kernel_and_journal(self) -> None:
        proc = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "observe.py"),
                "--out-dir",
                str(self.tmp),
                "--interval-ms",
                "200",
                "--duration",
                "0.8",
                "--no-watch-oomd",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        kres = judge.judge_kernel(self.tmp / "kernel.jsonl")
        self.assertTrue(kres["ok"], kres["unknown_reasons"])
        self.assertGreaterEqual(kres["sample_count"], 2)
        self.assertIsNotNone(kres["host"]["mem_total_kib"])  # type: ignore[index]
        self.assertIsNotNone(kres["host"]["workingset_refault_file_delta"])  # type: ignore[index]
        self.assertIsNotNone(kres["host"]["pgmajfault_delta"])  # type: ignore[index]
        jpath = self.tmp / "journal.jsonl"
        self.assertTrue(jpath.exists())
        jlines = jpath.read_text(encoding="utf-8").splitlines()
        self.assertEqual(json.loads(jlines[0])["_meta"], "start")
        self.assertEqual(json.loads(jlines[-1])["_meta"], "end")

    def test_canary_runs_unlocked_records_cgroup_and_cleans_backing_file(self) -> None:
        # A round in which hardly a mark was in time says nothing about the canary, only about the
        # computer. A canary that is late by itself is wrong in every round.
        for _ in range(3):
            res, in_time = self.canary_round()
            if in_time > MARKS // 2:
                break
        self.assertGreater(in_time, MARKS // 2, res)
        self.assertEqual(res["stats"]["count"], MARKS)  # type: ignore[index]
        self.assertEqual(res["stats"]["mlock"], "no")  # type: ignore[index]
        self.assertIsNotNone(res["stats"]["cgroup"])  # type: ignore[index]
        # Linux fault-around maps 16 contiguous pages (64 KiB) per minor fault -> ~1 minflt and +64 KiB RSS per tick.
        self.assertGreaterEqual(res["stats"]["minflt_delta"], 10, res)  # type: ignore[index]
        self.assertGreaterEqual(
            res["stats"]["rss_end_kib"] - res["stats"]["rss_start_kib"],  # type: ignore[index]
            512,
            res,
        )

    def canary_round(self) -> tuple[dict[str, object], int]:
        with SecondLook(self.tmp / "second_look") as beside:
            proc = subprocess.run(
                [
                    PYTHON,
                    "-B",
                    str(HERE / "marker.py"),
                    "--mode",
                    "all",
                    "--out-dir",
                    str(self.tmp),
                    "--interval-ms",
                    "100",
                    *MARKS_AND_END,
                    "--canary-mib",
                    "4",
                    "--work-ms",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        can_path = self.tmp / "marks_canary.tsv"
        self.assertTrue(can_path.exists())
        # Temporary canary backing file must be cleaned up.
        self.assertEqual(list(self.tmp.glob(".canary_data_*.bin")), [])

        hdr = can_path.read_text(encoding="utf-8").splitlines()[0]
        self.assertIn("mode=canary", hdr)
        self.assertIn("mlock=no", hdr)
        self.assertIn("cgroup=", hdr)
        if marker.user_systemd_available():
            self.assertIn("app.slice", hdr)

        res = judge.judge_marks(can_path, expected_mode="canary")
        self.assertEqual(res["unknown_reasons"], [], res)
        in_time, unexplained = late_by_itself(can_path, beside.turns)
        self.assertEqual(unexplained, [], res)
        self.assertEqual(res["status"], "in-time" if in_time == MARKS else "late", res)
        return res, in_time

    def test_canary_work_uses_thread_cpu_clock_under_stop_cont(self) -> None:
        # Needs no user systemd bus: stop/continue the canary (20% duty cycle) and verify it still
        # burns ~50 ms of thread CPU per mark (wall-clock bug drops to ~10 ms) and is judged late.
        binary = marker.ensure_marker_binary()
        out_path = self.tmp / "canary_stopcont.tsv"
        cfile = self.tmp / "canary_stopcont.bin"
        proc = subprocess.Popen(
            [
                str(binary),
                "--mode",
                "canary",
                "--out",
                str(out_path),
                "--canary-file",
                str(cfile),
                "--canary-mib",
                "1",
                "--work-ms",
                "50",
                "--duration-ms",
                "3000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        done = 0
        status = 0
        usage = None
        try:
            while not done:
                time.sleep(0.01)
                try:
                    os.kill(proc.pid, signal.SIGSTOP)
                except ProcessLookupError:
                    pass
                time.sleep(0.04)
                try:
                    os.kill(proc.pid, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                done, status, usage = os.wait4(proc.pid, os.WNOHANG)
        finally:
            if not done:
                try:
                    os.kill(proc.pid, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                proc.terminate()
                proc.wait(timeout=5)
            else:
                proc.returncode = os.waitstatus_to_exitcode(status)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
            if cfile.exists():
                cfile.unlink()

        self.assertEqual(proc.returncode, 0)
        res = judge.judge_marks(out_path, expected_mode="canary")
        self.assertEqual(res["unknown_reasons"], [], res)
        self.assertEqual(res["status"], "late", res)
        count = int(res["stats"]["count"])  # type: ignore[index]
        self.assertGreater(count, 0)
        assert usage is not None
        cpu_ms_per_mark = 1000.0 * (usage.ru_utime + usage.ru_stime) / count
        self.assertGreaterEqual(cpu_ms_per_mark, 35.0, f"cpu_ms_per_mark={cpu_ms_per_mark:.1f}ms (count={count})")

    def test_fsync_and_canary_refuse_tmpfs_on_dev_shm(self) -> None:
        shm = Path("/dev/shm")
        self.assertIn(
            player._filesystem_type(shm),
            (player.TMPFS_MAGIC, player.RAMFS_MAGIC),
            "/dev/shm should be tmpfs on Linux",
        )
        tag = f"sandyard-refused-{os.getpid()}"
        # 1. fsync single mode writing to /dev/shm -> refused before creating file.
        fsync_out = shm / f"{tag}-fsync.tsv"
        res_fsync = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "marker.py"),
                "--mode",
                "fsync",
                "--out",
                str(fsync_out),
                "--duration",
                "0.5",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_fsync.returncode, 0)
        self.assertIn("tmpfs", res_fsync.stderr)
        self.assertIn("fsync", res_fsync.stderr)
        self.assertFalse(fsync_out.exists())

        # 2. both mode writing into a subdir under /dev/shm -> refused before creating subdir.
        both_dir = shm / f"{tag}-both"
        res_both = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "marker.py"),
                "--mode",
                "both",
                "--out-dir",
                str(both_dir),
                "--duration",
                "0.5",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_both.returncode, 0)
        self.assertIn("tmpfs", res_both.stderr)
        self.assertFalse(both_dir.exists())

        # 3. canary backing file on /dev/shm -> refused before creating file.
        canary_bin = shm / f"{tag}-canary.bin"
        res_can = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "marker.py"),
                "--mode",
                "canary",
                "--out",
                str(self.tmp / "c.tsv"),
                "--canary-file",
                str(canary_bin),
                "--duration",
                "0.5",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_can.returncode, 0)
        self.assertIn("tmpfs", res_can.stderr)
        self.assertIn("canary", res_can.stderr)
        self.assertFalse(canary_bin.exists())

        # 4. Symlink on disk pointing to a target in /dev/shm -> resolved and refused.
        link_out = self.tmp / "fsync_link.tsv"
        link_target = shm / f"{tag}-link-target.tsv"
        os.symlink(link_target, link_out)
        res_link = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "marker.py"),
                "--mode",
                "fsync",
                "--out",
                str(link_out),
                "--duration",
                "0.5",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_link.returncode, 0)
        self.assertIn("tmpfs", res_link.stderr)
        self.assertFalse(link_target.exists())

    def test_observe_reads_leaf_memory_stat_not_stale_outer(self) -> None:
        # Build a synthetic cgroup v2 hierarchy where outer slice and yard memory.stat are stale
        # (like Linux 7.0 rstat lag), while leaf `main/memory.stat` and `memory.current` are fresh.
        slice_dir = self.tmp / "sandyard.slice"
        yard1 = slice_dir / "sandyard-run1.service"
        yard2 = slice_dir / "sandyard-run2.service"
        (yard1 / "main").mkdir(parents=True)
        (yard1 / ".control").mkdir()  # transient empty dir simulating a cleanup group vanishing mid-read
        (yard2 / "main").mkdir(parents=True)
        probe = slice_dir / "sandyard-probe:1.service"
        probe.mkdir(parents=True)

        stale = "".join(f"{k} 77\n" for k in sorted(observe.MEM_STAT_KEYS))
        mib = player.MIB
        (slice_dir / "memory.stat").write_text(stale, encoding="utf-8")
        (slice_dir / "memory.current").write_text(f"{325 * mib}\n", encoding="utf-8")
        (slice_dir / "memory.max").write_text(f"{7680 * mib}\n", encoding="utf-8")
        (slice_dir / "memory.events").write_text("oom 0\noom_kill 0\n", encoding="utf-8")

        def write_yard(yard: Path, anon_mib: int, own_mib: int) -> None:
            (yard / "memory.stat").write_text(stale, encoding="utf-8")
            (yard / "memory.current").write_text(f"{(anon_mib + own_mib) * mib}\n", encoding="utf-8")
            (yard / "cgroup.events").write_text("populated 1\n", encoding="utf-8")
            (yard / "memory.events").write_text("oom 0\n", encoding="utf-8")
            (yard / "memory.events.local").write_text("oom 0\n", encoding="utf-8")
            (yard / "main" / "cgroup.events").write_text("populated 1\n", encoding="utf-8")
            (yard / "main" / "memory.current").write_text(f"{anon_mib * mib}\n", encoding="utf-8")
            (yard / "main" / "memory.stat").write_text(
                f"anon {anon_mib * mib}\nshmem 0\nfile {2 * mib}\nactive_file {mib}\n"
                f"inactive_file {mib}\nkernel {mib}\nslab_reclaimable 0\nslab_unreclaimable 0\n",
                encoding="utf-8",
            )

        write_yard(yard1, 200, 1)
        write_yard(yard2, 120, 2)
        (probe / "memory.current").write_text(f"{1 * mib}\n", encoding="utf-8")
        (probe / "memory.stat").write_text(f"anon {1 * mib}\nfile 0\nkernel 0\n", encoding="utf-8")

        sl, yards = observe.read_slice_and_yards(slice_dir)
        self.assertEqual(sorted(yards.keys()), ["sandyard-run1.service", "sandyard-run2.service"])
        # Both yards must report fresh leaf anon (200 MiB and 120 MiB), never stale outer 77.
        self.assertEqual(yards["sandyard-run1.service"]["memory_stat"]["anon"], 200 * mib)  # type: ignore[index]
        self.assertEqual(yards["sandyard-run1.service"]["memory_own"], 1 * mib)
        self.assertEqual(yards["sandyard-run2.service"]["memory_stat"]["anon"], 120 * mib)  # type: ignore[index]
        self.assertEqual(yards["sandyard-run2.service"]["memory_own"], 2 * mib)
        # Slice memory_stat must sum leaves across all child groups (200 + 120 + 1 = 321 MiB), not stale 77.
        self.assertEqual(sl["memory_stat"]["anon"], 321 * mib)  # type: ignore[index]
        # Slice own = yard1 own (1) + yard2 own (2) + slice residual (325 - (201 + 122 + 1) = 1) = 4 MiB.
        self.assertEqual(sl["memory_own"], 4 * mib)

        # Fallback when a yard has no inner subgroup yet (yard itself is a leaf, subtree_control has no memory).
        leaf_yard = slice_dir / "sandyard-new.service"
        leaf_yard.mkdir()
        (leaf_yard / "cgroup.subtree_control").write_text("", encoding="utf-8")
        (leaf_yard / "cgroup.events").write_text("populated 1\n", encoding="utf-8")
        (leaf_yard / "memory.current").write_text(f"{10 * mib}\n", encoding="utf-8")
        (leaf_yard / "memory.stat").write_text(f"anon {8 * mib}\nfile 0\nkernel 0\n", encoding="utf-8")
        _, yards2 = observe.read_slice_and_yards(slice_dir)
        self.assertEqual(yards2["sandyard-new.service"]["memory_stat"]["anon"], 8 * mib)  # type: ignore[index]
        self.assertEqual(yards2["sandyard-new.service"]["memory_own"], 0)

        # Yard whose only inner group vanished during a look (subtree_control delegates memory):
        # must NOT fall back to stale outer memory.stat (7777).
        ending_yard = slice_dir / "sandyard-ending.service"
        (ending_yard / "main").mkdir(parents=True)  # empty dir simulating main vanishing mid-read
        (ending_yard / "cgroup.subtree_control").write_text("cpu memory pids\n", encoding="utf-8")
        (ending_yard / "cgroup.events").write_text("populated 0\n", encoding="utf-8")
        (ending_yard / "memory.current").write_text("0\n", encoding="utf-8")
        (ending_yard / "memory.stat").write_text(
            "".join(f"{k} 7777\n" for k in sorted(observe.MEM_STAT_KEYS)), encoding="utf-8"
        )
        # Residual case: main vanished but outer yard still has 2 MiB charged to dying subgroup.
        residual_yard = slice_dir / "sandyard-residual.service"
        residual_yard.mkdir()
        (residual_yard / "cgroup.subtree_control").write_text("memory\n", encoding="utf-8")
        (residual_yard / "cgroup.events").write_text("populated 0\n", encoding="utf-8")
        (residual_yard / "memory.current").write_text(f"{2 * mib}\n", encoding="utf-8")
        (residual_yard / "memory.stat").write_text(
            "".join(f"{k} 7777\n" for k in sorted(observe.MEM_STAT_KEYS)), encoding="utf-8"
        )
        _, yards3 = observe.read_slice_and_yards(slice_dir)
        self.assertEqual(yards3["sandyard-ending.service"]["memory_stat"]["anon"], 0)  # type: ignore[index]
        self.assertEqual(yards3["sandyard-ending.service"]["memory_own"], 0)
        self.assertEqual(yards3["sandyard-residual.service"]["memory_stat"]["anon"], 0)  # type: ignore[index]
        self.assertEqual(yards3["sandyard-residual.service"]["memory_own"], 2 * mib)

        # Slice whose last yard vanished while subtree_control delegates memory must also not return stale 7777.
        empty_slice = self.tmp / "sandyard-empty.slice"
        empty_slice.mkdir()
        (empty_slice / "cgroup.subtree_control").write_text("memory pids\n", encoding="utf-8")
        (empty_slice / "memory.current").write_text("0\n", encoding="utf-8")
        (empty_slice / "memory.stat").write_text(
            "".join(f"{k} 7777\n" for k in sorted(observe.MEM_STAT_KEYS)), encoding="utf-8"
        )
        sl_empty, _ = observe.read_slice_and_yards(empty_slice)
        self.assertEqual(sl_empty["memory_stat"]["anon"], 0)  # type: ignore[index]
        self.assertEqual(sl_empty["memory_own"], 0)


class JudgeTests(unittest.TestCase):
    """Deterministic tests of every failure mode and quiet baseline in judge.py."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="judge-", dir=_test_root())
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_judge_cli(
        self, *extra: str, expect_seconds: float = 10.0, expect_yards: int = 10
    ) -> tuple[int, dict[str, object]]:
        res = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "judge.py"),
                "--dir",
                str(self.tmp),
                "--expect-seconds",
                str(expect_seconds),
                "--expect-yards",
                str(expect_yards),
                "--json",
                *extra,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode, json.loads(res.stdout)

    def test_quiet_record_is_judged_good(self) -> None:
        _build_quiet_run(self.tmp)
        rc, rep = self._run_judge_cli(expect_yards=10)
        self.assertEqual(rc, 0, rep)
        self.assertEqual(rep["verdict"], "good")
        self.assertEqual(rep["timing"], "in-time")
        self.assertEqual(rep["ended_yards"], [])
        self.assertEqual(rep["outside_stopped"], [])
        self.assertEqual(len(rep["yards_seen"]), 10)
        self.assertEqual(rep["max_concurrent_yards"], 10)

    def test_quiet_baseline_without_yards_is_judged_good(self) -> None:
        _build_quiet_run(self.tmp)
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, yards_per_sample={})
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc, rep = self._run_judge_cli(expect_yards=0)
        self.assertEqual(rc, 0, rep)
        self.assertEqual(rep["verdict"], "good")
        self.assertEqual(rep["yards_seen"], [])

    def test_gap_in_marks_is_unknown(self) -> None:
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=50, skip_seqs={12})
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        self.assertEqual(rep["timing"], "unknown")
        codes = {r["code"] for r in rep["unknown_reasons"]}
        self.assertIn("marks-gap", codes)

    def test_renumbered_gap_in_marks_is_unknown(self) -> None:
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=50,
            skip_seqs={12, 13, 14},
            renumber_after_skip=True,
        )
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        codes = {r["code"] for r in rep["unknown_reasons"]}
        self.assertIn("marks-gap", codes)

    def test_mark_written_late_over_hard_limit_is_bad(self) -> None:
        _build_quiet_run(self.tmp)
        # Single mark wakes 1.1s late (> 1000 ms hard limit).
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=100, wake_delays_ns={40: 1_100_000_000})
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 1)
        self.assertEqual(rep["verdict"], "bad")
        self.assertEqual(rep["timing"], "late")
        codes = {r["code"] for r in rep["bad_reasons"]}
        self.assertIn("marks-over-hard-limit", codes)

    def test_last_mark_slow_fsync_is_caught_as_late(self) -> None:
        _build_quiet_run(self.tmp)
        # Only the very last mark's fsync stalls for 1.2s; must still be caught via # end last_write_ns.
        _write_synthetic_marks(self.tmp / "marks_fsync.tsv", mode="fsync", count=100, write_durations_ns={99: 1_200_000_000})
        rc, rep = self._run_judge_cli("--decide", "both")
        self.assertEqual(rc, 1)
        self.assertEqual(rep["verdict"], "bad")
        self.assertEqual(rep["timing"], "late")

        # With --decide no-fsync, overall is good while fsync track still reports late.
        rc2, rep2 = self._run_judge_cli("--decide", "no-fsync")
        self.assertEqual(rc2, 0)
        self.assertEqual(rep2["verdict"], "good")
        self.assertEqual(rep2["marks"]["fsync"]["status"], "late")

    def test_soft_limit_99_percent_boundary(self) -> None:
        _build_quiet_run(self.tmp)
        # 1 out of 100 marks at 250 ms (99.0% within 200 ms, 0 > 1000 ms) -> in-time.
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=100, wake_delays_ns={10: 150_000_000})
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 0, rep)

        # 2 out of 100 marks at 250 ms (98.0% < 99.0%) -> late.
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=100,
            wake_delays_ns={10: 150_000_000, 20: 150_000_000},
        )
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 1)
        self.assertEqual(rep2["timing"], "late")
        codes = {r["code"] for r in rep2["bad_reasons"]}
        self.assertIn("marks-over-soft-limit", codes)

    def test_clock_jumps_are_unknown(self) -> None:
        # 1. Monotonic backwards
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=30, backwards_seq=15)
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        self.assertIn("clock-backwards", {r["code"] for r in rep["unknown_reasons"]})

        # 2. Boottime diverges from monotonic (suspend / VM stall)
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=30,
            boot_offsets_ns={i: 2_000_000_000 for i in range(15, 30)},
        )
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 2)
        self.assertEqual(rep2["verdict"], "unknown")
        self.assertIn("clock-suspend-or-jump", {r["code"] for r in rep2["unknown_reasons"]})

        # 3. Wall clock jumps (NTP step)
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=30,
            wall_offsets_ns={i: 10_000_000_000 for i in range(15, 30)},
        )
        rc3, rep3 = self._run_judge_cli()
        self.assertEqual(rc3, 2)
        self.assertEqual(rep3["verdict"], "unknown")
        self.assertIn("clock-wall-jump", {r["code"] for r in rep3["unknown_reasons"]})

    def test_cut_off_files_are_unknown(self) -> None:
        # 1. Marks file missing # end footer
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=30, omit_end=True)
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        self.assertIn("marks-truncated", {r["code"] for r in rep["unknown_reasons"]})

        # 2. Marks file missing trailing newline (cut mid-line)
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(self.tmp / "marks_fsync.tsv", mode="fsync", count=30, truncate_newline=True)
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 2)
        self.assertIn("marks-truncated", {r["code"] for r in rep2["unknown_reasons"]})

        # 3. Kernel file cut off (missing end record)
        _build_quiet_run(self.tmp)
        _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=10, omit_end=True)
        rc3, rep3 = self._run_judge_cli()
        self.assertEqual(rc3, 2)
        self.assertIn("kernel-truncated", {r["code"] for r in rep3["unknown_reasons"]})

        # 4. Journal file cut off (missing _meta end)
        _build_quiet_run(self.tmp)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], omit_end=True)
        rc4, rep4 = self._run_judge_cli()
        self.assertEqual(rc4, 2)
        self.assertIn("journal-truncated", {r["code"] for r in rep4["unknown_reasons"]})

    def test_yard_ended_by_hand_is_found(self) -> None:
        _build_quiet_run(self.tmp)
        # sandyard-run4.service disappears at sample 10 and journal shows manual stop.
        yards_by_sample: dict[int, dict[str, dict[str, object]]] = {}
        for s in range(20):
            row = {}
            for i in range(1, 11):
                unit = f"sandyard-run{i}.service"
                if i == 4 and s >= 10:
                    continue
                row[unit] = _mk_yard(cgroup_ino=1000 + i, memory_mib=100)
            yards_by_sample[s] = row
        _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, yards_per_sample=yards_by_sample)
        stop_us = (T0_MONO + 5_000_000_000) // 1000
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[
                {
                    "SYSLOG_IDENTIFIER": "systemd",
                    "USER_UNIT": "sandyard-run4.service",
                    "__MONOTONIC_TIMESTAMP": str(stop_us),
                    "MESSAGE": "Stopping sandyard-run4.service...",
                },
                {
                    "SYSLOG_IDENTIFIER": "systemd",
                    "USER_UNIT": "sandyard-run4.service",
                    "__MONOTONIC_TIMESTAMP": str(stop_us + 50_000),
                    "MESSAGE": "Stopped sandyard-run4.service.",
                },
            ],
        )
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 1)
        self.assertEqual(rep["verdict"], "bad")
        self.assertEqual(len(rep["ended_yards"]), 1)
        ended = rep["ended_yards"][0]
        self.assertEqual(ended["unit"], "sandyard-run4.service")
        self.assertEqual(ended["cause"], "stopped-by-hand")
        self.assertAlmostEqual(ended["ended_at_s"], 5.0, places=2)

    def test_yard_killed_with_sigkill_and_oom_classification(self) -> None:
        _build_quiet_run(self.tmp)
        stop_us = (T0_MONO + 3_000_000_000) // 1000
        # 1. Yard killed by hand with SIGKILL (no OOM)
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[
                {
                    "SYSLOG_IDENTIFIER": "systemd",
                    "USER_UNIT": "sandyard-run7.service",
                    "UNIT_RESULT": "signal",
                    "__MONOTONIC_TIMESTAMP": str(stop_us),
                    "MESSAGE": "sandyard-run7.service: Main process exited, code=killed, status=9/KILL",
                }
            ],
        )
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 1)
        self.assertEqual(rep["ended_yards"][0]["unit"], "sandyard-run7.service")
        self.assertEqual(rep["ended_yards"][0]["cause"], "killed-signal")

        # 2. Expected single greedy yard ended: passes only when the exact unit is named.
        rc_wrong, rep_wrong = self._run_judge_cli("--expected-ended", "sandyard-run10.service")
        self.assertEqual(rc_wrong, 1, rep_wrong)
        codes_wrong = {r["code"] for r in rep_wrong["bad_reasons"]}
        self.assertIn("unexpected-yard-ended", codes_wrong)
        self.assertIn("expected-yard-not-ended", codes_wrong)

        rc_exp, rep_exp = self._run_judge_cli("--expected-ended", "sandyard-run7.service")
        self.assertEqual(rc_exp, 0, rep_exp)
        self.assertEqual(rep_exp["verdict"], "good")

    def test_missing_or_unreadable_journal_is_unknown(self) -> None:
        _build_quiet_run(self.tmp)
        (self.tmp / "journal.jsonl").unlink()
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        self.assertIn("journal-missing", {r["code"] for r in rep["unknown_reasons"]})

        # Unreadable system journal -> unknown (cannot prove nothing outside died)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], system_readable=False)
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 2)
        self.assertEqual(rep2["verdict"], "unknown")
        self.assertIn("journal-system-unreadable", {r["code"] for r in rep2["unknown_reasons"]})

    def test_outside_process_stopped_is_bad(self) -> None:
        # 1. systemd-oomd kills outside app
        _build_quiet_run(self.tmp)
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[
                {
                    "SYSLOG_IDENTIFIER": "systemd-oomd",
                    "_SYSTEMD_UNIT": "systemd-oomd.service",
                    "__MONOTONIC_TIMESTAMP": str((T0_MONO + 2_000_000_000) // 1000),
                    "MESSAGE": "Killed /user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox.scope due to memory pressure",
                }
            ],
        )
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 1)
        self.assertEqual(rep["verdict"], "bad")
        self.assertEqual(rep["outside_stopped"][0]["source"], "outside-oomd-kill")

        # 2. Kernel OOM killer kills outside process
        _build_quiet_run(self.tmp)
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[
                {
                    "_TRANSPORT": "kernel",
                    "SYSLOG_IDENTIFIER": "kernel",
                    "__MONOTONIC_TIMESTAMP": str((T0_MONO + 2_000_000_000) // 1000),
                    "MESSAGE": "Out of memory: Killed process 4242 (firefox) total-vm:2000000kB, anon-rss:900000kB",
                }
            ],
        )
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 1)
        self.assertEqual(rep2["verdict"], "bad")
        self.assertEqual(rep2["outside_stopped"][0]["source"], "outside-kernel-oom")

        # 3. Watched desktop process stops in kernel.jsonl
        _build_quiet_run(self.tmp)
        watched = {
            s: {
                "systemd-oomd": {"kind": "system-unit", "unit": "systemd-oomd.service", "alive": True},
                "browser": {"kind": "pid", "pid": 4242, "alive": s < 10},
            }
            for s in range(20)
        }
        _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, watched_per_sample=watched)
        rc3, rep3 = self._run_judge_cli()
        self.assertEqual(rc3, 1)
        self.assertEqual(rep3["verdict"], "bad")
        self.assertEqual(rep3["outside_stopped"][0]["source"], "outside-watched-stopped")

    def test_marker_self_interference_is_unknown(self) -> None:
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=30, majflt_delta=2)
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        self.assertIn("marker-page-fault", {r["code"] for r in rep["unknown_reasons"]})

        _build_quiet_run(self.tmp)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=30,
            rss_start_kib=2620,
            rss_end_kib=6000,
        )
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 2)
        self.assertEqual(rep2["verdict"], "unknown")
        self.assertIn("marker-memory-growth", {r["code"] for r in rep2["unknown_reasons"]})

    def test_oom_causes_and_vanished_yard_classification(self) -> None:
        # 1. Yard ended by own limit (oom_local > 0)
        _build_quiet_run(self.tmp)
        yards_by_sample: dict[int, dict[str, dict[str, object]]] = {}
        for s in range(20):
            if s < 10:
                yards_by_sample[s] = {
                    "sandyard-own.service": _mk_yard(
                        memory_mib=100,
                        memory_events=_mk_mem_events(
                            oom=1 if s == 9 else 0,
                            oom_kill=1 if s == 9 else 0,
                            oom_group_kill=1 if s == 9 else 0,
                        ),
                        memory_events_local=_mk_mem_events(oom=1 if s == 9 else 0),
                    )
                }
            else:
                yards_by_sample[s] = {}
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, yards_per_sample=yards_by_sample)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc, rep = self._run_judge_cli(expect_yards=1)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["ended_yards"][0]["cause"], "oom-own")

        # 2. Yard ended by shared limit (oom_local == 0, oom_group_kill > 0, slice oom delta > 0)
        _build_quiet_run(self.tmp)
        yards_shared: dict[int, dict[str, dict[str, object]]] = {}
        slice_ev: dict[int, dict[str, int]] = {}
        for s in range(20):
            slice_ev[s] = _mk_mem_events(oom=1 if s >= 9 else 0)
            if s < 10:
                yards_shared[s] = {
                    "sandyard-shared.service": _mk_yard(
                        memory_mib=100,
                        memory_events=_mk_mem_events(
                            oom_kill=1 if s == 9 else 0,
                            oom_group_kill=1 if s == 9 else 0,
                        ),
                    )
                }
            else:
                yards_shared[s] = {}
        since_w, until_w = _write_synthetic_kernel(
            self.tmp / "kernel.jsonl",
            samples=20,
            yards_per_sample=yards_shared,
            slice_events_per_sample=slice_ev,
        )
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc2, rep2 = self._run_judge_cli(expect_yards=1)
        self.assertEqual(rc2, 1)
        self.assertEqual(rep2["ended_yards"][0]["cause"], "oom-shared")

        # 3. Yard ended by systemd-oomd
        _build_quiet_run(self.tmp)
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[
                {
                    "SYSLOG_IDENTIFIER": "systemd-oomd",
                    "_SYSTEMD_UNIT": "systemd-oomd.service",
                    "__MONOTONIC_TIMESTAMP": str((T0_MONO + 2_000_000_000) // 1000),
                    "MESSAGE": "Killed /user.slice/user-1000.slice/user@1000.service/sandyard.slice/sandyard-run2.service due to memory pressure",
                }
            ],
        )
        rc3, rep3 = self._run_judge_cli()
        self.assertEqual(rc3, 1)
        self.assertEqual(rep3["outside_stopped"], [])
        self.assertEqual(rep3["ended_yards"][0]["unit"], "sandyard-run2.service")
        self.assertEqual(rep3["ended_yards"][0]["cause"], "oom-guard")

        # 4. Yard vanished from cgroups without OOM or journal message
        _build_quiet_run(self.tmp)
        yards_vanished: dict[int, dict[str, dict[str, object]]] = {
            s: ({"sandyard-gone.service": _mk_yard(memory_mib=80)} if s < 10 else {})
            for s in range(20)
        }
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, yards_per_sample=yards_vanished)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc4, rep4 = self._run_judge_cli(expect_yards=1)
        self.assertEqual(rc4, 1)
        self.assertEqual(rep4["ended_yards"][0]["unit"], "sandyard-gone.service")
        self.assertEqual(rep4["ended_yards"][0]["cause"], "vanished")

    def test_unlocked_marker_is_unknown_unless_explicitly_allowed(self) -> None:
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=100, mlock="no")
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertIn("marker-not-locked", {r["code"] for r in rep["unknown_reasons"]})
        rc2, rep2 = self._run_judge_cli("--allow-unlocked-marker")
        self.assertEqual(rc2, 0, rep2)

    def test_window_alignment_duration_and_journal_window_checks(self) -> None:
        # 1. Marker starts 5s late -> window-mismatch
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=100, start_offset_ns=5_000_000_000
        )
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        self.assertIn("window-mismatch", {r["code"] for r in rep["unknown_reasons"]})

        # 1b. Both markers start 5s late together (aligned with each other, misaligned against kernel.jsonl).
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=100, start_offset_ns=5_000_000_000
        )
        _write_synthetic_marks(
            self.tmp / "marks_fsync.tsv", mode="fsync", count=100, start_offset_ns=5_000_000_000
        )
        rc1b, rep1b = self._run_judge_cli()
        self.assertEqual(rc1b, 2)
        self.assertEqual(rep1b["verdict"], "unknown")
        self.assertIn("window-mismatch", {r["code"] for r in rep1b["unknown_reasons"]})
        self.assertTrue(
            any("kernel.jsonl" in r["detail"] for r in rep1b["unknown_reasons"]),
            rep1b["unknown_reasons"],
        )

        # 2. Marker ends early (5s instead of 10s) -> marks-too-short + window-mismatch
        _build_quiet_run(self.tmp)
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=50)
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 2)
        codes2 = {r["code"] for r in rep2["unknown_reasons"]}
        self.assertIn("marks-too-short", codes2)
        self.assertIn("window-mismatch", codes2)

        # 3. Observer stops early (4s instead of 10s) -> kernel-too-short
        _build_quiet_run(self.tmp)
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=8)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc3, rep3 = self._run_judge_cli()
        self.assertEqual(rc3, 2)
        self.assertIn("kernel-too-short", {r["code"] for r in rep3["unknown_reasons"]})

        # 4. Stale journal from an earlier run -> journal-window-mismatch
        _build_quiet_run(self.tmp)
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[],
            since_wall_ns=T0_WALL - 60_000_000_000,
            until_wall_ns=T0_WALL - 50_000_000_000,
        )
        rc4, rep4 = self._run_judge_cli()
        self.assertEqual(rc4, 2)
        self.assertIn("journal-window-mismatch", {r["code"] for r in rep4["unknown_reasons"]})

        # 5. Missing --expect-seconds is refused
        res_missing = subprocess.run(
            [PYTHON, "-B", str(HERE / "judge.py"), "--dir", str(self.tmp)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_missing.returncode, 3)

    def test_stalled_observer_is_unknown(self) -> None:
        # 1. Stall between two samples: interval_ms=500 -> max allowed gap is 2s; stall 3s before sample 10.
        _build_quiet_run(self.tmp)
        since_w, until_w = _write_synthetic_kernel(
            self.tmp / "kernel.jsonl", samples=20, interval_ms=500, stall_before_sample=(10, 3_000_000_000)
        )
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2)
        self.assertEqual(rep["verdict"], "unknown")
        self.assertIn("kernel-stalled", {r["code"] for r in rep["unknown_reasons"]})

        # 2. Stall between the last sample and the end record -> also kernel-stalled.
        _build_quiet_run(self.tmp)
        since_w2, until_w2 = _write_synthetic_kernel(
            self.tmp / "kernel.jsonl", samples=14, interval_ms=500, tail_gap_ns=3_000_000_000
        )
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w2, until_wall_ns=until_w2)
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 2)
        self.assertEqual(rep2["verdict"], "unknown")
        self.assertIn("kernel-stalled", {r["code"] for r in rep2["unknown_reasons"]})
        self.assertTrue(
            any("before end" in r["detail"] for r in rep2["unknown_reasons"]),
            rep2["unknown_reasons"],
        )

    def test_report_prints_limits(self) -> None:
        _build_quiet_run(self.tmp)
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 0)
        text = judge.format_report(rep)
        self.assertIn("limits:", text)
        self.assertIn("expect_seconds=10.0s", text)
        self.assertIn("soft=200ms", text)
        self.assertIn("hard=1000ms", text)
        self.assertIn("worst_60s=", text)

    def test_tail_stall_before_sigterm_is_counted_as_late(self) -> None:
        _build_quiet_run(self.tmp, seconds=10)
        # Marker wrote 50 marks (5s), stalled for 5s, and then received SIGTERM (# end).
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=50,
            tail_stall_ns=5_000_000_000,
        )
        rc, rep = self._run_judge_cli(expect_seconds=10.0)
        self.assertEqual(rc, 1, rep)
        self.assertEqual(rep["verdict"], "bad")
        self.assertEqual(rep["timing"], "late")
        self.assertIn("marks-over-hard-limit", {r["code"] for r in rep["bad_reasons"]})

        # 2. Marker wrote 2991 marks (~299.1s) and stalled 890ms right before SIGTERM (7 late slots).
        #    All 7 slots must land inside the trailing 60s window (> 6 allowed -> late).
        run_s = 300
        _build_quiet_run(self.tmp, seconds=run_s)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=2991,
            tail_stall_ns=890_000_000,
        )
        rc2, rep2 = self._run_judge_cli(expect_seconds=float(run_s))
        self.assertEqual(rc2, 1, rep2)
        self.assertEqual(rep2["timing"], "late")
        self.assertIn("marks-window-over-soft-limit", {r["code"] for r in rep2["bad_reasons"]})
        self.assertEqual(rep2["marks"]["no_fsync"]["stats"]["worst_window"]["late_slots"], 7)

    def test_concurrent_yards_must_hold_for_run_duration(self) -> None:
        ten = {f"sandyard-run{i}.service": _mk_yard(memory_mib=50, cgroup_ino=1000 + i) for i in range(1, 11)}
        # 1. Ten yards only in the very last sample of 120s -> bad.
        _build_quiet_run(self.tmp, seconds=120)
        since_w, until_w = _write_synthetic_kernel(
            self.tmp / "kernel.jsonl", samples=240, yards_per_sample={239: ten}
        )
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc, rep = self._run_judge_cli(expect_seconds=120.0, expect_yards=10)
        self.assertEqual(rc, 1, rep)
        self.assertIn("yards-not-concurrent-long-enough", {r["code"] for r in rep["bad_reasons"]})

        # 2. Ten yards only for the last 5s of 120s -> bad by default, passes if --expect-yards-seconds 4.
        _build_quiet_run(self.tmp, seconds=120)
        since_w2, until_w2 = _write_synthetic_kernel(
            self.tmp / "kernel.jsonl", samples=240, yards_per_sample={i: ten for i in range(230, 240)}
        )
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w2, until_wall_ns=until_w2)
        rc2, rep2 = self._run_judge_cli(expect_seconds=120.0, expect_yards=10)
        self.assertEqual(rc2, 1, rep2)
        self.assertIn("yards-not-concurrent-long-enough", {r["code"] for r in rep2["bad_reasons"]})

        rc3, rep3 = self._run_judge_cli("--expect-yards-seconds", "4", expect_seconds=120.0, expect_yards=10)
        self.assertEqual(rc3, 0, rep3)
        self.assertIn(">=10 for ", judge.format_report(rep3))

    def test_slot_accounting_and_60s_window_catch_hidden_stalls(self) -> None:
        # 1. Multi-slot accounting: 10 stalls of 0.95s in 300s (each skips ~9 marks, so only ~0.34%
        # of written lines are late, but each stall is 8 late 100ms slots -> 80/3000 = 2.67% > 1%).
        # Spread every 30s so no single 60s window alone would explain the overall failure.
        run_s = 300
        _write_synthetic_marks(self.tmp / "marks_fsync.tsv", mode="fsync", count=run_s * 10)
        # With 10 stalls of +850ms wake delay (effective ~950ms), each stall adds 0.85s,
        # so 2915 written marks cover 300.0s.
        delays = {i * 290 + 50: 850_000_000 for i in range(10)}
        _write_synthetic_marks(self.tmp / "marks_no_fsync.tsv", mode="no-fsync", count=2915, wake_delays_ns=delays)
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=run_s * 2)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc, rep = self._run_judge_cli(expect_seconds=float(run_s))
        self.assertEqual(rc, 1, rep)
        self.assertEqual(rep["timing"], "late")
        self.assertIn("marks-over-soft-limit", {r["code"] for r in rep["bad_reasons"]})

        # 2. Bad 60s window hidden in a 180s run: ONE 0.95s stall = 8 late slots.
        # Overall: 8 / 1800 = 0.44% (< 1%, passes overall),
        # Worst 60s window: 8 / 600 = 1.33% (> 1%, FAILS window check!).
        run2_s = 180
        _write_synthetic_marks(self.tmp / "marks_fsync.tsv", mode="fsync", count=run2_s * 10)
        _write_synthetic_marks(
            self.tmp / "marks_no_fsync.tsv",
            mode="no-fsync",
            count=run2_s * 10 - 8,
            wake_delays_ns={700: 850_000_000},
        )
        since_w2, until_w2 = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=run2_s * 2)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w2, until_wall_ns=until_w2)
        rc2, rep2 = self._run_judge_cli(expect_seconds=float(run2_s))
        self.assertEqual(rc2, 1, rep2)
        self.assertEqual(rep2["timing"], "late")
        codes2 = {r["code"] for r in rep2["bad_reasons"]}
        self.assertNotIn("marks-over-soft-limit", codes2)
        self.assertIn("marks-window-over-soft-limit", codes2)
        # Custom --window-pass-ratio 0.98 allows 1.33% late in the 60s window.
        rc3, rep3 = self._run_judge_cli("--window-pass-ratio", "0.98", expect_seconds=float(run2_s))
        self.assertEqual(rc3, 0, rep3)

    def test_clean_exit_between_samples_and_main_depopulated_are_caught(self) -> None:
        # 1. Yard started and exited cleanly between two kernel samples: only "Started ..." in journal.
        _build_quiet_run(self.tmp)
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[
                {
                    "SYSLOG_IDENTIFIER": "systemd",
                    "USER_UNIT": "sandyard-fast.service",
                    "__MONOTONIC_TIMESTAMP": str((T0_MONO + 2_000_000_000) // 1000),
                    "MESSAGE": "Started sandyard-fast.service.",
                }
            ],
        )
        rc, rep = self._run_judge_cli(expect_yards=10)
        self.assertEqual(rc, 1, rep)
        self.assertEqual(rep["verdict"], "bad")
        self.assertEqual([y["unit"] for y in rep["ended_yards"]], ["sandyard-fast.service"])

        # 2. Yard with service populated=1 but main_populated=0 in last sample (cleanup still running).
        _build_quiet_run(self.tmp)
        yards_cleanup: dict[int, dict[str, dict[str, object]]] = {}
        for s in range(20):
            row = {}
            for i in range(1, 11):
                unit = f"sandyard-run{i}.service"
                row[unit] = _mk_yard(
                    cgroup_ino=1000 + i,
                    memory_mib=100,
                    main_populated=0 if (i == 3 and s == 19) else 1,
                )
            yards_cleanup[s] = row
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, yards_per_sample=yards_cleanup)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc2, rep2 = self._run_judge_cli(expect_yards=10)
        self.assertEqual(rc2, 1, rep2)
        self.assertEqual([y["unit"] for y in rep2["ended_yards"]], ["sandyard-run3.service"])

    def test_offline_services_excluded_and_expect_yards_checks_concurrency(self) -> None:
        # 1. sandyard-offline-PID.service is excluded from yards in both kernel and journal.
        _build_quiet_run(self.tmp)
        since_w, until_w = _write_synthetic_kernel(
            self.tmp / "kernel.jsonl",
            samples=20,
            yards_per_sample={
                s: {
                    "sandyard-offline-9999.service": {
                        "populated": 1,
                        "main_populated": 1,
                        "memory_current": 50 * player.MIB,
                        "memory_events": {"oom": 0, "oom_kill": 0, "oom_group_kill": 0},
                        "memory_events_local": {"oom": 0, "oom_kill": 0, "oom_group_kill": 0},
                    }
                }
                if s < 5
                else {}
                for s in range(20)
            },
        )
        _write_synthetic_journal(
            self.tmp / "journal.jsonl",
            entries=[
                {
                    "SYSLOG_IDENTIFIER": "systemd",
                    "USER_UNIT": "sandyard-offline-9999.service",
                    "__MONOTONIC_TIMESTAMP": str((T0_MONO + 1_000_000_000) // 1000),
                    "MESSAGE": "Started sandyard-offline-9999.service.",
                }
            ],
            since_wall_ns=since_w,
            until_wall_ns=until_w,
        )
        rc, rep = self._run_judge_cli(expect_yards=0)
        self.assertEqual(rc, 0, rep)
        self.assertEqual(rep["yards_seen"], [])
        self.assertEqual(rep["ended_yards"], [])

        # 2. Ten yards running sequentially (only 1 populated per sample) fail --expect-yards 10.
        _build_quiet_run(self.tmp)
        seq_yards: dict[int, dict[str, dict[str, object]]] = {}
        for s in range(20):
            idx = (s // 2) + 1
            seq_yards[s] = {f"sandyard-seq{idx}.service": _mk_yard(memory_mib=50, cgroup_ino=1000 + idx)}
        since_w2, until_w2 = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, yards_per_sample=seq_yards)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w2, until_wall_ns=until_w2)
        rc2, rep2 = self._run_judge_cli(expect_yards=10)
        self.assertEqual(rc2, 1, rep2)
        self.assertEqual(rep2["max_concurrent_yards"], 1)
        self.assertIn("too-few-concurrent-yards", {r["code"] for r in rep2["bad_reasons"]})

        # 3. Missing --expect-yards is refused by CLI.
        res_missing = subprocess.run(
            [PYTHON, "-B", str(HERE / "judge.py"), "--dir", str(self.tmp), "--expect-seconds", "10"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_missing.returncode, 3)

    def test_watched_dead_at_start_and_guard_default_and_no_guard_banner(self) -> None:
        # 1. Watched outside entry dead in sample 0 (e.g. mistyped unit) -> unknown.
        _build_quiet_run(self.tmp)
        watched_bad = {
            s: {
                "systemd-oomd": {"kind": "system-unit", "unit": "systemd-oomd.service", "alive": True},
                "mistyped": {"kind": "user-unit", "unit": "does-not-exist.service", "alive": False},
            }
            for s in range(20)
        }
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, watched_per_sample=watched_bad)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2, rep)
        self.assertIn("watched-dead-at-start", {r["code"] for r in rep["unknown_reasons"]})

        # 2. Guard absent from kernel.jsonl -> unknown by default; good with --no-guard and noted on line 1.
        _build_quiet_run(self.tmp)
        since_w2, until_w2 = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, watched_per_sample={})
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w2, until_wall_ns=until_w2)
        rc2, rep2 = self._run_judge_cli()
        self.assertEqual(rc2, 2, rep2)
        self.assertIn("guard-missing", {r["code"] for r in rep2["unknown_reasons"]})

        rc3, rep3 = self._run_judge_cli("--no-guard")
        self.assertEqual(rc3, 0, rep3)
        first_line = judge.format_report(rep3).splitlines()[0]
        self.assertIn("no guard", first_line)

        # 3. Watched entry whose state becomes unknown (None) and stays unknown to the end -> unknown.
        _build_quiet_run(self.tmp)
        watched_unk = {
            s: {
                "systemd-oomd": {"kind": "system-unit", "alive": True if s == 0 else None},
                "browser": {"kind": "user-unit", "alive": True if s == 0 else None},
            }
            for s in range(20)
        }
        since_w3, until_w3 = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=20, watched_per_sample=watched_unk)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w3, until_wall_ns=until_w3)
        rc4, rep4 = self._run_judge_cli()
        self.assertEqual(rc4, 2, rep4)
        self.assertIn("watched-state-unknown", {r["code"] for r in rep4["unknown_reasons"]})

    def test_markers_outside_app_slice_and_observer_interval_cap(self) -> None:
        # 1. Both markers outside /app.slice/ (e.g. session-3.scope) -> unknown unless --allow-no-app-slice.
        _build_quiet_run(self.tmp)
        for mode, fname in (("no-fsync", "marks_no_fsync.tsv"), ("fsync", "marks_fsync.tsv")):
            _write_synthetic_marks(
                self.tmp / fname,
                mode=mode,
                count=100,
                cgroup="/user.slice/user-1000.slice/session-3.scope",
            )
        rc, rep = self._run_judge_cli()
        self.assertEqual(rc, 2, rep)
        self.assertEqual(rep["timing"], "unknown")
        self.assertIn("marker-outside-app-slice", {r["code"] for r in rep["unknown_reasons"]})

        rc2, rep2 = self._run_judge_cli("--allow-no-app-slice")
        self.assertEqual(rc2, 0, rep2)
        lines = judge.format_report(rep2).splitlines()
        self.assertIn("no app.slice", lines[0])
        self.assertIn("app_slice=disabled", lines[1])

        # 2. Observer sampling interval > 2000ms (e.g. once a minute) -> unknown.
        _build_quiet_run(self.tmp, seconds=120)
        since_w, until_w = _write_synthetic_kernel(self.tmp / "kernel.jsonl", samples=2, interval_ms=60_000)
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)
        rc3, rep3 = self._run_judge_cli(expect_seconds=120.0)
        self.assertEqual(rc3, 2, rep3)
        self.assertIn("kernel-interval-too-large", {r["code"] for r in rep3["unknown_reasons"]})

    def test_observer_refuses_missing_pid_treats_zombie_dead_and_survives_systemctl_timeout(self) -> None:
        # 1. Nonexistent PID refused before starting.
        res = subprocess.run(
            [
                PYTHON,
                "-B",
                str(HERE / "observe.py"),
                "--out-dir",
                str(self.tmp),
                "--duration",
                "0.5",
                "--watch-pid",
                "ghost=999999999",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0)

        # 2. Zombie and dead states are treated as dead even when starttime matches.
        self.assertTrue(observe._is_pid_alive(("S", 12345), 12345))
        self.assertFalse(observe._is_pid_alive(("Z", 12345), 12345))
        self.assertFalse(observe._is_pid_alive(("X", 12345), 12345))
        self.assertFalse(observe._is_pid_alive(("S", 99999), 12345))
        self.assertFalse(observe._is_pid_alive(None, 12345))

        # 3. Slow systemctl timeout is caught cleanly instead of crashing the observer.
        with mock.patch.object(observe, "_unit_cgroup_populated", return_value=None):
            with mock.patch.object(
                observe.subprocess, "run", side_effect=subprocess.TimeoutExpired(["systemctl"], 5)
            ):
                self.assertIsNone(observe._check_unit_active("slow.service", system=False))

    def test_canary_advisory_beside_verdict_reports_faults_and_worst_window_vmstat(self) -> None:
        run_s = 120
        _build_quiet_run(self.tmp, seconds=run_s)
        # Canary is unlocked, suffers 17 major faults, and stalls in the second minute -> canary=late.
        _write_synthetic_marks(
            self.tmp / "marks_canary.tsv",
            mode="canary",
            count=run_s * 10 - 8,
            mlock="no",
            majflt_delta=17,
            rss_start_kib=2600,
            rss_end_kib=12000,
            wake_delays_ns={700: 850_000_000},
        )
        # Plant refaults, pgmajfaults, and PSI full spikes during samples 120..240 (t=60s..120s).
        vmstat_map = {
            s: {
                "workingset_refault_file": 1000 + (0 if s < 120 else (s - 120) * 50),
                "pgmajfault": 500 + (0 if s < 120 else (s - 120) * 2),
            }
            for s in range(run_s * 2)
        }
        press_map = {
            s: {
                "cpu": {"some_avg10": 1.0, "some_total_us": 1000},
                "memory": {
                    "some_avg10": 0.0,
                    "some_total_us": 0,
                    "full_avg10": 5.0 if s >= 120 else 0.0,
                    "full_total_us": 0 if s < 120 else (s - 120) * 10_000,
                },
                "io": {
                    "some_avg10": 0.5,
                    "some_total_us": 500,
                    "full_avg10": 2.0 if s >= 120 else 0.0,
                    "full_total_us": 0 if s < 120 else (s - 120) * 5_000,
                },
            }
            for s in range(run_s * 2)
        }
        since_w, until_w = _write_synthetic_kernel(
            self.tmp / "kernel.jsonl",
            samples=run_s * 2,
            vmstat_per_sample=vmstat_map,
            pressure_per_sample=press_map,
        )
        _write_synthetic_journal(self.tmp / "journal.jsonl", entries=[], since_wall_ns=since_w, until_wall_ns=until_w)

        rc, rep = self._run_judge_cli(expect_seconds=float(run_s), expect_yards=10)
        # Overall verdict stays good (canary does not decide), while canary reports late + majflt=17.
        self.assertEqual(rc, 0, rep)
        self.assertEqual(rep["verdict"], "good")
        self.assertIsNotNone(rep["canary"])
        self.assertEqual(rep["canary"]["status"], "late")
        self.assertEqual(rep["canary"]["stats"]["majflt_delta"], 17)
        wwm = rep["kernel"]["worst_window_metrics"]
        self.assertIsNotNone(wwm)
        self.assertEqual(wwm["track"], "canary")
        self.assertGreater(wwm["workingset_refault_file"], 0)
        self.assertGreater(wwm["pgmajfault"], 0)
        self.assertGreater(wwm["mem_full_us"], 0)
        text = judge.format_report(rep)
        self.assertIn("verdict: good | canary: late (advisory)", text.splitlines()[0])
        self.assertIn("majflt=17", text)
        self.assertIn("worst window kernel", text)

    def test_canary_short_stale_or_missing_is_unknown_or_missing(self) -> None:
        # 1. Missing canary file -> report prints 'canary: missing' (never silent).
        _build_quiet_run(self.tmp, seconds=120)
        rc0, rep0 = self._run_judge_cli(expect_seconds=120.0, expect_yards=10)
        self.assertEqual(rc0, 0, rep0)
        self.assertIsNone(rep0["canary"])
        text0 = judge.format_report(rep0)
        self.assertIn("canary: missing", text0.splitlines()[0])
        self.assertIn("marks[canary]: missing", text0)

        # 2. Canary only saw 5s of 120s -> canary status is unknown (verdict stays good).
        _write_synthetic_marks(self.tmp / "marks_canary.tsv", mode="canary", mlock="no", count=50)
        rc1, rep1 = self._run_judge_cli(expect_seconds=120.0, expect_yards=10)
        self.assertEqual(rc1, 0, rep1)
        self.assertEqual(rep1["canary"]["status"], "unknown")
        self.assertIn("marks-too-short", {r["code"] for r in rep1["canary"]["unknown_reasons"]})

        # 3. Canary file from a day earlier -> canary status is unknown (window-mismatch).
        _write_synthetic_marks(
            self.tmp / "marks_canary.tsv",
            mode="canary",
            mlock="no",
            count=1200,
            start_offset_ns=-86400 * 1_000_000_000,
        )
        rc2, rep2 = self._run_judge_cli(expect_seconds=120.0, expect_yards=10)
        self.assertEqual(rc2, 0, rep2)
        self.assertEqual(rep2["canary"]["status"], "unknown")
        self.assertIn("window-mismatch", {r["code"] for r in rep2["canary"]["unknown_reasons"]})

    def test_heavy_controls_require_disposable_vm_flag_and_systemd_detect_virt(self) -> None:
        # 1. Pure guard decision and mocked systemd-detect-virt --vm answers.
        self.assertIsNotNone(controls.why_not_disposable_vm(False, "kvm"))
        self.assertIsNotNone(controls.why_not_disposable_vm(True, None))
        self.assertIsNotNone(controls.why_not_disposable_vm(True, "none"))
        self.assertIsNone(controls.why_not_disposable_vm(True, "kvm"))

        with mock.patch.object(
            controls.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, stdout="none\n")
        ):
            self.assertIsNone(controls.detect_vm())
        with mock.patch.object(
            controls.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout="kvm\n")
        ):
            self.assertEqual(controls.detect_vm(), "kvm")

        # 2. Call controls.main() strictly in-process with all dangerous run_* functions replaced by
        #    a bomb that fails the test, so a broken guard can never run a real control on the host.
        def _must_not_run(*_args: object, **_kwargs: object) -> int:
            raise AssertionError("dangerous control was invoked despite guard")

        with (
            mock.patch.object(controls, "run_cpu_block", side_effect=_must_not_run),
            mock.patch.object(controls, "run_memory_full", side_effect=_must_not_run),
            mock.patch.object(controls, "run_hand_stopped_yard", side_effect=_must_not_run),
        ):
            # Without --disposable-vm, refuse even if inside a VM.
            with mock.patch.object(controls, "detect_vm", return_value="kvm"):
                for subcmd in ("cpu-block", "memory-full", "hand-stopped-yard"):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        with self.assertRaises(SystemExit) as ctx:
                            controls.main([subcmd])
                    self.assertNotEqual(ctx.exception.code, 0)
                    self.assertIn("--disposable-vm", err.getvalue())

            # With --disposable-vm, refuse when systemd-detect-virt --vm reports none.
            with mock.patch.object(controls, "detect_vm", return_value=None):
                for subcmd in ("cpu-block", "memory-full", "hand-stopped-yard"):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        with self.assertRaises(SystemExit) as ctx:
                            controls.main([subcmd, "--disposable-vm"])
                    self.assertNotEqual(ctx.exception.code, 0)
                    self.assertIn("virtual machine", err.getvalue())


    def test_missing_memory_numbers_over_two_looks_is_unknown(self) -> None:
        def run_with_mutation(mutate) -> tuple[int, dict[str, object]]:
            _build_quiet_run(self.tmp)
            kpath = self.tmp / "kernel.jsonl"
            recs = [json.loads(line) for line in kpath.read_text(encoding="utf-8").splitlines()]
            for rec in recs:
                if rec.get("type") == "sample":
                    mutate(int(rec["seq"]), rec)
            kpath.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
            return self._run_judge_cli()

        # 1. Missing for 2 consecutive looks (samples 4 and 5) -> still good.
        def drop_two(seq: int, rec: dict[str, object]) -> None:
            if seq in (4, 5):
                rec["yards"]["sandyard-run1.service"]["memory_current"] = None  # type: ignore[index]
                rec["yards"]["sandyard-run1.service"]["memory_stat"] = {}  # type: ignore[index]
                rec["yards"]["sandyard-run1.service"]["memory_events"] = {}  # type: ignore[index]
                rec["slice"]["memory_stat"] = {}  # type: ignore[index]
                rec["pressure"]["memory"] = {}  # type: ignore[index]
                rec["vmstat"].pop("pgmajfault", None)  # type: ignore[union-attr]

        rc_ok, rep_ok = run_with_mutation(drop_two)
        self.assertEqual(rc_ok, 0, rep_ok)
        self.assertEqual(rep_ok["verdict"], "good")

        # 2. Missing for 3 consecutive looks (samples 4, 5, 6) -> unknown, naming number and from when.
        cases = [
            (
                "yard[sandyard-run1.service].memory_current",
                lambda s, r: r["yards"]["sandyard-run1.service"].__setitem__("memory_current", None)
                if s in (4, 5, 6)
                else None,
            ),
            (
                "yard[sandyard-run1.service].memory_stat",
                lambda s, r: r["yards"]["sandyard-run1.service"].__setitem__("memory_stat", {})
                if s in (4, 5, 6)
                else None,
            ),
            (
                "yard[sandyard-run1.service].memory_stat.anon",
                # Alternate whole-dict empty and single-key missing across 3 consecutive looks.
                lambda s, r: r["yards"]["sandyard-run1.service"].__setitem__(
                    "memory_stat", {} if s != 5 else {"file": 0}
                )
                if s in (4, 5, 6)
                else None,
            ),
            (
                "yard[sandyard-run1.service].memory_events",
                lambda s, r: r["yards"]["sandyard-run1.service"].__setitem__("memory_events", {})
                if s in (4, 5, 6)
                else None,
            ),
            (
                "yard[sandyard-run1.service].memory_events_local.oom_kill",
                lambda s, r: r["yards"]["sandyard-run1.service"]["memory_events_local"].pop("oom_kill", None)
                if s in (4, 5, 6)
                else None,
            ),
            (
                "slice.memory_current",
                lambda s, r: r["slice"].__setitem__("memory_current", None) if s in (4, 5, 6) else None,
            ),
            (
                "slice.memory_stat",
                lambda s, r: r["slice"].__setitem__("memory_stat", {}) if s in (4, 5, 6) else None,
            ),
            (
                "slice.memory_events",
                lambda s, r: r["slice"].__setitem__("memory_events", {}) if s in (4, 5, 6) else None,
            ),
            (
                "slice.memory_pressure",
                lambda s, r: r["slice"].__setitem__("memory_pressure", {}) if s in (4, 5, 6) else None,
            ),
            (
                "host.meminfo_kib.MemAvailable",
                lambda s, r: r["meminfo_kib"].pop("MemAvailable", None) if s in (4, 5, 6) else None,
            ),
            (
                "host.pressure.memory",
                lambda s, r: r["pressure"].__setitem__("memory", {}) if s in (4, 5, 6) else None,
            ),
            (
                "host.vmstat.pgmajfault",
                lambda s, r: r["vmstat"].pop("pgmajfault", None) if s in (4, 5, 6) else None,
            ),
        ]
        for expected_name, mutator in cases:
            with self.subTest(missing=expected_name):
                rc, rep = run_with_mutation(mutator)
                self.assertEqual(rc, 2, rep)
                self.assertEqual(rep["verdict"], "unknown")
                mem_reasons = [r["detail"] for r in rep["unknown_reasons"] if r["code"] == "kernel-memory-missing"]
                self.assertTrue(
                    any(expected_name in d and "sample 4" in d and "+2.50s" in d for d in mem_reasons),
                    f"expected {expected_name!r} from sample 4 (+2.50s) in {mem_reasons}",
                )


if __name__ == "__main__":
    unittest.main()
