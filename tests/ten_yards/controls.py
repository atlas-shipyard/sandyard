#!/usr/bin/env python3
"""Ready-to-run control checks for the ten-yards tools.

Controls:
  quiet-baseline     No yards; both markers must be in time and verdict must be good.
  player-accuracy    Replays a curve and verifies external RSS stays within 5% of target.
  observe-freshness  Pulses 200 MiB every 0.7s inside a delegated main subgroup and verifies
                     observe.py's yard and slice memory.stat never lag behind memory.current.
  hand-stopped-yard  Starts a dummy sandyard-*.service unit, stops it by hand mid-run,
                     and verifies the judge finds it and returns bad.
  cpu-block          Saturates host CPUs (disposable VM only) and verifies judge says late.
  memory-full        Fills host memory outside any yard (disposable VM only) and verifies
                     judge catches an outside kill (oomd/kernel OOM) or late marks.

Heavy controls (cpu-block, memory-full) refuse to run unless --disposable-vm is passed,
so they are never run accidentally on a shared development machine.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import judge  # noqa: E402
import marker  # noqa: E402
import observe  # noqa: E402
import player  # noqa: E402

PYTHON = sys.executable
VM_ONLY_CONTROLS = frozenset({"cpu-block", "memory-full", "hand-stopped-yard"})


def detect_vm() -> str | None:
    """Return virtualization type from systemd-detect-virt --vm, or None outside a VM."""
    try:
        res = subprocess.run(
            ["/usr/bin/systemd-detect-virt", "--vm"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    kind = res.stdout.strip()
    return kind if kind and kind != "none" else None


def why_not_disposable_vm(flag_set: bool, vm_kind: str | None) -> str | None:
    """Return a refusal reason if a dangerous control is not allowed here, else None."""
    if not flag_set:
        return "pass --disposable-vm to confirm running inside a disposable test VM"
    if not vm_kind or vm_kind == "none":
        return "refusing to run outside a virtual machine (systemd-detect-virt --vm found none)"
    return None


def _start_observer_and_markers(
    out_dir: Path,
    *,
    duration_s: float,
    interval_ms: int = 100,
    no_mlock: bool = False,
    watch_oomd: bool = True,
    require_app_slice: bool = True,
) -> tuple[subprocess.Popen[bytes], subprocess.Popen[bytes]]:
    obs_cmd = [
        PYTHON,
        "-B",
        str(HERE / "observe.py"),
        "--out-dir",
        str(out_dir),
        "--interval-ms",
        "200",
        "--duration",
        f"{duration_s + 1.0:.2f}",
    ]
    if not watch_oomd:
        obs_cmd.append("--no-watch-oomd")
    mark_cmd = [
        PYTHON,
        "-B",
        str(HERE / "marker.py"),
        "--mode",
        "all",
        "--out-dir",
        str(out_dir),
        "--interval-ms",
        str(interval_ms),
        "--duration",
        f"{duration_s:.2f}",
    ]
    if no_mlock:
        mark_cmd.append("--no-mlock")
    if require_app_slice:
        mark_cmd.append("--require-app-slice")
    else:
        mark_cmd.append("--no-app-slice")
    p_obs = subprocess.Popen(obs_cmd)
    # Let the observer start just before the markers so its window encloses theirs within 2s.
    deadline = time.monotonic() + 1.0
    kernel_file = out_dir / "kernel.jsonl"
    while time.monotonic() < deadline and not kernel_file.exists():
        time.sleep(0.02)
    p_mark = subprocess.Popen(mark_cmd)
    return p_obs, p_mark


def _stop_procs(procs: list[subprocess.Popen[bytes]]) -> None:
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                proc.wait()


def run_quiet_baseline(out_dir: Path, *, duration_s: float, no_guard: bool) -> int:
    marker.ensure_marker_binary()
    p_obs, p_mark = _start_observer_and_markers(out_dir, duration_s=duration_s, watch_oomd=not no_guard)
    try:
        rc_mark = p_mark.wait()
        rc_obs = p_obs.wait()
    finally:
        _stop_procs([p_mark, p_obs])
    if rc_mark != 0 or rc_obs != 0:
        print(f"control quiet-baseline failed: marker rc={rc_mark}, observer rc={rc_obs}", file=sys.stderr)
        return 1
    rep = judge.judge_run(
        marks_no_fsync=out_dir / "marks_no_fsync.tsv",
        marks_fsync=out_dir / "marks_fsync.tsv",
        marks_canary=out_dir / "marks_canary.tsv",
        kernel_path=out_dir / "kernel.jsonl",
        journal_path=out_dir / "journal.jsonl",
        expect_seconds=duration_s,
        expect_yards=0,
        no_guard=no_guard,
    )
    print(judge.format_report(rep))
    if rep["verdict"] != "good":
        print("control quiet-baseline FAILED: expected verdict=good", file=sys.stderr)
        return 1
    return 0


def run_player_accuracy(out_dir: Path, *, peak_mib: float) -> int:
    curve = out_dir / "accuracy.tsv"
    low_mib = max(40.0, peak_mib * 0.35)
    curve.write_text(
        "time_s\tanon_mib\tshmem_mib\n"
        f"0.0\t{low_mib:.1f}\t0.0\n"
        f"0.8\t{peak_mib:.1f}\t32.0\n"
        f"2.2\t{peak_mib:.1f}\t32.0\n"
        f"3.0\t{low_mib:.1f}\t0.0\n"
        f"4.2\t{low_mib:.1f}\t0.0\n",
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
            str(out_dir),
        ]
    )
    try:
        time.sleep(1.5)
        high = player.read_proc_rss_bytes(proc.pid)
        time.sleep(2.1)
        low = player.read_proc_rss_bytes(proc.pid)
        rc = proc.wait(timeout=10)
    finally:
        _stop_procs([proc])

    high_anon = high["RssAnon"] / player.MIB
    high_shmem = high["RssShmem"] / player.MIB
    low_anon = low["RssAnon"] / player.MIB
    low_shmem = low["RssShmem"] / player.MIB
    print(
        json.dumps(
            {
                "peak_target_anon_mib": peak_mib,
                "high_anon_mib": round(high_anon, 2),
                "high_shmem_mib": round(high_shmem, 2),
                "low_target_anon_mib": low_mib,
                "low_anon_mib": round(low_anon, 2),
                "low_shmem_mib": round(low_shmem, 2),
                "exit_code": rc,
            },
            indent=2,
        )
    )
    ok = (
        rc == 0
        and abs(high_anon - peak_mib) <= peak_mib * 0.05
        and abs(high_shmem - 32.0) <= 32.0 * 0.05
        and abs(low_anon - low_mib) <= low_mib * 0.05
        and low_shmem <= 2.0
    )
    if not ok:
        print("control player-accuracy FAILED: outside 5% tolerance", file=sys.stderr)
        return 1
    return 0


def run_observe_freshness(*, pulse_mib: int = 200, period_s: float = 0.7, pulses: int = 6) -> int:
    """Pulse 200 MiB every 0.7s in a delegated `main` subgroup; fail if yard or slice stat lags."""
    uid = os.getuid()
    pid = os.getpid()
    # Flat slice name (no dashes) so systemd places it directly under user@UID.service.
    slice_name = f"sandyardfresh{pid}.slice"
    unit_name = f"sandyard-fresh-{pid}.service"
    slice_dir = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/{slice_name}")
    unit_dir = slice_dir / unit_name
    child_code = (
        "import ctypes, mmap, pathlib, time\n"
        f"unit = pathlib.Path({str(unit_dir)!r})\n"
        "(unit / 'cgroup.subtree_control').write_text('+memory\\n')\n"
        f"size = {pulse_mib} * 1024 * 1024\n"
        f"for _ in range({pulses}):\n"
        "    m = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)\n"
        "    ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(m)), 0x5a, size)\n"
        f"    time.sleep({period_s})\n"
        "    m.close()\n"
        f"    time.sleep({period_s})\n"
    )
    try:
        subprocess.run(
            [
                "systemd-run",
                "--user",
                "--quiet",
                "--collect",
                f"--slice={slice_name}",
                f"--unit={unit_name}",
                "-p",
                "Delegate=yes",
                "-p",
                "DelegateSubgroup=main",
                "-p",
                "MemoryAccounting=yes",
                PYTHON,
                "-B",
                "-c",
                child_code,
            ],
            check=True,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not (unit_dir / "main" / "memory.stat").exists():
            time.sleep(0.02)

        samples = 0
        max_yard_gap_mib = 0.0
        max_slice_gap_mib = 0.0
        max_yard_anon_err_mib = 0.0
        max_slice_anon_err_mib = 0.0
        min_anon_mib = float("inf")
        max_anon_mib = 0.0
        t_end = time.monotonic() + pulses * period_s * 2.0 - 0.3
        while time.monotonic() < t_end and (unit_dir / "main").is_dir():
            sl, yards = observe.read_slice_and_yards(slice_dir)
            y = yards.get(unit_name)
            if not y:
                break
            main_stat = observe._parse_kv_ints(
                observe._read_text(unit_dir / "main" / "memory.stat"), observe.MEM_STAT_KEYS
            )
            if not main_stat:
                break
            ystat = y["memory_stat"]
            sstat = sl["memory_stat"]
            assert isinstance(ystat, dict) and isinstance(sstat, dict)
            y_cur = y["memory_current"]
            s_cur = sl["memory_current"]
            if not isinstance(y_cur, int) or not isinstance(s_cur, int):
                continue
            y_sum = ystat.get("anon", 0) + ystat.get("file", 0) + ystat.get("kernel", 0) + int(y.get("memory_own") or 0)
            s_sum = sstat.get("anon", 0) + sstat.get("file", 0) + sstat.get("kernel", 0) + int(sl.get("memory_own") or 0)
            y_gap = abs(y_sum - y_cur) / player.MIB
            s_gap = abs(s_sum - s_cur) / player.MIB
            main_anon = main_stat.get("anon", 0)
            y_anon_err = abs(ystat.get("anon", 0) - main_anon) / player.MIB
            s_anon_err = abs(sstat.get("anon", 0) - main_anon) / player.MIB
            max_yard_gap_mib = max(max_yard_gap_mib, y_gap)
            max_slice_gap_mib = max(max_slice_gap_mib, s_gap)
            max_yard_anon_err_mib = max(max_yard_anon_err_mib, y_anon_err)
            max_slice_anon_err_mib = max(max_slice_anon_err_mib, s_anon_err)
            anon_mib = ystat.get("anon", 0) / player.MIB
            min_anon_mib = min(min_anon_mib, anon_mib)
            max_anon_mib = max(max_anon_mib, anon_mib)
            samples += 1
            time.sleep(0.1)
    finally:
        subprocess.run(["systemctl", "--user", "stop", unit_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["systemctl", "--user", "stop", slice_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    summary = {
        "samples": samples,
        "pulse_mib": pulse_mib,
        "period_s": period_s,
        "min_anon_mib": round(min_anon_mib, 2) if samples else None,
        "max_anon_mib": round(max_anon_mib, 2),
        "max_yard_gap_mib": round(max_yard_gap_mib, 2),
        "max_slice_gap_mib": round(max_slice_gap_mib, 2),
        "max_yard_anon_err_mib": round(max_yard_anon_err_mib, 2),
        "max_slice_anon_err_mib": round(max_slice_anon_err_mib, 2),
    }
    print(json.dumps(summary, indent=2))
    ok = (
        samples >= 20
        and max_anon_mib >= pulse_mib * 0.9
        and min_anon_mib <= 40.0
        and max_yard_gap_mib <= 30.0
        and max_slice_gap_mib <= 30.0
        and max_yard_anon_err_mib <= 30.0
        and max_slice_anon_err_mib <= 30.0
    )
    if not ok:
        print("control observe-freshness FAILED: stale outer memory.stat detected", file=sys.stderr)
        return 1
    return 0


def run_hand_stopped_yard(out_dir: Path, *, duration_s: float) -> int:
    """Start a transient user unit in sandyard.slice, stop it by hand, and verify judge finds it."""
    marker.ensure_marker_binary()
    unit = f"sandyard-control-hand-{os.getpid()}.service"
    subprocess.run(
        [
            "systemd-run",
            "--user",
            "--quiet",
            "--collect",
            f"--slice={observe.SLICE_NAME}",
            f"--unit={unit}",
            "/bin/sleep",
            "60",
        ],
        check=True,
    )
    p_obs, p_mark = _start_observer_and_markers(out_dir, duration_s=duration_s, watch_oomd=False)
    try:
        time.sleep(min(1.5, duration_s / 2.0))
        subprocess.run(["systemctl", "--user", "stop", unit], check=True)
        rc_mark = p_mark.wait()
        rc_obs = p_obs.wait()
    finally:
        subprocess.run(["systemctl", "--user", "stop", unit], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _stop_procs([p_mark, p_obs])

    if rc_mark != 0 or rc_obs != 0:
        print(f"control hand-stopped-yard failed: marker rc={rc_mark}, observer rc={rc_obs}", file=sys.stderr)
        return 1

    rep = judge.judge_run(
        marks_no_fsync=out_dir / "marks_no_fsync.tsv",
        marks_fsync=out_dir / "marks_fsync.tsv",
        marks_canary=out_dir / "marks_canary.tsv",
        kernel_path=out_dir / "kernel.jsonl",
        journal_path=out_dir / "journal.jsonl",
        expect_seconds=duration_s,
        expect_yards=1,
        expect_yards_seconds=0.5,
        no_guard=True,
    )
    print(judge.format_report(rep))
    found = [y for y in rep["ended_yards"] if y["unit"] == unit]  # type: ignore[index]
    if rep["verdict"] != "bad" or not found:
        print(f"control hand-stopped-yard FAILED: expected bad with {unit} in ended_yards", file=sys.stderr)
        return 1
    return 0


def run_cpu_block(out_dir: Path, *, duration_s: float, workers: int) -> int:
    """Saturate CPUs on a disposable VM and verify the judge reports 'late'."""
    marker.ensure_marker_binary()
    p_obs, p_mark = _start_observer_and_markers(out_dir, duration_s=duration_s, watch_oomd=False)
    burners: list[subprocess.Popen[bytes]] = []
    # Tight CPU spin in C/Python workers pinned to saturate all hardware threads.
    burn_code = "import time\nend = time.monotonic() + float(__import__('sys').argv[1])\nwhile time.monotonic() < end:\n    pass\n"
    try:
        time.sleep(0.5)
        burn_for = max(1.0, duration_s - 1.0)
        for _ in range(workers):
            burners.append(subprocess.Popen([PYTHON, "-B", "-c", burn_code, f"{burn_for:.2f}"]))
        rc_mark = p_mark.wait()
        rc_obs = p_obs.wait()
    finally:
        _stop_procs(burners)
        _stop_procs([p_mark, p_obs])

    if rc_mark != 0 or rc_obs != 0:
        print(f"control cpu-block failed: marker rc={rc_mark}, observer rc={rc_obs}", file=sys.stderr)
        return 1

    rep = judge.judge_run(
        marks_no_fsync=out_dir / "marks_no_fsync.tsv",
        marks_fsync=out_dir / "marks_fsync.tsv",
        marks_canary=out_dir / "marks_canary.tsv",
        kernel_path=out_dir / "kernel.jsonl",
        journal_path=out_dir / "journal.jsonl",
        expect_seconds=duration_s,
        expect_yards=0,
        decide="no-fsync",
        no_guard=True,
    )
    print(judge.format_report(rep))
    if rep["timing"] != "late" or rep["verdict"] != "bad":
        print("control cpu-block FAILED: expected timing=late and verdict=bad", file=sys.stderr)
        return 1
    return 0


def run_memory_full(out_dir: Path, *, rate_mib_per_sec: float, duration_s: float) -> int:
    """Exhaust memory outside any yard on a disposable VM and verify judge detects the impact."""
    marker.ensure_marker_binary()
    p_obs, p_mark = _start_observer_and_markers(out_dir, duration_s=duration_s, watch_oomd=True)
    hog: subprocess.Popen[bytes] | None = None
    try:
        time.sleep(1.0)
        hog = subprocess.Popen(
            [
                PYTHON,
                "-B",
                str(HERE / "player.py"),
                "--grow-mib-per-sec",
                f"{rate_mib_per_sec:.1f}",
                "--tick-ms",
                "50",
                "--duration",
                f"{max(1.0, duration_s - 2.0):.1f}",
            ]
        )
        rc_mark = p_mark.wait()
        rc_obs = p_obs.wait()
    finally:
        if hog is not None:
            _stop_procs([hog])
        _stop_procs([p_mark, p_obs])

    if rc_mark != 0 or rc_obs != 0:
        print(f"control memory-full failed: marker rc={rc_mark}, observer rc={rc_obs}", file=sys.stderr)
        return 1

    rep = judge.judge_run(
        marks_no_fsync=out_dir / "marks_no_fsync.tsv",
        marks_fsync=out_dir / "marks_fsync.tsv",
        marks_canary=out_dir / "marks_canary.tsv",
        kernel_path=out_dir / "kernel.jsonl",
        journal_path=out_dir / "journal.jsonl",
        expect_seconds=duration_s,
        expect_yards=0,
    )
    print(judge.format_report(rep))
    if rep["verdict"] != "bad" or (not rep["outside_stopped"] and rep["timing"] != "late"):
        print("control memory-full FAILED: expected outside_stopped or late verdict", file=sys.stderr)
        return 1
    return 0


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run ten-yards tool controls.")
    sub = p.add_subparsers(dest="control", required=True)

    q = sub.add_parser("quiet-baseline", help="No yards; verify markers are in time and verdict is good")
    q.add_argument("--duration", type=float, default=10.0)
    q.add_argument("--no-guard", action="store_true", help="Allow running without systemd-oomd")
    q.add_argument("--out-dir", type=Path)

    pa = sub.add_parser("player-accuracy", help="Verify player RSS stays within 5%% of curve")
    pa.add_argument("--peak-mib", type=float, default=200.0)
    pa.add_argument("--out-dir", type=Path)

    of = sub.add_parser(
        "observe-freshness",
        help="Pulse 200 MiB every 0.7s in a delegated main subgroup and verify fresh memory.stat",
    )
    of.add_argument("--pulse-mib", type=int, default=200)
    of.add_argument("--period-s", type=float, default=0.7)
    of.add_argument("--pulses", type=int, default=6)
    of.add_argument("--out-dir", type=Path)

    hs = sub.add_parser("hand-stopped-yard", help="Stop a dummy sandyard unit by hand (disposable VM only)")
    hs.add_argument("--disposable-vm", action="store_true", help="Confirm running inside a disposable test VM")
    hs.add_argument("--duration", type=float, default=4.0)
    hs.add_argument("--out-dir", type=Path)

    cb = sub.add_parser("cpu-block", help="Block CPUs (disposable VM only) and verify judge reports late")
    cb.add_argument("--disposable-vm", action="store_true", help="Confirm running inside a disposable test VM")
    cb.add_argument("--duration", type=float, default=8.0)
    cb.add_argument("--workers", type=int, default=max(4, (os.cpu_count() or 4) * 4))
    cb.add_argument("--out-dir", type=Path)

    mf = sub.add_parser("memory-full", help="Fill memory outside yards (disposable VM only)")
    mf.add_argument("--disposable-vm", action="store_true", help="Confirm running inside a disposable test VM")
    mf.add_argument("--rate-mib-per-sec", type=float, default=512.0)
    mf.add_argument("--duration", type=float, default=25.0)
    mf.add_argument("--out-dir", type=Path)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.control in VM_ONLY_CONTROLS:
        reason = why_not_disposable_vm(bool(getattr(args, "disposable_vm", False)), detect_vm())
        if reason is not None:
            parser.error(f"{args.control}: {reason}")

    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if args.out_dir is None:
        base = HERE.parents[1] / "target"
        base.mkdir(parents=True, exist_ok=True)
        tmp_ctx = tempfile.TemporaryDirectory(prefix=f"ten-yards-{args.control}-", dir=base)
        out_dir = Path(tmp_ctx.name)
    else:
        out_dir = args.out_dir
        out_dir.mkdir(parents=True, exist_ok=True)

    try:
        if args.control == "quiet-baseline":
            return run_quiet_baseline(out_dir, duration_s=args.duration, no_guard=args.no_guard)
        if args.control == "player-accuracy":
            return run_player_accuracy(out_dir, peak_mib=args.peak_mib)
        if args.control == "observe-freshness":
            return run_observe_freshness(pulse_mib=args.pulse_mib, period_s=args.period_s, pulses=args.pulses)
        if args.control == "hand-stopped-yard":
            return run_hand_stopped_yard(out_dir, duration_s=args.duration)
        if args.control == "cpu-block":
            return run_cpu_block(out_dir, duration_s=args.duration, workers=args.workers)
        if args.control == "memory-full":
            return run_memory_full(out_dir, rate_mib_per_sec=args.rate_mib_per_sec, duration_s=args.duration)
        return 2
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
