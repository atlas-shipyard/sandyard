#!/usr/bin/env python3
"""Memory curve player for ten-yards tests.

Takes and gives back real resident memory according to a TSV curve file, grows
steadily, or allocates a burst. Supports anonymous private memory (anon),
in-memory shared mappings (shmem), disk-backed page cache (file), and many
small files (dentry/inode slab).
"""

from __future__ import annotations

import argparse
import bisect
import ctypes
import ctypes.util
import dataclasses
import json
import math
import mmap
import os
import resource
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path

MIB = 1024 * 1024
PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
CHUNK_BYTES = MIB
TMPFS_MAGIC = 0x01021994
RAMFS_MAGIC = 0x858458F6
ALLOWED_COLUMNS = frozenset({"time_s", "anon_mib", "shmem_mib", "file_mib", "small_files", "phase"})
REQUIRED_COLUMNS = frozenset({"time_s", "anon_mib"})


@dataclasses.dataclass(frozen=True)
class CurvePoint:
    time_s: float
    anon_mib: float
    shmem_mib: float = 0.0
    file_mib: float = 0.0
    small_files: int = 0
    phase: str = ""


def _parse_nonneg_float(raw: str, name: str, lineno: int) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"line {lineno}: {name} is not a number: {raw!r}") from exc
    if not math.isfinite(value) or value < 0.0:
        raise ValueError(f"line {lineno}: {name} must be finite and >= 0: {raw!r}")
    return value


def _parse_nonneg_int(raw: str, name: str, lineno: int) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"line {lineno}: {name} is not an integer: {raw!r}") from exc
    if value < 0:
        raise ValueError(f"line {lineno}: {name} must be >= 0: {raw!r}")
    return value


def load_curve(path: Path | str) -> list[CurvePoint]:
    """Load and validate a TSV curve file.

    Format:
    - UTF-8 text; blank lines and lines starting with '#' are ignored.
    - First non-comment line is a tab-separated header.
    - Required columns: time_s, anon_mib.
    - Optional columns: shmem_mib, file_mib, small_files, phase.
    - time_s must be finite, >= 0, and strictly increasing.
    """
    text = Path(path).read_text(encoding="utf-8")
    header: list[str] | None = None
    points: list[CurvePoint] = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        cols = raw_line.split("\t")
        if header is None:
            header = [c.strip() for c in cols]
            if len(set(header)) != len(header):
                raise ValueError(f"line {lineno}: duplicate column in curve header")
            unknown = set(header) - ALLOWED_COLUMNS
            if unknown:
                raise ValueError(f"line {lineno}: unknown curve columns: {sorted(unknown)}")
            missing = REQUIRED_COLUMNS - set(header)
            if missing:
                raise ValueError(f"line {lineno}: missing required curve columns: {sorted(missing)}")
            continue
        if len(cols) != len(header):
            raise ValueError(f"line {lineno}: expected {len(header)} columns, got {len(cols)}")
        row = {name: value.strip() for name, value in zip(header, cols)}
        time_s = _parse_nonneg_float(row["time_s"], "time_s", lineno)
        if points and time_s <= points[-1].time_s:
            raise ValueError(f"line {lineno}: time_s must strictly increase ({time_s} <= {points[-1].time_s})")
        anon_mib = _parse_nonneg_float(row["anon_mib"], "anon_mib", lineno)
        shmem_mib = _parse_nonneg_float(row["shmem_mib"], "shmem_mib", lineno) if "shmem_mib" in row else 0.0
        file_mib = _parse_nonneg_float(row["file_mib"], "file_mib", lineno) if "file_mib" in row else 0.0
        small_files = _parse_nonneg_int(row["small_files"], "small_files", lineno) if "small_files" in row else 0
        phase = row.get("phase", "")
        points.append(CurvePoint(time_s, anon_mib, shmem_mib, file_mib, small_files, phase))
    if not points:
        raise ValueError("curve file contains no data rows")
    return points


def sample_curve(
    points: list[CurvePoint],
    elapsed_s: float,
    *,
    interp: str = "linear",
    loop: bool = False,
    offset_s: float = 0.0,
) -> CurvePoint:
    """Evaluate a curve at elapsed_s seconds."""
    if interp not in ("linear", "step"):
        raise ValueError(f"unknown interpolation mode: {interp!r}")
    t = elapsed_s + offset_s
    first, last = points[0], points[-1]
    span = last.time_s - first.time_s
    if loop and len(points) >= 2 and span > 0.0:
        t = first.time_s + ((t - first.time_s) % span)
    if t <= first.time_s:
        return first
    if t >= last.time_s:
        return last
    times = [p.time_s for p in points]
    idx = bisect.bisect_right(times, t) - 1
    p0, p1 = points[idx], points[idx + 1]
    if interp == "step":
        return CurvePoint(t, p0.anon_mib, p0.shmem_mib, p0.file_mib, p0.small_files, p0.phase)
    frac = (t - p0.time_s) / (p1.time_s - p0.time_s)
    return CurvePoint(
        time_s=t,
        anon_mib=p0.anon_mib + (p1.anon_mib - p0.anon_mib) * frac,
        shmem_mib=p0.shmem_mib + (p1.shmem_mib - p0.shmem_mib) * frac,
        file_mib=p0.file_mib + (p1.file_mib - p0.file_mib) * frac,
        small_files=round(p0.small_files + (p1.small_files - p0.small_files) * frac),
        phase=p0.phase,
    )


def read_proc_rss_bytes(pid: int | str = "self") -> dict[str, int]:
    """Read VmRSS, RssAnon, RssFile, and RssShmem in bytes from /proc/<pid>/status."""
    result = {"VmRSS": 0, "RssAnon": 0, "RssFile": 0, "RssShmem": 0}
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
        for line in fh:
            for key in result:
                if line.startswith(key + ":"):
                    parts = line.split()
                    if len(parts) >= 2:
                        result[key] = int(parts[1]) * 1024
                    break
    return result


def _round_page(nbytes: int) -> int:
    if nbytes <= 0:
        return 0
    return ((nbytes + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE


def _touch_mapping(buf: mmap.mmap, size: int) -> None:
    """Fault in every page of an mmap buffer with a non-zero byte."""
    if size <= 0:
        return
    addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    ctypes.memset(addr, 0x5A, size)


def _filesystem_type(path: Path) -> int | None:
    """Return Linux statfs f_type magic for path, or None if unavailable."""
    libc_name = ctypes.util.find_library("c") or "libc.so.6"
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
    except OSError:
        return None

    class _StatFS(ctypes.Structure):
        _fields_ = [("f_type", ctypes.c_long), ("_pad", ctypes.c_byte * 128)]

    buf = _StatFS()
    if libc.statfs(os.fsencode(path), ctypes.byref(buf)) != 0:
        return None
    return int(buf.f_type)


class _MmapPool:
    """Manages page-touched anonymous (private or shared) mmap chunks."""

    def __init__(self, flags: int, chunk_bytes: int = CHUNK_BYTES) -> None:
        self._flags = flags
        self._chunk_bytes = _round_page(chunk_bytes)
        self._chunks: list[tuple[mmap.mmap, int]] = []
        self.allocated_bytes = 0

    def _add(self, nbytes: int) -> None:
        remaining = _round_page(nbytes)
        while remaining > 0:
            size = min(remaining, self._chunk_bytes)
            mapping = mmap.mmap(-1, size, flags=self._flags, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            _touch_mapping(mapping, size)
            self._chunks.append((mapping, size))
            self.allocated_bytes += size
            remaining -= size

    def _sub(self, nbytes: int) -> None:
        to_free = nbytes
        while to_free > 0 and self._chunks:
            mapping, size = self._chunks.pop()
            mapping.close()
            self.allocated_bytes -= size
            to_free -= size
        # If popping a whole chunk overshot significantly, put back the remainder.
        overshoot = -to_free
        if overshoot >= 128 * 1024:
            self._add(overshoot)

    def set_allocated_bytes(self, target_bytes: int) -> None:
        target = _round_page(max(0, target_bytes))
        delta = target - self.allocated_bytes
        if abs(delta) < 128 * 1024 and target > 0:
            return
        if target == 0:
            self.close()
            return
        if delta > 0:
            self._add(delta)
        elif delta < 0:
            self._sub(-delta)

    def adjust_delta(self, delta_bytes: int) -> None:
        if delta_bytes > 0:
            self._add(delta_bytes)
        elif delta_bytes < 0:
            self._sub(-delta_bytes)

    def close(self) -> None:
        while self._chunks:
            mapping, _ = self._chunks.pop()
            mapping.close()
        self.allocated_bytes = 0


def raise_nofile_limit() -> tuple[int, int]:
    """Raise soft RLIMIT_NOFILE to the hard limit so large file_mib curves do not hit 1024."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = 65536 if hard == resource.RLIM_INFINITY else hard
    if soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except (OSError, ValueError):
            pass
    return resource.getrlimit(resource.RLIMIT_NOFILE)


class FileCachePool:
    """Manages disk-backed files mapped and touched into Linux page cache."""

    def __init__(self, work_dir: Path, *, allow_tmpfs: bool = False, chunk_bytes: int = CHUNK_BYTES) -> None:
        self._dir = work_dir / "file_cache"
        self._allow_tmpfs = allow_tmpfs
        self._chunk_bytes = _round_page(chunk_bytes)
        self._checked_fs = False
        self._seq = 0
        self._chunks: list[tuple[mmap.mmap, Path, int]] = []
        self.allocated_bytes = 0

    def _ensure_dir(self) -> None:
        if self._checked_fs:
            return
        self._dir.mkdir(parents=True, exist_ok=True)
        fs_type = _filesystem_type(self._dir)
        if not self._allow_tmpfs and fs_type in (TMPFS_MAGIC, RAMFS_MAGIC):
            raise RuntimeError(
                f"file_mib requires a disk-backed --work-dir, not tmpfs/ramfs: {self._dir} "
                "(pass --allow-tmpfs-file to override)"
            )
        self._checked_fs = True

    def _add(self, nbytes: int) -> None:
        self._ensure_dir()
        remaining = _round_page(nbytes)
        while remaining > 0:
            size = min(remaining, self._chunk_bytes)
            path = self._dir / f"chunk_{self._seq:06d}.bin"
            self._seq += 1
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.ftruncate(fd, size)
                mapping = mmap.mmap(fd, size, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                _touch_mapping(mapping, size)
            except BaseException:
                os.close(fd)
                try:
                    os.unlink(path)
                except OSError:
                    pass
                raise
            os.close(fd)
            self._chunks.append((mapping, path, size))
            self.allocated_bytes += size
            remaining -= size

    def _pop_one(self) -> int:
        mapping, path, size = self._chunks.pop()
        try:
            mapping.close()
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        self.allocated_bytes -= size
        return size

    def set_target_bytes(self, target_bytes: int) -> None:
        target = _round_page(max(0, target_bytes))
        if target == 0:
            self.close()
            return
        delta = target - self.allocated_bytes
        if abs(delta) < 128 * 1024:
            return
        if delta > 0:
            self._add(delta)
        else:
            to_free = -delta
            while to_free > 0 and self._chunks:
                to_free -= self._pop_one()
            overshoot = -to_free
            if overshoot >= 128 * 1024:
                self._add(overshoot)

    def close(self) -> None:
        while self._chunks:
            self._pop_one()
        if self._dir.exists():
            shutil.rmtree(self._dir, ignore_errors=True)
        self._checked_fs = False


class SmallFilesPool:
    """Creates, stats/reads, and removes many small files to exercise slab/dentry caches."""

    FANOUT = 256
    PAYLOAD = b"sandyard-ten-yards-small-file-payload\n"

    def __init__(self, work_dir: Path) -> None:
        self._dir = work_dir / "small_files"
        self.count = 0

    def _path_for(self, index: int) -> Path:
        bucket = index // self.FANOUT
        return self._dir / f"d_{bucket:05d}" / f"f_{index:07d}"

    def set_count(self, target: int) -> None:
        target = max(0, int(target))
        if target == self.count:
            return
        if target > self.count:
            self._dir.mkdir(parents=True, exist_ok=True)
            for idx in range(self.count, target):
                path = self._path_for(idx)
                if idx % self.FANOUT == 0:
                    path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, self.PAYLOAD)
                finally:
                    os.close(fd)
                # Stat and read back so the dentry/inode and page stay hot.
                os.stat(path)
                with open(path, "rb") as fh:
                    fh.read(16)
            self.count = target
        else:
            for idx in range(self.count - 1, target - 1, -1):
                path = self._path_for(idx)
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
                if idx % self.FANOUT == 0:
                    try:
                        path.parent.rmdir()
                    except OSError:
                        pass
            self.count = target
            if target == 0 and self._dir.exists():
                shutil.rmtree(self._dir, ignore_errors=True)

    def close(self) -> None:
        if self._dir.exists():
            shutil.rmtree(self._dir, ignore_errors=True)
        self.count = 0


class Player:
    """Applies memory targets across anon, shmem, file cache, and small files."""

    def __init__(
        self,
        *,
        mode: str = "total",
        work_dir: Path | None = None,
        allow_tmpfs_file: bool = False,
    ) -> None:
        if mode not in ("total", "delta"):
            raise ValueError(f"unknown mode: {mode!r}")
        raise_nofile_limit()
        self._mode = mode
        self._own_work_dir = work_dir is None
        if work_dir is None:
            self._work_dir = Path(tempfile.mkdtemp(prefix="ten-yards-player-"))
        else:
            work_dir.mkdir(parents=True, exist_ok=True)
            self._work_dir = Path(tempfile.mkdtemp(prefix="player-", dir=work_dir))
        self.anon = _MmapPool(mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        self.shmem = _MmapPool(mmap.MAP_SHARED | mmap.MAP_ANONYMOUS)
        self.file_cache = FileCachePool(self._work_dir, allow_tmpfs=allow_tmpfs_file)
        self.small_files = SmallFilesPool(self._work_dir)

    def apply(self, anon_mib: float, shmem_mib: float = 0.0, file_mib: float = 0.0, small_files: int = 0) -> None:
        anon_bytes = int(round(max(0.0, anon_mib) * MIB))
        if self._mode == "total":
            if anon_bytes == 0:
                self.anon.close()
            else:
                current_anon = read_proc_rss_bytes()["RssAnon"]
                delta = anon_bytes - current_anon
                if abs(delta) >= 128 * 1024:
                    self.anon.adjust_delta(delta)
        else:
            self.anon.set_allocated_bytes(anon_bytes)

        self.shmem.set_allocated_bytes(int(round(max(0.0, shmem_mib) * MIB)))
        self.file_cache.set_target_bytes(int(round(max(0.0, file_mib) * MIB)))
        self.small_files.set_count(small_files)

    def snapshot(self, elapsed_s: float, target: CurvePoint) -> dict[str, object]:
        rss = read_proc_rss_bytes()
        return {
            "mono_ns": time.monotonic_ns(),
            "elapsed_s": round(elapsed_s, 4),
            "target_anon_mib": round(target.anon_mib, 3),
            "target_shmem_mib": round(target.shmem_mib, 3),
            "target_file_mib": round(target.file_mib, 3),
            "target_small_files": target.small_files,
            "rss_anon_mib": round(rss["RssAnon"] / MIB, 3),
            "rss_shmem_mib": round(rss["RssShmem"] / MIB, 3),
            "rss_file_mib": round(rss["RssFile"] / MIB, 3),
            "vm_rss_mib": round(rss["VmRSS"] / MIB, 3),
            "small_files": self.small_files.count,
        }

    def close(self) -> None:
        try:
            self.anon.close()
        finally:
            try:
                self.shmem.close()
            finally:
                try:
                    self.file_cache.close()
                finally:
                    try:
                        self.small_files.close()
                    finally:
                        shutil.rmtree(self._work_dir, ignore_errors=True)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Replay a memory curve, grow steadily, or trigger a memory burst."
    )
    p.add_argument("--curve", type=Path, help="TSV curve file (columns: time_s, anon_mib, ...)")
    p.add_argument("--interp", choices=("linear", "step"), default="linear", help="Curve interpolation mode")
    p.add_argument("--loop", action="store_true", help="Loop the curve until --duration or signal")
    p.add_argument("--offset", type=float, default=0.0, help="Start offset into the curve in seconds")
    p.add_argument("--duration", type=float, help="Total run duration in seconds")
    p.add_argument("--tick-ms", type=int, default=100, help="Update interval in milliseconds (default: 100)")
    p.add_argument(
        "--mode",
        choices=("total", "delta"),
        default="total",
        help="Match process RssAnon to anon_mib (total) or allocate anon_mib above baseline (delta)",
    )
    p.add_argument("--grow-mib-per-sec", type=float, help="Steady growth rate in MiB/s")
    p.add_argument(
        "--then-grow-mib-per-sec",
        type=float,
        help="After finishing the curve, grow steadily at this MiB/s rate",
    )
    p.add_argument("--start-mib", type=float, default=0.0, help="Starting MiB for --grow-mib-per-sec")
    p.add_argument("--max-mib", type=float, help="Cap in MiB for steady growth")
    p.add_argument(
        "--grow-kind",
        choices=("anon", "shmem", "file"),
        default="anon",
        help="Memory kind for steady growth or burst (default: anon)",
    )
    p.add_argument("--burst-mib", type=float, help="Allocate and touch this many MiB in one burst")
    p.add_argument("--burst-after", type=float, default=0.0, help="Seconds to wait before burst")
    p.add_argument("--hold-after", type=float, default=0.0, help="Seconds to hold after reaching max/burst")
    p.add_argument("--work-dir", type=Path, help="Disk-backed working directory for file_mib and small_files")
    p.add_argument("--allow-tmpfs-file", action="store_true", help="Allow file_mib on tmpfs/ramfs")
    p.add_argument("--stats-out", type=Path, help="Write periodic JSONL snapshots to this file")
    return p


def _sleep_interruptible(seconds: float, stop_flag: list[bool]) -> None:
    if seconds <= 0:
        return
    deadline = time.monotonic() + seconds
    while not stop_flag[0]:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        time.sleep(min(rem, 0.05))


def _apply_grow_target(base: CurvePoint, extra_mib: float, kind: str, max_mib: float | None) -> CurvePoint:
    anon, shmem, file_m = base.anon_mib, base.shmem_mib, base.file_mib
    if kind == "anon":
        anon = anon + extra_mib
        if max_mib is not None:
            anon = min(anon, max_mib)
    elif kind == "shmem":
        shmem = shmem + extra_mib
        if max_mib is not None:
            shmem = min(shmem, max_mib)
    else:
        file_m = file_m + extra_mib
        if max_mib is not None:
            file_m = min(file_m, max_mib)
    return CurvePoint(base.time_s, anon, shmem, file_m, base.small_files, "grow")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    modes_selected = sum(
        bool(x is not None) for x in (args.curve, args.grow_mib_per_sec, args.burst_mib)
    )
    if modes_selected == 0:
        parser.error("specify one of --curve, --grow-mib-per-sec, or --burst-mib")
    if args.curve is None and args.then_grow_mib_per_sec is not None:
        parser.error("--then-grow-mib-per-sec requires --curve")
    if args.grow_mib_per_sec is not None and (args.curve is not None or args.burst_mib is not None):
        parser.error("--grow-mib-per-sec cannot be combined with --curve or --burst-mib")
    if args.burst_mib is not None and args.curve is not None:
        parser.error("--burst-mib cannot be combined with --curve")
    if args.tick_ms <= 0:
        parser.error("--tick-ms must be > 0")
    if args.grow_mib_per_sec is not None and args.grow_mib_per_sec <= 0:
        parser.error("--grow-mib-per-sec must be > 0")
    if args.then_grow_mib_per_sec is not None and args.then_grow_mib_per_sec <= 0:
        parser.error("--then-grow-mib-per-sec must be > 0")
    if args.burst_mib is not None and args.burst_mib < 0:
        parser.error("--burst-mib must be >= 0")

    points = load_curve(args.curve) if args.curve is not None else None
    stop_flag = [False]

    def _handle_signal(_signum: int, _frame: object) -> None:
        stop_flag[0] = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    stats_fh = open(args.stats_out, "w", encoding="utf-8") if args.stats_out else None
    player = Player(mode=args.mode, work_dir=args.work_dir, allow_tmpfs_file=args.allow_tmpfs_file)

    def emit(elapsed_s: float, target: CurvePoint) -> None:
        if stats_fh is not None:
            stats_fh.write(json.dumps(player.snapshot(elapsed_s, target)) + "\n")
            stats_fh.flush()

    try:
        t0 = time.monotonic()
        tick_s = args.tick_ms / 1000.0

        if args.burst_mib is not None:
            _sleep_interruptible(args.burst_after, stop_flag)
            if not stop_flag[0]:
                base = CurvePoint(args.burst_after, 0.0)
                target = _apply_grow_target(base, args.burst_mib, args.grow_kind, None)
                player.apply(target.anon_mib, target.shmem_mib, target.file_mib, target.small_files)
                emit(time.monotonic() - t0, target)
                hold = args.hold_after if args.hold_after > 0 else (
                    max(0.0, args.duration - (time.monotonic() - t0)) if args.duration is not None else 0.0
                )
                if hold > 0:
                    _sleep_interruptible(hold, stop_flag)
                elif args.duration is None and args.hold_after == 0:
                    # Wait until signalled if neither duration nor hold_after was given.
                    while not stop_flag[0]:
                        time.sleep(0.05)
            return 0

        if args.grow_mib_per_sec is not None:
            base = _apply_grow_target(CurvePoint(0.0, 0.0), args.start_mib, args.grow_kind, args.max_mib)
            reached_max_at: float | None = None
            while not stop_flag[0]:
                elapsed = time.monotonic() - t0
                if args.duration is not None and elapsed >= args.duration:
                    break
                target = _apply_grow_target(
                    CurvePoint(elapsed, base.anon_mib, base.shmem_mib, base.file_mib),
                    elapsed * args.grow_mib_per_sec,
                    args.grow_kind,
                    args.max_mib,
                )
                player.apply(target.anon_mib, target.shmem_mib, target.file_mib, target.small_files)
                emit(elapsed, target)
                if args.max_mib is not None:
                    cur = getattr(target, f"{args.grow_kind}_mib")
                    if cur >= args.max_mib:
                        if reached_max_at is None:
                            reached_max_at = elapsed
                        if elapsed - reached_max_at >= args.hold_after:
                            break
                _sleep_interruptible(tick_s, stop_flag)
            return 0

        assert points is not None
        curve_end = points[-1].time_s
        curve_duration = args.duration if args.duration is not None else max(0.0, curve_end - args.offset)
        last_target = points[0]
        applied_any = False
        while not stop_flag[0]:
            elapsed = time.monotonic() - t0
            if not args.loop and elapsed > curve_duration:
                break
            if args.duration is not None and elapsed >= args.duration:
                break
            target = sample_curve(points, elapsed, interp=args.interp, loop=args.loop, offset_s=args.offset)
            player.apply(target.anon_mib, target.shmem_mib, target.file_mib, target.small_files)
            emit(elapsed, target)
            last_target = target
            applied_any = True
            _sleep_interruptible(tick_s, stop_flag)

        # Ensure the final row of a non-looping curve is always applied before moving on.
        if not stop_flag[0] and not args.loop and args.duration is None:
            final_pt = points[-1]
            if not applied_any or last_target != final_pt:
                player.apply(final_pt.anon_mib, final_pt.shmem_mib, final_pt.file_mib, final_pt.small_files)
                emit(time.monotonic() - t0, final_pt)
                last_target = final_pt

        if args.then_grow_mib_per_sec is not None and not stop_flag[0]:
            grow_t0 = time.monotonic()
            reached_max_at = None
            while not stop_flag[0]:
                grow_elapsed = time.monotonic() - grow_t0
                total_elapsed = time.monotonic() - t0
                target = _apply_grow_target(
                    last_target,
                    grow_elapsed * args.then_grow_mib_per_sec,
                    args.grow_kind,
                    args.max_mib,
                )
                player.apply(target.anon_mib, target.shmem_mib, target.file_mib, target.small_files)
                emit(total_elapsed, target)
                if args.max_mib is not None:
                    cur = getattr(target, f"{args.grow_kind}_mib")
                    if cur >= args.max_mib:
                        if reached_max_at is None:
                            reached_max_at = grow_elapsed
                        if grow_elapsed - reached_max_at >= args.hold_after:
                            break
                _sleep_interruptible(tick_s, stop_flag)
        return 0
    finally:
        player.close()
        if stats_fh is not None:
            stats_fh.close()


if __name__ == "__main__":
    raise SystemExit(main())
