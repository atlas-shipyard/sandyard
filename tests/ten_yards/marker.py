#!/usr/bin/env python3
"""Launcher for the memory-locked monotonic marker and unlocked desktop canary (marker.c).

Compiles marker.c on demand and runs it in `no-fsync`, `fsync`, `canary`,
`both` (no-fsync + fsync), or `all` (no-fsync + fsync + canary) mode as
separate OS processes. Starts processes in the user's `app.slice` via
`systemd-run --user --scope --slice=app.slice` when a user systemd bus is
available, and marker.c records its actual cgroup path in the header.
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "marker.c"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import player  # noqa: E402


def _check_disk_backed(path: Path, label: str) -> None:
    """Refuse tmpfs/ramfs so fsync marks and canary page refaults actually hit disk."""
    probe = path.resolve().parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    fs_type = player._filesystem_type(probe)
    if fs_type in (player.TMPFS_MAGIC, player.RAMFS_MAGIC):
        raise ValueError(
            f"{label} requires a disk-backed directory, not tmpfs/ramfs: {probe}"
        )


def default_binary_path() -> Path:
    target = os.environ.get("CARGO_TARGET_DIR")
    if target:
        base = Path(target)
    else:
        base = HERE.parents[1] / "target"
    return base / "ten_yards" / "marker"


def ensure_marker_binary(bin_path: Path | None = None) -> Path:
    """Compile marker.c if the binary is missing or older than the source."""
    dest = bin_path if bin_path is not None else default_binary_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_mtime_ns >= SOURCE.stat().st_mtime_ns:
        return dest
    tmp = dest.parent / f".marker.build.{os.getpid()}"
    try:
        subprocess.run(
            ["cc", "-O2", "-Wall", "-Wextra", "-Werror", str(SOURCE), "-o", str(tmp)],
            check=True,
        )
        os.replace(tmp, dest)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return dest


def user_systemd_available() -> bool:
    """Return True if systemd-run and the user systemd D-Bus socket exist."""
    if shutil.which("systemd-run") is None:
        return False
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        return False
    return (Path(runtime) / "bus").exists()


def wrap_app_slice(cmd: list[str], *, use_app_slice: bool, require_app_slice: bool = False) -> list[str]:
    if not use_app_slice:
        return cmd
    if user_systemd_available():
        return ["systemd-run", "--user", "--scope", "--slice=app.slice", "--quiet", *cmd]
    if require_app_slice:
        raise RuntimeError("app.slice requested (--require-app-slice) but user systemd bus is unavailable")
    return cmd


def build_cmd(
    binary: Path,
    *,
    mode: str,
    out: Path,
    interval_ms: int = 100,
    duration_ms: int = 0,
    count: int = 0,
    no_mlock: bool = False,
    canary_file: Path | None = None,
    canary_mib: int = 64,
    canary_pages: int = 16,
    work_ms: int = 5,
) -> list[str]:
    cmd = [
        str(binary),
        "--mode",
        mode,
        "--out",
        str(out),
        "--interval-ms",
        str(interval_ms),
    ]
    if duration_ms > 0:
        cmd += ["--duration-ms", str(duration_ms)]
    if count > 0:
        cmd += ["--count", str(count)]
    if no_mlock:
        cmd.append("--no-mlock")
    if mode == "canary":
        if canary_file is None:
            raise ValueError("canary mode requires canary_file")
        cmd += [
            "--canary-file",
            str(canary_file),
            "--canary-mib",
            str(canary_mib),
            "--canary-pages",
            str(canary_pages),
            "--work-ms",
            str(work_ms),
        ]
    return cmd


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Run the 100 ms monotonic marker and/or unlocked canary in app.slice."
    )
    p.add_argument("--mode", choices=("no-fsync", "fsync", "canary", "both", "all"), required=True)
    p.add_argument("--out", type=Path, help="Output TSV file (for no-fsync, fsync, or canary)")
    p.add_argument("--out-dir", type=Path, help="Output directory (for --mode both or all)")
    p.add_argument("--out-no-fsync", type=Path, help="Override no-fsync output path")
    p.add_argument("--out-fsync", type=Path, help="Override fsync output path")
    p.add_argument("--out-canary", type=Path, help="Override canary output path")
    p.add_argument("--canary-file", type=Path, help="Backing file for canary page rotation")
    p.add_argument("--canary-mib", type=int, default=64, help="Canary backing file size in MiB (default: 64)")
    p.add_argument("--canary-pages", type=int, default=16, help="Canary pages read per tick (default: 16)")
    p.add_argument("--work-ms", type=int, default=5, help="Canary CPU work per tick in ms (default: 5)")
    p.add_argument("--interval-ms", type=int, default=100, help="Mark interval in ms (default: 100)")
    p.add_argument("--duration", type=float, default=0.0, help="Run duration in seconds (0 = until signal)")
    p.add_argument("--count", type=int, default=0, help="Number of marks to write (0 = unlimited)")
    p.add_argument("--no-mlock", action="store_true", help="Disable mlockall (not recommended)")
    p.add_argument("--no-app-slice", action="store_true", help="Do not wrap with systemd-run --slice=app.slice")
    p.add_argument("--require-app-slice", action="store_true", help="Fail if user app.slice is unavailable")
    p.add_argument("--bin", dest="bin_path", type=Path, help="Compiled marker binary path")
    return p


def _cleanup_file(path: Path | None) -> None:
    if path is None:
        return
    try:
        path.unlink()
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.interval_ms <= 0:
        parser.error("--interval-ms must be > 0")
    if args.duration < 0:
        parser.error("--duration must be >= 0")
    if args.count < 0:
        parser.error("--count must be >= 0")
    if args.canary_mib <= 0 or args.canary_pages <= 0 or args.work_ms < 0:
        parser.error("invalid canary parameters")

    duration_ms = int(round(args.duration * 1000))
    binary = ensure_marker_binary(args.bin_path)
    use_app_slice = not args.no_app_slice

    cmds: list[list[str]] = []
    temp_canary_file: Path | None = None

    if args.mode in ("no-fsync", "fsync", "canary"):
        if args.out is None:
            parser.error(f"--mode {args.mode} requires --out")
        cfile = args.canary_file
        try:
            if args.mode == "fsync":
                _check_disk_backed(args.out, "fsync marker output")
            if args.mode == "canary":
                if cfile is None:
                    cfile = args.out.parent / f".canary_data_{os.getpid()}.bin"
                    temp_canary_file = cfile
                _check_disk_backed(cfile, "canary backing file")
        except ValueError as exc:
            parser.error(str(exc))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if cfile is not None:
            cfile.parent.mkdir(parents=True, exist_ok=True)
        cmd = build_cmd(
            binary,
            mode=args.mode,
            out=args.out,
            interval_ms=args.interval_ms,
            duration_ms=duration_ms,
            count=args.count,
            no_mlock=args.no_mlock,
            canary_file=cfile,
            canary_mib=args.canary_mib,
            canary_pages=args.canary_pages,
            work_ms=args.work_ms,
        )
        cmds.append(wrap_app_slice(cmd, use_app_slice=use_app_slice, require_app_slice=args.require_app_slice))
    else:
        if args.out_dir is not None:
            out_mem = args.out_no_fsync or (args.out_dir / "marks_no_fsync.tsv")
            out_disk = args.out_fsync or (args.out_dir / "marks_fsync.tsv")
            out_can = args.out_canary or (args.out_dir / "marks_canary.tsv")
        elif args.out_no_fsync is not None and args.out_fsync is not None:
            out_mem, out_disk = args.out_no_fsync, args.out_fsync
            out_can = args.out_canary
        else:
            parser.error(f"--mode {args.mode} requires --out-dir or explicit output paths")

        try:
            _check_disk_backed(out_disk, "fsync marker output")
        except ValueError as exc:
            parser.error(str(exc))

        cfile = None
        if args.mode == "all":
            if out_can is None:
                parser.error("--mode all requires --out-dir or --out-canary")
            cfile = args.canary_file
            if cfile is None:
                cfile = out_can.parent / f".canary_data_{os.getpid()}.bin"
                temp_canary_file = cfile
            try:
                _check_disk_backed(cfile, "canary backing file")
            except ValueError as exc:
                parser.error(str(exc))

        out_mem.parent.mkdir(parents=True, exist_ok=True)
        out_disk.parent.mkdir(parents=True, exist_ok=True)
        if out_can is not None:
            out_can.parent.mkdir(parents=True, exist_ok=True)
        if cfile is not None:
            cfile.parent.mkdir(parents=True, exist_ok=True)

        for m, out_p in (("no-fsync", out_mem), ("fsync", out_disk)):
            c = build_cmd(
                binary,
                mode=m,
                out=out_p,
                interval_ms=args.interval_ms,
                duration_ms=duration_ms,
                count=args.count,
                no_mlock=args.no_mlock,
            )
            cmds.append(wrap_app_slice(c, use_app_slice=use_app_slice, require_app_slice=args.require_app_slice))

        if args.mode == "all":
            assert out_can is not None and cfile is not None
            c = build_cmd(
                binary,
                mode="canary",
                out=out_can,
                interval_ms=args.interval_ms,
                duration_ms=duration_ms,
                count=args.count,
                canary_file=cfile,
                canary_mib=args.canary_mib,
                canary_pages=args.canary_pages,
                work_ms=args.work_ms,
            )
            cmds.append(wrap_app_slice(c, use_app_slice=use_app_slice, require_app_slice=args.require_app_slice))

    procs: list[subprocess.Popen[bytes]] = []
    forwarded = [False]

    def _forward(signum: int, _frame: object) -> None:
        if forwarded[0]:
            return
        forwarded[0] = True
        for proc in procs:
            if proc.poll() is None:
                try:
                    proc.send_signal(signum)
                except OSError:
                    pass

    signal.signal(signal.SIGTERM, _forward)
    signal.signal(signal.SIGINT, _forward)

    try:
        for cmd in cmds:
            procs.append(subprocess.Popen(cmd))
        rcs = [proc.wait() for proc in procs]
        return 0 if all(rc == 0 for rc in rcs) else 1
    finally:
        for proc in procs:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    proc.wait()
        _cleanup_file(temp_canary_file)


if __name__ == "__main__":
    raise SystemExit(main())
