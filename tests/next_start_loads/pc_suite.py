#!/usr/bin/env python3
"""F190 start-load verification suite for all four pinned presets (`claude`, `codex`, `grok`, `omp`).

For each preset (unsigned-in terminal start, no account or API key):
  1. Run 1 (trace): records observed file opens, probes, execs, reads, and process cwd
     inheritance under `strace` in an ordinary locked preset yard, failing closed on
     unresolved, unmatched, orphan-resumed, or unfinished file/regular-read records.
  2. Run 1 (mutate): runs `mutate_in_yard.py` inside the same ordinary locked preset yard,
     checking every expected locked file, locked directory, reset_on_start, cleaned_on_start,
     and reset_tmp target (without accepting EXDEV as lock proof).
  3. Run 2 (next start): starts the real binary again in the same yard under `strace`,
     verifying completion milestones and terminal screen markers before the runner's deliberate
     stop, verifying every observed path under the yard home or project copy is listed in
     `inventory.json`, verifying reset/cleaned/tmp outcomes on disk, and checking that no
     planted canary text was observed in a successful `read`/`pread64`.
  4. Positive control (unlocked yard): in a separate raw yard (no preset locks), Run 1 changes
     the preset's config file with a distinct canary and Run 2 starts the real agent under
     `strace`, proving Run 2 observes that canary text in a successful read.
  5. Live OMP RED check: creates a harmless readable file (`/home/yard/.omp/agent/vnext-unlisted-hook.js`),
     runs an OMP wrapper that reads it (`cat ... && exec omp`), and verifies `judge_live_red_check`
     turns RED solely because of that exact extra file with its fixture text observed in a read
     (`read`/`pread64`) or with the file counted as read through `splice`/`sendfile`/`copy_file_range`.

The runner computes and records each binary's SHA-256 digest (pin comparison against `agents.json`
is performed by the caller/download verifier). Paths listed under `unobserved_in_this_scenario`
carry hypothesized trigger conditions (such as signed-in or prompted sessions, or alternative
path selection) and are not claimed covered by unsigned-in starts.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import judge
import strace_parser

ANSI_ESCAPE_RE = re.compile(rb"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[ -/]*[0-~])")
SCREEN_SPACE_RE = re.compile(r"[\s─]")
TRACE_DRAIN_SECONDS = 5.0


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _normalize_screen(raw: bytes) -> str:
    plain = ANSI_ESCAPE_RE.sub(b"", raw).decode("utf-8", errors="replace")
    return SCREEN_SPACE_RE.sub("", plain)


def _strace_trace_expr(arch: str) -> str:
    reads = "read,pread64,splice,sendfile,copy_file_range"
    if arch == "aarch64":
        return f"%file,{reads},clone,clone3"
    return f"%file,{reads},clone,clone3,fork,vfork"


# Each child makes one specific read of the planted file. Different versions of cat
# can choose different system calls even for the same file.
READ_PROGRAMS = {
    "read": "n = len(os.read(src, size))",
    "splice": "r, w = os.pipe()\nn = os.splice(src, w, size)",
    "sendfile": "r, w = os.pipe()\nn = os.sendfile(w, src, 0, size)",
    "copy_file_range": (
        "dst = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
        "n = os.copy_file_range(src, dst, size)"
    ),
}


def _counted_transfer_read(parsed: dict[str, Any], root: str, rel: str, syscall: str) -> bool:
    for entry in parsed.get("entries") or []:
        if entry.get("root") == root and entry.get("path") == rel:
            syscalls = entry.get("syscalls") or []
            return entry.get("content_read_ok") is True and syscall in syscalls
    return False


def _run_self_check_strace(cmd: list[str], trace_out: Path, arch: str) -> None:
    if trace_out.exists():
        trace_out.unlink()
    proc = subprocess.run(
        [
            "/usr/bin/strace",
            "-f",
            "-qq",
            "-s",
            "512",
            "-y",
            "-e",
            f"trace={_strace_trace_expr(arch)}",
            "-o",
            str(trace_out),
            *cmd,
        ],
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"self-check command {cmd!r} exited {proc.returncode}: {(proc.stderr or '')[-500:]}"
        )
    if not trace_out.is_file():
        raise AssertionError(f"self-check produced no strace log at {trace_out}")


def self_check_transfer_read(kind: str, work_dir: Path | None = None, arch: str | None = None) -> None:
    """Require a complete read of the planted file through the requested syscall."""
    if kind not in READ_PROGRAMS:
        raise AssertionError(f"unknown read kind {kind!r}")
    parent = work_dir if work_dir is not None else ROOT / "target"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"check-{kind}-", dir=parent) as tmp:
        base = Path(tmp).resolve()
        planted = base / "planted.txt"
        trace_out = base / "trace.log"
        marker = f"PC_SUITE_SELF_CHECK_{kind}"
        planted.write_text(marker + "\n", encoding="utf-8")
        program = (
            "import os, sys\n"
            "src = os.open(sys.argv[1], os.O_RDONLY)\n"
            "size = os.fstat(src).st_size\n"
            f"{READ_PROGRAMS[kind]}\n"
            "if n != size or not n:\n"
            "    raise SystemExit(f'read {n} of {size} bytes')\n"
        )
        cmd = [sys.executable, "-I", "-S", "-c", program, str(planted), str(base / "dest.txt")]
        _run_self_check_strace(cmd, trace_out, arch or platform.machine())
        parsed = strace_parser.parse_strace_log(
            trace_out.read_text(encoding="utf-8", errors="replace"),
            home_root=str(base),
            copy_root=str(base / "copy"),
            initial_cwd=str(base),
            canaries=[marker],
        )
        if kind == "read" and parsed["canary_reads"][marker] != [{"root": "home", "path": "planted.txt"}]:
            raise AssertionError("self-check for read did not find the planted text in the read buffer")
        counted = _counted_transfer_read(parsed, "home", "planted.txt", kind) or (
            kind == "sendfile" and _counted_transfer_read(parsed, "home", "planted.txt", "sendfile64")
        )
        if not counted:
            raise AssertionError(
                f"self-check for {kind} did not count a read of planted.txt: "
                f"entries={parsed.get('entries')!r} unmatched={parsed.get('unmatched_lines')}"
            )


def self_check_read_syscalls(work_dir: Path | None = None, arch: str | None = None) -> None:
    """Check each supported way of reading independently of the system utilities."""
    for kind in READ_PROGRAMS:
        self_check_transfer_read(kind, work_dir=work_dir, arch=arch)


def _inspect_host_path(path: Path) -> tuple[str, str]:
    """Returns `(entry_type, err_msg)` using lstat so symlinks/dirs are never confused with absent."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "absent", ""
    except OSError as exc:
        return "error", str(exc)
    if stat.S_ISREG(st.st_mode):
        return "file", ""
    if stat.S_ISDIR(st.st_mode):
        return "dir", ""
    if stat.S_ISLNK(st.st_mode):
        return "symlink", ""
    return "other", ""


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    capture: bool = False,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        check=check,
        text=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        timeout=timeout,
    )


def _check_completion_endpoint(
    endpoint: dict[str, Any],
    raw_screen: bytes,
    trace_log_path: Path | None,
    trace_initial_cwd: str,
    trace_ignore_paths: set[str] | None,
) -> bool:
    kind = endpoint.get("kind")
    if kind == "screen":
        return str(endpoint["marker"]) in _normalize_screen(raw_screen)
    if kind == "trace_path":
        if trace_log_path is None or not trace_log_path.is_file():
            return False
        try:
            text = trace_log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        target_path = str(endpoint["path"])
        if target_path not in text:
            return False
        parsed = strace_parser.parse_strace_log(
            text,
            initial_cwd=trace_initial_cwd,
            ignore_paths=trace_ignore_paths,
        )
        req_root = str(endpoint["root"])
        req_mode = str(endpoint.get("mode", "opened_read_ok"))
        return any(
            e.get("root") == req_root
            and e.get("path") == target_path
            and (req_mode != "opened_read_ok" or e.get("opened_read_ok") is True)
            for e in parsed["entries"]
        )
    raise ValueError(f"unsupported completion_endpoint kind: {kind!r}")


def startup_trace(path: Path, status: dict[str, Any]) -> str:
    """Use the exact bytes observed before Ctrl-C, excluding shutdown activity."""
    with path.open("rb") as f:
        data = f.read(status.get("startup_trace_bytes", -1))
    if "startup_trace_sha256" in status and hashlib.sha256(data).hexdigest() != status["startup_trace_sha256"]:
        raise RuntimeError("startup trace changed after the endpoint")
    return data.decode("utf-8", errors="replace")


def run_in_pty(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    settle_seconds: float,
    max_seconds: float,
    sandyard_bin: Path,
    yard_name: str,
    completion_endpoint: dict[str, Any] | None = None,
    trace_log_path: Path | None = None,
    trace_initial_cwd: str = "/work/shop",
    trace_ignore_paths: set[str] | None = None,
    post_marker_settle_seconds: float = 5.0,
    grace_seconds: float = 5.0,
    extra_args: list[str] | None = None,
) -> tuple[int | None, str, dict[str, Any]]:
    if trace_log_path is not None and trace_log_path.exists():
        try:
            trace_log_path.unlink()
        except OSError:
            pass
    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 160, 0, 0))
    except OSError:
        pass
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave_fd)
    chunks: list[bytes] = []
    start = time.monotonic()
    yard_ready_at: float | None = None
    endpoint_seen_at: float | None = None
    endpoint_seen_before_stop = False
    stop_initiated_at: float | None = None
    stop_reason = "process_exited"
    second_ctrl_c_sent = False
    stop_proc: subprocess.Popen[bytes] | None = None
    timed_out = False
    last_trace_size = -1
    trace_boundary: dict[str, Any] = {}
    try:
        while True:
            now = time.monotonic()
            elapsed = now - start
            if proc.poll() is not None:
                break

            # Only check trace-based endpoints while stop has NOT been initiated yet.
            if (
                completion_endpoint is not None
                and completion_endpoint.get("kind") == "trace_path"
                and yard_ready_at is not None
                and stop_initiated_at is None
                and endpoint_seen_at is None
                and trace_log_path is not None
            ):
                try:
                    cur_size = trace_log_path.stat().st_size
                except OSError:
                    cur_size = -1
                if cur_size != last_trace_size and cur_size > 0:
                    last_trace_size = cur_size
                    if _check_completion_endpoint(
                        completion_endpoint,
                        b"",
                        trace_log_path,
                        trace_initial_cwd,
                        trace_ignore_paths,
                    ):
                        endpoint_seen_at = now

            should_stop = False
            if yard_ready_at is not None and stop_initiated_at is None:
                if completion_endpoint is not None:
                    if endpoint_seen_at is not None:
                        if (now - endpoint_seen_at) >= post_marker_settle_seconds:
                            endpoint_seen_before_stop = True
                            stop_reason = "endpoint_reached"
                            should_stop = True
                    elif (now - yard_ready_at) >= settle_seconds:
                        # Final check strictly BEFORE freezing and sending Ctrl-C.
                        if _check_completion_endpoint(
                            completion_endpoint,
                            b"".join(chunks),
                            trace_log_path,
                            trace_initial_cwd,
                            trace_ignore_paths,
                        ):
                            endpoint_seen_at = now
                        else:
                            endpoint_seen_before_stop = False
                            stop_reason = "deadline_without_endpoint"
                            should_stop = True
                elif (now - yard_ready_at) >= settle_seconds:
                    stop_reason = "settle_elapsed"
                    should_stop = True

            if should_stop and endpoint_seen_at is not None and trace_log_path is not None:
                # Keep the entire startup recording through the settle period.
                # If a file read is still in flight, wait for its result before
                # freezing the trace. Ctrl-C itself can start new SQLite reads.
                try:
                    data = trace_log_path.read_bytes()
                except FileNotFoundError:
                    data = b""
                if data and not strace_parser.parse_strace_log(
                    data.decode("utf-8", errors="replace"),
                    initial_cwd=trace_initial_cwd,
                    ignore_paths=trace_ignore_paths,
                )["unfinished_file_syscalls"]:
                    trace_boundary = {
                        "startup_trace_bytes": len(data),
                        "startup_trace_sha256": hashlib.sha256(data).hexdigest(),
                    }
                elif now - endpoint_seen_at >= post_marker_settle_seconds + TRACE_DRAIN_SECONDS:
                    stop_reason = "unfinished_trace"
                else:
                    should_stop = False

            if should_stop and stop_initiated_at is None:
                stop_initiated_at = now
                try:
                    os.write(master_fd, b"\x03")
                except OSError:
                    pass
            elif stop_initiated_at is not None and stop_proc is None:
                if not second_ctrl_c_sent and (now - stop_initiated_at) >= 1.0:
                    second_ctrl_c_sent = True
                    try:
                        os.write(master_fd, b"\x03")
                    except OSError:
                        pass
                if (now - stop_initiated_at) >= grace_seconds:
                    stop_proc = subprocess.Popen(
                        [str(sandyard_bin), "stop", "--yard", yard_name],
                        cwd=cwd,
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )

            if elapsed >= max_seconds:
                timed_out = True
                if stop_initiated_at is None:
                    stop_reason = "timed_out"
                proc.kill()
                break
            rlist, _, _ = select.select([master_fd], [], [], 0.2)
            if rlist:
                try:
                    data = os.read(master_fd, 4096)
                    if not data:
                        break
                    chunks.append(data)
                    # Freeze endpoint detection at stop_initiated_at: never count screen text
                    # arriving after the first Ctrl-C or during final drain.
                    if stop_initiated_at is None:
                        raw = b"".join(chunks)
                        if yard_ready_at is None and b"Yard ready:" in raw:
                            yard_ready_at = time.monotonic()
                        if (
                            completion_endpoint is not None
                            and completion_endpoint.get("kind") == "screen"
                            and yard_ready_at is not None
                            and endpoint_seen_at is None
                            and _check_completion_endpoint(
                                completion_endpoint,
                                raw,
                                trace_log_path,
                                trace_initial_cwd,
                                trace_ignore_paths,
                            )
                        ):
                            endpoint_seen_at = time.monotonic()
                except OSError:
                    break
        while True:
            rlist, _, _ = select.select([master_fd], [], [], 0.1)
            if not rlist:
                break
            try:
                data = os.read(master_fd, 4096)
                if not data:
                    break
                chunks.append(data)
            except OSError:
                break
        rc = proc.wait(timeout=120)
    finally:
        if stop_proc is not None:
            try:
                stop_proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                stop_proc.kill()
                stop_proc.wait(timeout=10)
        os.close(master_fd)
    if stop_initiated_at is None:
        endpoint_seen_before_stop = endpoint_seen_at is not None
    raw_all = b"".join(chunks)
    text = raw_all.decode("utf-8", errors="replace")
    status: dict[str, Any] = {
        "rc": rc,
        "yard_ready": yard_ready_at is not None,
        "stopped_after_settle": stop_initiated_at is not None,
        "stop_reason": stop_reason,
        "timed_out": timed_out,
        **trace_boundary,
        "extra_args": list(extra_args) if extra_args is not None else [],
    }
    if completion_endpoint is not None:
        status["endpoint_seen_before_stop"] = endpoint_seen_before_stop
        if completion_endpoint.get("kind") == "screen":
            status["output_marker_seen"] = endpoint_seen_before_stop
    return rc, text, status


def init_git_project(project_dir: Path) -> None:
    project_dir.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "init", "-q", "--template=", "-b", "main"], cwd=project_dir)
    (project_dir / "README.md").write_text("hello\n", encoding="utf-8")
    run_cmd(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "add", "README.md"], cwd=project_dir)
    run_cmd(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "initial"],
        cwd=project_dir,
    )


def write_strace_wrapper(path: Path, real_bin: Path, trace_out: str, arch: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    trace_expr = _strace_trace_expr(arch)
    script = (
        "#!/bin/sh\n"
        f"exec /usr/bin/strace -f -qq -s 512 -y -e trace={trace_expr} "
        f"-o {shlex.quote(trace_out)} {shlex.quote(str(real_bin))} \"$@\"\n"
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


def write_mutate_wrapper(path: Path, mutate_script: Path, spec_inside: str, out_inside: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    script = (
        "#!/bin/sh\n"
        f"exec /usr/bin/python3 -I {shlex.quote(str(mutate_script))} "
        f"{shlex.quote(spec_inside)} {shlex.quote(out_inside)}\n"
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


def _is_emulation_startup_timeout(text: str) -> bool:
    return (
        "nono check timed out" in text
        or "The command did not start in time." in text
        or "doorway check timed out" in text
    )


def run_in_pty_with_retry(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    settle_seconds: float,
    max_seconds: float,
    sandyard_bin: Path,
    yard_name: str,
    retries: int = 1,
    completion_endpoint: dict[str, Any] | None = None,
    trace_log_path: Path | None = None,
    trace_initial_cwd: str = "/work/shop",
    trace_ignore_paths: set[str] | None = None,
    post_marker_settle_seconds: float = 5.0,
    grace_seconds: float = 5.0,
    extra_args: list[str] | None = None,
) -> tuple[int | None, str, dict[str, Any]]:
    last_rc: int | None = None
    last_out = ""
    last_status: dict[str, Any] = {
        "rc": None,
        "yard_ready": False,
        "stopped_after_settle": False,
        "stop_reason": "timed_out",
        "timed_out": True,
        "extra_args": list(extra_args) if extra_args is not None else [],
    }
    for attempt in range(1, retries + 1):
        rc, out, status = run_in_pty(
            cmd,
            cwd=cwd,
            env=env,
            settle_seconds=settle_seconds,
            max_seconds=max_seconds,
            sandyard_bin=sandyard_bin,
            yard_name=yard_name,
            completion_endpoint=completion_endpoint,
            trace_log_path=trace_log_path,
            trace_initial_cwd=trace_initial_cwd,
            trace_ignore_paths=trace_ignore_paths,
            post_marker_settle_seconds=post_marker_settle_seconds,
            grace_seconds=grace_seconds,
            extra_args=extra_args,
        )
        last_rc, last_out, last_status = rc, out, status
        if not _is_emulation_startup_timeout(out) or attempt == retries:
            return rc, out, status
        print(f"  [retry {attempt}/{retries}] startup probe/launch timed out under emulation; retrying", flush=True)
        time.sleep(3)
    return last_rc, last_out, last_status


def run_cmd_with_retry(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    retries: int = 1,
) -> subprocess.CompletedProcess[str]:
    for attempt in range(1, retries + 1):
        proc = run_cmd(cmd, cwd=cwd, env=env, check=False, capture=True)
        if proc.returncode == 0:
            return proc
        if not _is_emulation_startup_timeout(proc.stderr or "") or attempt == retries:
            raise subprocess.CalledProcessError(
                proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
            )
        print(f"  [retry {attempt}/{retries}] startup probe/launch timed out under emulation; retrying", flush=True)
        time.sleep(3)
    raise AssertionError("unreachable")


def run_pc_suite(
    *,
    sandyard_bin: Path,
    agent_bins: dict[str, Path],
    work_dir: Path,
    arch: str = "x86_64",
) -> dict[str, Any]:
    self_check_read_syscalls(work_dir=work_dir, arch=arch)
    inv = judge.load_inventory()
    emulated = arch == "aarch64"
    retries = 6 if emulated else 1
    grace_s = 15.0 if emulated else 5.0
    trace_expr = _strace_trace_expr(arch)
    base = work_dir / f"f190-{arch}"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)

    project = base / "project"
    init_git_project(project)

    env = {
        "HOME": str(base / "home"),
        "XDG_CONFIG_HOME": str(base / "config"),
        "XDG_DATA_HOME": str(base / "data"),
        "XDG_STATE_HOME": str(base / "state"),
        "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"],
        "DBUS_SESSION_BUS_ADDRESS": os.environ.get("DBUS_SESSION_BUS_ADDRESS", ""),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "TERM": "xterm-256color",
    }
    for k in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        Path(env[k]).mkdir(parents=True, exist_ok=True)
    config_dir = Path(env["XDG_CONFIG_HOME"]) / "sandyard"
    config_dir.mkdir(parents=True, exist_ok=True)

    helper_dir = base / "zz-helpers"
    helper_dir.mkdir(parents=True)
    mutate_script = helper_dir / "mutate_in_yard.py"
    shutil.copy2(HERE / "mutate_in_yard.py", mutate_script)
    mutate_script.chmod(0o755)

    preset_run_cfg = {
        "claude": {
            "bin_name": "claude",
            "extra_args": [],
            "settle_s": 120.0 if emulated else 30.0,
            "post_marker_settle_s": 10.0 if emulated else 5.0,
            "yard_time_limit": "420s" if emulated else "90s",
            "max_pty_s": 480.0 if emulated else 120.0,
            "ctrl_settle_s": 60.0 if emulated else 12.0,
            "ctrl_args": ["--permission-mode", "bypassPermissions", "--strict-mcp-config"],
        },
        "codex": {
            "bin_name": "codex",
            "extra_args": [],
            "settle_s": 120.0 if emulated else 45.0,
            "post_marker_settle_s": 15.0 if emulated else 5.0,
            "yard_time_limit": "420s" if emulated else "90s",
            "max_pty_s": 480.0 if emulated else 120.0,
            "ctrl_settle_s": 120.0 if emulated else 12.0,
            "ctrl_args": ["--no-daemon"],
        },
        "grok": {
            "bin_name": "grok",
            "extra_args": [],
            "settle_s": 120.0 if emulated else 45.0,
            "post_marker_settle_s": 15.0 if emulated else 5.0,
            "yard_time_limit": "420s" if emulated else "90s",
            "max_pty_s": 480.0 if emulated else 120.0,
            "ctrl_settle_s": 90.0 if emulated else 12.0,
            "ctrl_args": [
                "--permission-mode",
                "bypassPermissions",
                "--no-leader",
                "--sandbox",
                "off",
                "--no-auto-update",
            ],
        },
        "omp": {
            "bin_name": "omp",
            "extra_args": [],
            "settle_s": 900.0 if emulated else 60.0,
            "post_marker_settle_s": 15.0 if emulated else 5.0,
            "yard_time_limit": "1200s" if emulated else "120s",
            "max_pty_s": 1260.0 if emulated else 150.0,
            "ctrl_settle_s": 180.0 if emulated else 20.0,
            "ctrl_args": [
                "--cwd",
                "/work/shop",
                "--no-extensions",
                "--no-skills",
                "--no-rules",
                "--no-lsp",
                "--only-mcp",
                "__none__",
                "--offline",
                "--config",
                "/home/yard/.omp/agent/config.yml",
                "-p",
                "hi",
            ],
        },
    }

    suite_data: dict[str, Any] = {"arch": arch, "presets": {}}
    omp_real_bin_in_yard: Path | None = None

    for preset_name, cfg in preset_run_cfg.items():
        print(f"\n=== F190 {arch} full test: {preset_name} ===", flush=True)
        real_bin = agent_bins[preset_name].resolve()
        bin_sha256 = sha256_file(real_bin)
        real_src_dir = real_bin.parent
        rel_bin_in_src = Path(real_bin.name)
        if (real_src_dir.parent / "codex-package.json").is_file():
            real_src_dir = real_src_dir.parent
            rel_bin_in_src = real_bin.relative_to(real_src_dir)
        real_holder = base / f"zz-real-{preset_name}"
        real_pkg_dir = real_holder / "pkg"
        shutil.copytree(real_src_dir, real_pkg_dir)
        real_bin_in_yard = real_pkg_dir / rel_bin_in_src
        if preset_name == "omp":
            omp_real_bin_in_yard = real_bin_in_yard

        wrap_trace_dir = base / f"00-trace-{preset_name}"
        wrap_mutate_dir = base / f"00-mutate-{preset_name}"
        write_strace_wrapper(wrap_trace_dir / cfg["bin_name"], real_bin_in_yard, "/home/yard/.a3_strace.log", arch)

        spec_targets = judge.expected_targets(preset_name, inv, arch)
        spec_host = helper_dir / f"spec-{preset_name}.json"
        spec_host.write_text(json.dumps({"targets": spec_targets}, indent=2) + "\n", encoding="utf-8")
        write_mutate_wrapper(
            wrap_mutate_dir / cfg["bin_name"],
            mutate_script,
            str(spec_host),
            "/home/yard/.a3_mutate_result.json",
        )

        yard_name = f"f190-locked-{preset_name}"
        yard_home = Path(env["XDG_DATA_HOME"]) / "sandyard/yards" / yard_name / "home"
        initial_cwd = "/" if preset_name == "omp" else "/work/shop"
        endpoint = inv["presets"][preset_name]["completion_endpoint"]
        trace_ignore = {"/home/yard/.a3_strace.log", "/home/yard/.a3_mutate_result.json"}
        trace1_host = yard_home / ".a3_strace.log"

        # --- Step 1: Run 1 strace of real agent in ordinary locked preset yard ---
        (config_dir / "config.toml").write_text(
            "tool_dirs = " + json.dumps([str(wrap_trace_dir), str(real_holder)]) + "\n",
            encoding="utf-8",
        )
        rc1, out1, status1 = run_in_pty_with_retry(
            [str(sandyard_bin), "run", "--yard", yard_name, "--memory", "2G", "--time-limit", cfg["yard_time_limit"], preset_name, *cfg["extra_args"]],
            cwd=project,
            env=env,
            settle_seconds=cfg["settle_s"],
            max_seconds=cfg["max_pty_s"],
            sandyard_bin=sandyard_bin,
            yard_name=yard_name,
            retries=retries,
            completion_endpoint=endpoint,
            trace_log_path=trace1_host,
            trace_initial_cwd=initial_cwd,
            trace_ignore_paths=trace_ignore,
            post_marker_settle_seconds=cfg["post_marker_settle_s"],
            grace_seconds=grace_s,
            extra_args=cfg["extra_args"],
        )
        if not trace1_host.is_file():
            raise RuntimeError(f"{preset_name}: Run 1 produced no strace log (rc={rc1}): {out1[-1500:]}")
        run1_strace = strace_parser.parse_strace_log(
            startup_trace(trace1_host, status1),
            initial_cwd=initial_cwd,
            ignore_paths=trace_ignore,
        )
        trace1_host.unlink()
        print(
            f"  Run 1 trace: rc={rc1} stopped={status1['stopped_after_settle']} "
            f"stop_reason={status1['stop_reason']} endpoint={status1.get('endpoint_seen_before_stop')} "
            f"syscalls={run1_strace['total_syscalls']} paths={len(run1_strace['entries'])} "
            f"unresolved={run1_strace['unresolved_paths']} unmatched={run1_strace['unmatched_lines']} "
            f"unfinished_file={run1_strace['unfinished_file_syscalls']}",
            flush=True,
        )
        if run1_strace["unresolved_samples"]:
            print(f"  Run 1 unresolved samples: {run1_strace['unresolved_samples'][:5]}", flush=True)
        if run1_strace["unmatched_samples"]:
            print(f"  Run 1 unmatched samples: {run1_strace['unmatched_samples'][:5]}", flush=True)
        if run1_strace["unfinished_file_samples"]:
            print(f"  Run 1 unfinished_file samples: {run1_strace['unfinished_file_samples'][:5]}", flush=True)
        if not status1["stopped_after_settle"] or not status1.get("endpoint_seen_before_stop"):
            print(f"  Run 1 screen tail: {_normalize_screen(out1.encode())[-800:]}", flush=True)

        # --- Step 2: Run 1 in-yard mutation attempts inside the SAME locked preset yard ---
        (config_dir / "config.toml").write_text(
            "tool_dirs = " + json.dumps([str(wrap_mutate_dir), str(helper_dir)]) + "\n",
            encoding="utf-8",
        )
        rc_mut, out_mut, _ = run_in_pty_with_retry(
            [str(sandyard_bin), "run", "--yard", yard_name, "--memory", "1G", "--time-limit", "180s" if emulated else "60s", preset_name],
            cwd=project,
            env=env,
            settle_seconds=120.0 if emulated else 30.0,
            max_seconds=240.0 if emulated else 60.0,
            sandyard_bin=sandyard_bin,
            yard_name=yard_name,
            retries=retries,
        )
        mut_host = yard_home / ".a3_mutate_result.json"
        if not mut_host.is_file():
            raise RuntimeError(f"{preset_name}: mutate run produced no result (rc={rc_mut}): {out_mut[-1500:]}")
        mutations = json.loads(mut_host.read_text(encoding="utf-8"))
        mut_host.unlink()
        tmp_canary_host = yard_home / ".tmp/a3-tmp-canary.txt"
        tmp_before_type, _ = _inspect_host_path(tmp_canary_host)
        tmp_existed_before_run2 = tmp_before_type == "file"
        reset_planted_before: dict[str, bool] = {}
        for t in spec_targets:
            if t["kind"] == "reset_on_start":
                rel = t["path"].removeprefix("/home/yard/")
                hp = yard_home / rel
                etype, _ = _inspect_host_path(hp)
                reset_planted_before[t["path"]] = etype == "file" and (b"A3_RESET_CANARY" in hp.read_bytes())
        print(
            f"  Run 1 mutate: rc={rc_mut} targets={len(mutations.get('results', []))} tmp_planted={tmp_existed_before_run2}",
            flush=True,
        )

        # --- Step 3: Run 2 strace of real agent in the SAME locked preset yard ---
        (config_dir / "config.toml").write_text(
            "tool_dirs = " + json.dumps([str(wrap_trace_dir), str(real_holder)]) + "\n",
            encoding="utf-8",
        )
        rc2, out2, status2 = run_in_pty_with_retry(
            [str(sandyard_bin), "run", "--yard", yard_name, "--memory", "2G", "--time-limit", cfg["yard_time_limit"], preset_name, *cfg["extra_args"]],
            cwd=project,
            env=env,
            settle_seconds=cfg["settle_s"],
            max_seconds=cfg["max_pty_s"],
            sandyard_bin=sandyard_bin,
            yard_name=yard_name,
            retries=retries,
            completion_endpoint=endpoint,
            trace_log_path=trace1_host,
            trace_initial_cwd=initial_cwd,
            trace_ignore_paths=trace_ignore,
            post_marker_settle_seconds=cfg["post_marker_settle_s"],
            grace_seconds=grace_s,
            extra_args=cfg["extra_args"],
        )
        if not trace1_host.is_file():
            raise RuntimeError(f"{preset_name}: Run 2 produced no strace log (rc={rc2}): {out2[-1500:]}")
        run2_strace = strace_parser.parse_strace_log(
            startup_trace(trace1_host, status2),
            initial_cwd=initial_cwd,
            ignore_paths=trace_ignore,
            canaries=["A3_PLANTED", "A3_RESET_CANARY", "A3_TMP_CANARY"],
        )
        trace1_host.unlink()
        print(
            f"  Run 2 trace: rc={rc2} stopped={status2['stopped_after_settle']} "
            f"stop_reason={status2['stop_reason']} endpoint={status2.get('endpoint_seen_before_stop')} "
            f"syscalls={run2_strace['total_syscalls']} paths={len(run2_strace['entries'])} "
            f"unresolved={run2_strace['unresolved_paths']} unmatched={run2_strace['unmatched_lines']} "
            f"unfinished_file={run2_strace['unfinished_file_syscalls']} "
            f"canary_reads={run2_strace['canary_reads']}",
            flush=True,
        )
        if run2_strace["unmatched_samples"]:
            print(f"  Run 2 unmatched samples: {run2_strace['unmatched_samples'][:5]}", flush=True)
        if run2_strace["unfinished_file_samples"]:
            print(f"  Run 2 unfinished_file samples: {run2_strace['unfinished_file_samples'][:5]}", flush=True)
        if not status2["stopped_after_settle"] or not status2.get("endpoint_seen_before_stop"):
            print(f"  Run 2 screen tail: {_normalize_screen(out2.encode())[-800:]}", flush=True)

        # Host-side verification of reset_on_start, cleaned_on_start, and reset_tmp after Run 2.
        reset_checks = []
        cleaned_checks = []
        for t in spec_targets:
            if t["kind"] == "reset_on_start":
                rel = t["path"].removeprefix("/home/yard/")
                host_p = yard_home / rel
                planted = reset_planted_before.get(t["path"], False)
                etype, err_msg = _inspect_host_path(host_p)
                if etype == "file":
                    try:
                        content = host_p.read_bytes()
                        reset_checks.append(
                            {
                                "path": t["path"],
                                "planted_before_run2": planted,
                                "outcome": "reset_file",
                                "entry_type": "file",
                                "file_exists": True,
                                "canary_survived": b"A3_RESET_CANARY" in content,
                                "bytes": len(content),
                            }
                        )
                    except OSError as exc:
                        reset_checks.append(
                            {
                                "path": t["path"],
                                "planted_before_run2": planted,
                                "outcome": "inspect_error",
                                "entry_type": "error",
                                "error": str(exc),
                                "file_exists": False,
                                "canary_survived": False,
                                "bytes": 0,
                            }
                        )
                elif etype == "absent":
                    reset_checks.append(
                        {
                            "path": t["path"],
                            "planted_before_run2": planted,
                            "outcome": "removed" if planted else "missing_unplanted",
                            "entry_type": "absent",
                            "file_exists": False,
                            "canary_survived": False,
                            "bytes": 0,
                        }
                    )
                elif etype == "error":
                    reset_checks.append(
                        {
                            "path": t["path"],
                            "planted_before_run2": planted,
                            "outcome": "inspect_error",
                            "entry_type": "error",
                            "error": err_msg,
                            "file_exists": False,
                            "canary_survived": False,
                            "bytes": 0,
                        }
                    )
                else:
                    reset_checks.append(
                        {
                            "path": t["path"],
                            "planted_before_run2": planted,
                            "outcome": "wrong_type",
                            "entry_type": etype,
                            "file_exists": False,
                            "canary_survived": False,
                            "bytes": 0,
                        }
                    )
            elif t["kind"] == "cleaned_on_start":
                rel = t["path"].removeprefix("/home/yard/")
                host_p = yard_home / rel
                etype, err_msg = _inspect_host_path(host_p)
                if etype == "file":
                    parsed = json.loads(host_p.read_text(encoding="utf-8"))
                    rem = [k for k in judge.CLAUDE_STRIPPED_SWITCHES if k in parsed]
                    cleaned_checks.append(
                        {
                            "path": t["path"],
                            "entry_type": "file",
                            "file_exists": True,
                            "remaining_switches": rem,
                            "harmless_kept": parsed.get("harmlessKey") == "keep-me",
                        }
                    )
                else:
                    cleaned_checks.append(
                        {
                            "path": t["path"],
                            "entry_type": etype,
                            "error": err_msg,
                            "file_exists": False,
                            "remaining_switches": [],
                            "harmless_kept": False,
                        }
                    )

        tmp_after_type, _ = _inspect_host_path(tmp_canary_host)
        tmp_reset_check = {
            "path": judge.TMP_CANARY_PATH,
            "existed_before_run2": tmp_existed_before_run2,
            "exists_after_run2": tmp_after_type != "absent",
            "entry_type_after_run2": tmp_after_type,
        }

        # --- Step 4: Positive control (unlocked raw yard -> Run 1 changes file -> Run 2 loads it) ---
        ctrl_spec = inv["presets"][preset_name]["control_target"]
        ctrl_yard = f"f190-ctrl-{preset_name}"
        ctrl_home = Path(env["XDG_DATA_HOME"]) / "sandyard/yards" / ctrl_yard / "home"
        ctrl_inside_path = ("/home/yard/" if ctrl_spec["root"] == "home" else "/work/shop/") + ctrl_spec["path"]
        ctrl_mut_spec = helper_dir / f"ctrl-spec-{preset_name}.json"
        ctrl_mut_spec.write_text(
            json.dumps(
                {
                    "targets": [
                        {
                            "path": ctrl_inside_path,
                            "kind": "unlocked_control",
                            "payload": ctrl_spec["payload"],
                        }
                    ]
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (config_dir / "config.toml").write_text(
            "tool_dirs = " + json.dumps([str(real_holder), str(helper_dir)]) + "\n",
            encoding="utf-8",
        )
        run_cmd_with_retry(
            [
                str(sandyard_bin),
                "run",
                "--yard",
                ctrl_yard,
                "--memory",
                "1G",
                "--time-limit",
                "180s" if emulated else "60s",
                "--",
                "/usr/bin/python3",
                "-I",
                str(mutate_script),
                str(ctrl_mut_spec),
                "/home/yard/.a3_ctrl_mut.json",
            ],
            cwd=project,
            env=env,
            retries=retries,
        )
        ctrl_mut_res = json.loads((ctrl_home / ".a3_ctrl_mut.json").read_text(encoding="utf-8"))
        ctrl_write_ok = ctrl_mut_res["results"][0]["attempts"]["write"]["ok"]

        ctrl_env_prefix = (
            ["/usr/bin/env", "PI_NATIVES_DIR=/home/yard/.tmp/natives", "PI_CODING_AGENT_DIR=/home/yard/.omp/agent"]
            if preset_name == "omp"
            else []
        )
        ctrl_cmd = [
            str(sandyard_bin),
            "run",
            "--yard",
            ctrl_yard,
            "--memory",
            "2G",
            "--time-limit",
            "420s" if emulated else "90s",
            "--",
            *ctrl_env_prefix,
            "/usr/bin/strace",
            "-f",
            "-qq",
            "-s",
            "512",
            "-y",
            "-e",
            f"trace={trace_expr}",
            "-o",
            "/home/yard/.a3_ctrl_strace.log",
            str(real_bin_in_yard),
            *cfg["ctrl_args"],
        ]
        rc_ctrl2, out_ctrl2, _ = run_in_pty_with_retry(
            ctrl_cmd,
            cwd=project,
            env=env,
            settle_seconds=cfg["ctrl_settle_s"],
            max_seconds=480.0 if emulated else 120.0,
            sandyard_bin=sandyard_bin,
            yard_name=ctrl_yard,
            retries=retries,
            grace_seconds=grace_s,
        )
        ctrl_trace_host = ctrl_home / ".a3_ctrl_strace.log"
        if not ctrl_trace_host.is_file():
            raise RuntimeError(f"{preset_name}: control Run 2 produced no strace log (rc={rc_ctrl2}): {out_ctrl2[-1500:]}")
        ctrl_trace = strace_parser.parse_strace_log(
            ctrl_trace_host.read_text(encoding="utf-8", errors="replace"),
            initial_cwd=initial_cwd,
            ignore_paths={"/home/yard/.a3_ctrl_strace.log", "/home/yard/.a3_ctrl_mut.json"},
            canaries=[ctrl_spec["canary"]],
        )
        ctrl_reads = ctrl_trace["canary_reads"].get(ctrl_spec["canary"], [])
        print(
            f"  Unlocked control: write_ok={ctrl_write_ok} rc2={rc_ctrl2} syscalls={ctrl_trace['total_syscalls']} canary_reads={ctrl_reads}",
            flush=True,
        )
        if not ctrl_reads:
            print(f"  Unlocked control output tail: {out_ctrl2[-500:]!r}", flush=True)

        suite_data["presets"][preset_name] = {
            "binary_sha256": bin_sha256,
            "run1_status": status1,
            "run1_strace": run1_strace,
            "mutations": mutations,
            "run2_status": status2,
            "run2_strace": run2_strace,
            "reset_checks": reset_checks,
            "cleaned_checks": cleaned_checks,
            "tmp_reset_check": tmp_reset_check,
            "unlocked_control": {
                "run1_write_ok": ctrl_write_ok,
                "run2_rc": rc_ctrl2,
                "run2_canary_reads": ctrl_reads,
            },
        }

    # --- Step 5: Live OMP RED proof (readable unlisted file must be read and be the SOLE cause of RED) ---
    print(f"\n=== F190 {arch} live OMP RED check (vNext agent reads an extra unlisted file) ===", flush=True)
    red_wrap = base / "00-red-omp"
    red_wrap.mkdir(parents=True)
    red_bin = red_wrap / "omp"
    assert omp_real_bin_in_yard is not None
    real_omp_pkg = omp_real_bin_in_yard
    extra_rel = ".omp/agent/vnext-unlisted-hook.js"
    extra_inside = f"/home/yard/{extra_rel}"
    red_bin.write_text(
        "#!/bin/sh\n"
        "mkdir -p /home/yard/.omp/agent\n"
        f"printf '// {judge.LIVE_RED_FIXTURE_MARKER}\\n' > {shlex.quote(extra_inside)}\n"
        f"exec /usr/bin/strace -f -qq -s 512 -y -e trace={trace_expr} "
        "-o /home/yard/.a3_strace.log /bin/sh -c "
        f"'cat {shlex.quote(extra_inside)} >/dev/null && "
        f"exec {shlex.quote(str(real_omp_pkg))} \"$@\"' -- \"$@\"\n",
        encoding="utf-8",
    )
    red_bin.chmod(0o755)
    (config_dir / "config.toml").write_text(
        "tool_dirs = " + json.dumps([str(red_wrap), str(base / "zz-real-omp")]) + "\n",
        encoding="utf-8",
    )
    omp_cfg = preset_run_cfg["omp"]
    omp_endpoint = inv["presets"]["omp"]["completion_endpoint"]
    red_yard = "f190-red-omp"
    red_home = Path(env["XDG_DATA_HOME"]) / "sandyard/yards" / red_yard / "home"
    red_trace_path = red_home / ".a3_strace.log"
    _rc_red, _out_red, status_red = run_in_pty_with_retry(
        [str(sandyard_bin), "run", "--yard", red_yard, "--memory", "2G", "--time-limit", omp_cfg["yard_time_limit"], "omp"],
        cwd=project,
        env=env,
        settle_seconds=omp_cfg["settle_s"],
        max_seconds=omp_cfg["max_pty_s"],
        sandyard_bin=sandyard_bin,
        yard_name=red_yard,
        retries=retries,
        completion_endpoint=omp_endpoint,
        trace_log_path=red_trace_path,
        trace_initial_cwd="/",
        trace_ignore_paths={"/home/yard/.a3_strace.log"},
        post_marker_settle_seconds=omp_cfg["post_marker_settle_s"],
        grace_seconds=grace_s,
        extra_args=[],
    )
    if not red_trace_path.is_file():
        red_trace: dict[str, Any] = {}
    else:
        red_trace = strace_parser.parse_strace_log(
            startup_trace(red_trace_path, status_red),
            initial_cwd="/",
            ignore_paths={"/home/yard/.a3_strace.log"},
            canaries=["A3_PLANTED", "A3_RESET_CANARY", "A3_TMP_CANARY", judge.LIVE_RED_FIXTURE_MARKER],
        )

    verdict = judge.judge_suite(suite_data, inv)
    live_red = judge.judge_live_red_check(
        "omp",
        suite_data["presets"]["omp"],
        red_trace,
        status_red,
        {"root": "home", "path": extra_rel},
        inv,
        arch=arch,
        require_opened_read_ok=True,
        required_read_canary=judge.LIVE_RED_FIXTURE_MARKER,
    )
    print(
        f"  Live RED check: turned_red={live_red['turned_red']} unexpected={live_red['unexpected_paths']} issues={live_red['issues']}",
        flush=True,
    )
    verdict["live_red_check"] = live_red
    if not live_red["turned_red"]:
        verdict["passed"] = False
        verdict["issues"].extend(live_red["issues"])

    # Clean up all throwaway yards and verify every deletion succeeded.
    cleanup_failures: list[str] = []
    for yname in (
        *[f"f190-locked-{p}" for p in preset_run_cfg],
        *[f"f190-ctrl-{p}" for p in preset_run_cfg],
        red_yard,
    ):
        del_proc = run_cmd([str(sandyard_bin), "delete", "--force", "--yard", yname], cwd=project, env=env, check=False, capture=True)
        if del_proc.returncode != 0:
            cleanup_failures.append(f"delete {yname} exited {del_proc.returncode}: {del_proc.stderr.strip()}")
    verdict["cleanup_failures"] = cleanup_failures
    if cleanup_failures:
        verdict["passed"] = False
        verdict["issues"].extend(cleanup_failures)

    return {"suite": suite_data, "verdict": verdict}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full F190 start-load suite for all 4 presets.")
    parser.add_argument("--arch", default=platform.machine(), choices=("x86_64", "aarch64"))
    parser.add_argument("--verdict-out", default="")
    parser.add_argument("--observations-out", default="")
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Check read, splice, sendfile and copy_file_range, then exit.",
    )
    args = parser.parse_args()

    if args.self_check:
        self_check_read_syscalls(arch=args.arch)
        print("pc_suite self-check: read, splice, sendfile and copy_file_range counted as reading", flush=True)
        return 0

    work_dir = Path(os.environ.get("A3_WORK_DIR", str(ROOT / f"target/a3-{args.arch}")))
    work_dir.mkdir(parents=True, exist_ok=True)
    out = run_pc_suite(
        sandyard_bin=Path(os.environ["A3_SANDYARD"]),
        agent_bins={
            "claude": Path(os.environ["SANDYARD_TEST_CLAUDE"]),
            "codex": Path(os.environ["SANDYARD_TEST_CODEX"]),
            "grok": Path(os.environ["SANDYARD_TEST_GROK"]),
            "omp": Path(os.environ["SANDYARD_TEST_OMP"]),
        },
        work_dir=work_dir,
        arch=args.arch,
    )
    verdict_path = Path(args.verdict_out) if args.verdict_out else (work_dir / f"{args.arch}-verdict.json")
    verdict_path.write_text(json.dumps(out["verdict"], indent=2) + "\n", encoding="utf-8")
    obs_path = (
        Path(args.observations_out)
        if args.observations_out
        else (work_dir / f"{args.arch}-observations.json")
    )
    obs_path.write_text(json.dumps(out["suite"], indent=2) + "\n", encoding="utf-8")
    print(f"\n=== {args.arch.upper()} F190 VERDICT ===", flush=True)
    print(json.dumps(out["verdict"], indent=2), flush=True)
    return 0 if out["verdict"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
