#!/usr/bin/env python3
"""Open and cleanly close a temporary local Class=user SSH login session for headless tests.

Uses an ephemeral private sshd on 127.0.0.1:<free_port> with its own configuration, host key,
known_hosts, and restricted AuthorizedKeysFile inside a private temporary directory, with UsePAM
enabled. The user's ~/.ssh, ~/.ssh/authorized_keys, /etc/shadow, and system sshd are never
modified.
"""

from __future__ import annotations

import argparse
import errno
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

# Remote program held open inside the SSH Class=user login session.
# Exits cleanly as soon as stdin closes (EOF) or SIGTERM/SIGHUP arrives, while writing monotonic
# progress markers every 50 ms so OOM isolation tests can verify uninterrupted login-session work.
REMOTE_LOGIN_MARKER_PY = r"""
import os, select, signal, sys, time
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
signal.signal(signal.SIGHUP, lambda *_: sys.exit(0))
log_path = sys.argv[1]
sid = os.environ.get("XDG_SESSION_ID", "")
pid = os.getpid()
print(f"READY {sid} {pid}", flush=True)
seq = 0
with open(log_path, "a", encoding="utf-8", buffering=1) as log:
    while True:
        seq += 1
        ms = time.monotonic_ns() // 1_000_000
        log.write(f"{pid} {seq} {ms}\n")
        log.flush()
        ready, _, _ = select.select([sys.stdin], [], [], 0.05)
        if ready:
            if not sys.stdin.read(1):
                break
"""


def run_cmd(
    cmd: list[str],
    *,
    check: bool = True,
    capture: bool = False,
    timeout: int | None = 30,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def _session_fields(sid: str) -> dict[str, str] | None:
    proc = run_cmd(
        ["loginctl", "show-session", sid, "-p", "Class", "-p", "Type", "-p", "State", "-p", "Leader"],
        check=False,
        capture=True,
    )
    if proc.returncode != 0:
        return None
    fields: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    return fields


def _pid_parent(pid: int) -> int | None:
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("PPid:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
    return None


def _pid_cgroup(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _unit_main_pid(unit: str) -> int | None:
    proc = run_cmd(
        ["systemctl", "show", "-p", "MainPID", "--value", unit],
        check=False,
        capture=True,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if raw.isdigit():
        val = int(raw)
        return val if val > 1 else None
    return None


def _leader_belongs_to_handle(
    leader: int,
    sshd_unit: str | None,
    ssh_pid: int | None,
    sshd_main_pid: int | None = None,
) -> bool:
    """Return True iff session leader belongs to our private sshd unit or ssh client PID."""
    if leader <= 1:
        return False
    owners: set[int] = set()
    if isinstance(ssh_pid, int) and ssh_pid > 1:
        owners.add(ssh_pid)
    if isinstance(sshd_main_pid, int) and sshd_main_pid > 1:
        owners.add(sshd_main_pid)
    if sshd_unit and sshd_unit in _pid_cgroup(leader):
        return True
    cur: int | None = leader
    seen: set[int] = set()
    while cur is not None and cur > 1 and cur not in seen:
        if cur in owners:
            return True
        seen.add(cur)
        cur = _pid_parent(cur)
    return False


def list_user_sessions(uid: int) -> list[tuple[str, dict[str, str]]]:
    proc = run_cmd(
        ["loginctl", "show-user", str(uid), "-p", "Sessions", "--value"],
        check=False,
        capture=True,
    )
    if proc.returncode != 0:
        return []
    out: list[tuple[str, dict[str, str]]] = []
    for sid in proc.stdout.split():
        fields = _session_fields(sid)
        if fields is not None:
            out.append((sid, fields))
    return out


def has_active_user_session(uid: int) -> bool:
    """Return True if uid has at least one active loginctl session of Class=user."""
    return any(
        fields.get("Class") == "user" and fields.get("State") == "active"
        for _sid, fields in list_user_sessions(uid)
    )


def has_active_graphical_session(uid: int) -> bool:
    """Return True if uid has an active Class=user graphical (wayland/x11) session."""
    return any(
        fields.get("Class") == "user"
        and fields.get("State") == "active"
        and fields.get("Type") in ("wayland", "x11")
        for _sid, fields in list_user_sessions(uid)
    )


def session_exists_in_any_state(sid: str) -> bool:
    """Return True if sid still exists in logind in any state (active, online, closing, ...)."""
    if _session_fields(sid) is not None:
        return True
    # The question about one user fails when that user has no session left. This one fails only when logind does
    # not answer, and that is no end of the session.
    proc = run_cmd(["loginctl", "list-sessions", "--no-legend"], capture=True)
    return any(line.split()[:1] == [sid] for line in proc.stdout.splitlines())


def find_sshd_binary() -> str:
    for candidate in ("/usr/sbin/sshd", "/usr/bin/sshd"):
        if Path(candidate).is_file():
            return candidate
    found = shutil.which("sshd")
    if found:
        return found
    raise RuntimeError("sshd binary not found (/usr/sbin/sshd or /usr/bin/sshd)")


def pick_free_loopback_port() -> int:
    # sshd needs a port number, not an inherited socket. Keep automatic
    # binds out of the gap between this probe and the listener starting.
    first, last = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    for ports in (range(10000, first), range(max(10000, last + 1), 65536)):
        for offset in range(len(ports)):
            port = ports[(os.getpid() + offset) % len(ports)]
            with socket.socket() as sock:
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError as error:
                    if error.errno == errno.EADDRINUSE:
                        continue
                    raise
                return port
    raise RuntimeError("no free loopback port outside the ephemeral range")


def wait_for_tcp(port: int, timeout_secs: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _read_tail(path: Path, max_chars: int = 2000) -> str:
    if not path.is_file():
        return ""
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    return text[-max_chars:]


def _write_private_file(path: Path, content: str, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _remove_tmpdir(tmpdir: Path) -> None:
    if not tmpdir.exists():
        return
    if not tmpdir.name.startswith("sandyard-login-"):
        return
    if tmpdir.parent == Path("/run"):
        run_cmd(["sudo", "rm", "-rf", "--", str(tmpdir)], check=False, capture=True)
        return
    try:
        shutil.rmtree(tmpdir)
    except PermissionError:
        run_cmd(["sudo", "rm", "-rf", "--", str(tmpdir)], check=False, capture=True)


def _create_session_dirs(uid_val: int, gid_val: int, base_dir: Path | None) -> tuple[Path, Path, bool]:
    """Create the private session directory layout.

    In production (base_dir is None), places the directory directly under /run
    (/run/sandyard-login-XXXXXX, root:root 0755) with a user-owned subdir (user, 0700) so
    OpenSSH StrictModes yes succeeds without touching ~/.ssh or /tmp (which is 1777).
    When base_dir is passed (in unit tests), creates both directories locally without sudo.
    """
    if base_dir is not None:
        tmpdir = Path(tempfile.mkdtemp(prefix="sandyard-login-", dir=str(base_dir)))
        os.chmod(tmpdir, 0o755)
        user_dir = tmpdir / "user"
        user_dir.mkdir(mode=0o700)
        os.chmod(user_dir, 0o700)
        return tmpdir, user_dir, False

    mk = run_cmd(["sudo", "mktemp", "-d", "/run/sandyard-login-XXXXXX"], capture=True)
    tmpdir = Path(mk.stdout.strip())
    if not tmpdir.name.startswith("sandyard-login-") or tmpdir.parent != Path("/run"):
        raise RuntimeError(f"unexpected mktemp directory: {tmpdir}")
    try:
        run_cmd(["sudo", "chmod", "0755", str(tmpdir)], capture=True)
        user_dir = tmpdir / "user"
        run_cmd(
            [
                "sudo",
                "install",
                "-d",
                "-m",
                "0700",
                "-o",
                str(uid_val),
                "-g",
                str(gid_val),
                str(user_dir),
            ],
            capture=True,
        )
    except BaseException:
        _remove_tmpdir(tmpdir)
        raise
    return tmpdir, user_dir, True


def _readline_with_deadline(stream: object, deadline: float) -> str:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return ""
    try:
        fd = stream.fileno()  # type: ignore[attr-defined]
    except (AttributeError, io.UnsupportedOperation, ValueError):
        return str(stream.readline())  # type: ignore[attr-defined]
    ready, _, _ = select.select([fd], [], [], min(remaining, 0.25))
    if not ready:
        return ""
    return str(stream.readline())  # type: ignore[attr-defined]


def _terminate_pid(pid: int | None) -> None:
    if not pid or pid <= 1:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        return
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _write_state_file(state_path: Path, handle: dict[str, object] | None) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        {"reused": True}
        if handle is None
        else {
            "reused": False,
            "boot_id": handle.get("boot_id", ""),
            "uid": handle["uid"],
            "user": handle["user"],
            "port": handle["port"],
            "tmpdir": handle["tmpdir"],
            "sshd_unit": handle["sshd_unit"],
            "session_id": handle["session_id"],
            "before_sids": handle.get("before_sids"),
            "marker_log": handle["marker_log"],
            "ssh_pid": handle["ssh_pid"],
            "keeper_pid": handle["keeper_pid"],
        }
    )
    tmp_state = state_path.with_suffix(state_path.suffix + ".tmp")
    tmp_state.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp_state, 0o600)
    tmp_state.replace(state_path)


def _discover_handle_sessions(handle: dict[str, object], uid_int: int) -> list[str]:
    sid = handle.get("session_id")
    if isinstance(sid, str) and sid:
        return [sid]
    if not isinstance(handle.get("before_sids"), list):
        return []
    before_set = {str(s) for s in handle["before_sids"]}  # type: ignore[union-attr]
    sshd_unit_val = handle.get("sshd_unit")
    sshd_unit_str = sshd_unit_val if isinstance(sshd_unit_val, str) and sshd_unit_val else None
    ssh_pid_val = handle.get("ssh_pid")
    ssh_pid_int = ssh_pid_val if isinstance(ssh_pid_val, int) else None
    sshd_main_pid = _unit_main_pid(sshd_unit_str) if sshd_unit_str else None
    found: list[str] = []
    for cand_sid, fields in list_user_sessions(uid_int):
        if cand_sid in before_set or fields.get("Class") != "user":
            continue
        leader_raw = fields.get("Leader", "")
        leader_pid = int(leader_raw) if leader_raw.isdigit() else 0
        if _leader_belongs_to_handle(leader_pid, sshd_unit_str, ssh_pid_int, sshd_main_pid):
            found.append(cand_sid)
    return found


def stop_session(handle: dict[str, object] | None) -> None:
    """Tear down a session opened by start_session and wait until it is gone in every state.

    Every cleanup step runs even if an earlier step raises or times out so private sshd is always
    stopped and the directory holding ephemeral keys is always removed.
    """
    if handle is None or handle.get("reused"):
        return

    errors: list[str] = []
    uid = handle.get("uid")
    uid_int = uid if isinstance(uid, int) else os.getuid()

    saved_boot = handle.get("boot_id")
    cur_boot = _boot_id()
    same_boot = not (isinstance(saved_boot, str) and saved_boot and cur_boot and saved_boot != cur_boot)

    # 0. Identify any sessions belonging to this handle BEFORE ending ssh, while their Leader PID
    # is still alive and traceable to our private sshd unit or ssh client.
    sids_to_end: list[str] = []
    if same_boot:
        try:
            sids_to_end = _discover_handle_sessions(handle, uid_int)
        except Exception as exc:
            errors.append(f"discover sessions: {exc}")

    # 1. Close stdin / stop keeper so the remote command sees EOF and exits promptly.
    proc = handle.get("proc")
    try:
        if proc is not None and hasattr(proc, "stdin"):
            if proc.stdin is not None:
                proc.stdin.close()
    except Exception as exc:
        errors.append(f"close ssh stdin: {exc}")

    try:
        keeper = handle.get("keeper")
        if keeper is not None and hasattr(keeper, "poll"):
            if keeper.poll() is None:
                keeper.terminate()
                try:
                    keeper.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    keeper.kill()
                    keeper.wait(timeout=5)
        elif same_boot and isinstance(handle.get("keeper_pid"), int):
            _terminate_pid(handle["keeper_pid"])  # type: ignore[arg-type]
    except Exception as exc:
        errors.append(f"stop keeper: {exc}")

    # 2. Terminate the ssh client.
    try:
        if proc is not None and hasattr(proc, "poll"):
            if proc.poll() is None:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
            for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        elif same_boot and isinstance(handle.get("ssh_pid"), int):
            _terminate_pid(handle["ssh_pid"])  # type: ignore[arg-type]
    except Exception as exc:
        errors.append(f"stop ssh client: {exc}")

    # 3. Explicitly terminate the logind session and wait until it is completely gone in any state.
    if same_boot:
        try:
            if not sids_to_end:
                sids_to_end = _discover_handle_sessions(handle, uid_int)
            for target_sid in sids_to_end:
                run_cmd(["sudo", "loginctl", "terminate-session", target_sid], check=False, capture=True)
                deadline = time.monotonic() + 20.0
                while session_exists_in_any_state(target_sid):
                    if time.monotonic() >= deadline:
                        errors.append(f"session {target_sid} did not disappear within 20 s")
                        break
                    time.sleep(0.2)
        except Exception as exc:
            errors.append(f"terminate session: {exc}")

    # 4. Stop our private sshd transient unit.
    try:
        sshd_unit = handle.get("sshd_unit")
        if isinstance(sshd_unit, str) and sshd_unit:
            stop_res = run_cmd(["sudo", "systemctl", "stop", sshd_unit], check=False, capture=True)
            if stop_res.returncode != 0:
                state_res = run_cmd(
                    ["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", sshd_unit],
                    check=False,
                    capture=True,
                )
                unit_gone = (
                    state_res.returncode == 0
                    and "LoadState=not-found" in state_res.stdout
                )
                if not unit_gone:
                    detail = (stop_res.stderr or stop_res.stdout or "").strip()
                    errors.append(
                        f"stop sshd unit {sshd_unit} failed ({stop_res.returncode}): {detail}"
                    )
            run_cmd(["sudo", "systemctl", "reset-failed", sshd_unit], check=False, capture=True)
    except Exception as exc:
        errors.append(f"stop sshd unit: {exc}")

    # 5. Remove the temporary directory containing all ephemeral keys and config.
    try:
        tmpdir_val = handle.get("tmpdir")
        if tmpdir_val:
            _remove_tmpdir(Path(str(tmpdir_val)))
    except Exception as exc:
        errors.append(f"remove tmpdir: {exc}")

    if errors:
        raise RuntimeError("; ".join(errors))


def start_session(
    *,
    detached: bool = False,
    user: str | None = None,
    uid: int | None = None,
    base_dir: Path | None = None,
    state_path: Path | None = None,
) -> dict[str, object] | None:
    """Ensure uid has an active Class=user login session and user D-Bus socket.

    If an active Class=user session already exists (for example a desktop login), waits for the
    user bus and returns None without starting a private sshd.

    Otherwise starts an ephemeral private sshd on 127.0.0.1:<free_port> with UsePAM=yes and opens
    a real local SSH login whose remote process writes progress markers and exits on stdin EOF.
    Cleans up completely on any failure or signal.
    """
    if state_path is not None and state_path.exists():
        raise RuntimeError(
            f"refusing to start while state file {state_path} already exists; "
            f"run stop --state {state_path} first"
        )

    uid_val = os.getuid() if uid is None else uid
    gid_val = os.getgid()
    runtime_bus = Path(f"/run/user/{uid_val}/bus")

    if has_active_user_session(uid_val):
        for _ in range(30):
            if runtime_bus.is_socket():
                print(
                    "user_login: reusing existing active Class=user login session",
                    flush=True,
                )
                return None
            time.sleep(0.5)
        raise RuntimeError(f"user D-Bus socket {runtime_bus} did not appear")

    user_name = user or os.environ.get("USER") or run_cmd(["id", "-un"], capture=True).stdout.strip()
    sshd_bin = find_sshd_binary()
    port = pick_free_loopback_port()
    tmpdir, user_dir, use_root_install = _create_session_dirs(uid_val, gid_val, base_dir)

    handle: dict[str, object] = {
        "reused": False,
        "boot_id": _boot_id(),
        "uid": uid_val,
        "user": user_name,
        "port": port,
        "tmpdir": str(tmpdir),
        "sshd_unit": None,
        "session_id": None,
        "before_sids": None,
        "marker_log": str(user_dir / "login-session-progress.log"),
        "proc": None,
        "keeper": None,
        "ssh_pid": None,
        "keeper_pid": None,
    }

    try:
        host_key_stage = user_dir / "host_ed25519"
        host_key = tmpdir / "host_ed25519"
        client_key = user_dir / "client_ed25519"
        auth_keys = user_dir / "authorized_keys"
        known_hosts = user_dir / "known_hosts"
        sshd_cfg_stage = user_dir / "sshd_config"
        sshd_cfg = tmpdir / "sshd_config"
        sshd_log = tmpdir / "sshd.log"
        ssh_err_path = user_dir / "ssh.stderr"
        marker_script = user_dir / "login_marker.py"
        marker_log = user_dir / "login-session-progress.log"
        _write_private_file(marker_script, REMOTE_LOGIN_MARKER_PY.lstrip("\n"), 0o600)

        run_cmd(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key_stage)], capture=True)
        host_pub = host_key_stage.with_suffix(".pub").read_text(encoding="utf-8").strip()
        if use_root_install:
            run_cmd(
                ["sudo", "install", "-m", "0600", "-o", "root", "-g", "root", str(host_key_stage), str(host_key)],
                capture=True,
            )
            host_key_stage.unlink(missing_ok=True)
        else:
            host_key_stage.replace(host_key)
            os.chmod(host_key, 0o600)

        comment = f"sandyard-login-{os.getpid()}"
        run_cmd(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(client_key)],
            capture=True,
        )
        os.chmod(client_key, 0o600)
        client_pub = client_key.with_suffix(".pub").read_text(encoding="utf-8").strip()

        expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y%m%d%H%M%SZ")
        _write_private_file(
            auth_keys,
            f'restrict,from="127.0.0.1",expiry-time="{expiry}" {client_pub}\n',
            0o600,
        )
        _write_private_file(known_hosts, f"[127.0.0.1]:{port} {host_pub}\n", 0o600)

        cfg_text = "\n".join(
            [
                f"Port {port}",
                "ListenAddress 127.0.0.1",
                f"HostKey {host_key}",
                f"AuthorizedKeysFile {auth_keys}",
                f"PidFile {tmpdir / 'sshd.pid'}",
                f"AllowUsers {user_name}",
                "UsePAM yes",
                "PubkeyAuthentication yes",
                "PasswordAuthentication no",
                "KbdInteractiveAuthentication no",
                "PermitRootLogin no",
                "StrictModes yes",
                "AllowTcpForwarding no",
                "X11Forwarding no",
                "AllowAgentForwarding no",
                "PermitTunnel no",
                "PrintMotd no",
                "LogLevel INFO",
                "",
            ]
        )
        _write_private_file(sshd_cfg_stage, cfg_text, 0o600)
        if use_root_install:
            run_cmd(
                ["sudo", "install", "-m", "0600", "-o", "root", "-g", "root", str(sshd_cfg_stage), str(sshd_cfg)],
                capture=True,
            )
            sshd_cfg_stage.unlink(missing_ok=True)
            run_cmd(["sudo", "touch", str(sshd_log)], capture=True)
            run_cmd(["sudo", "chmod", "0644", str(sshd_log)], capture=True)
        else:
            sshd_cfg_stage.replace(sshd_cfg)
            os.chmod(sshd_cfg, 0o600)
            sshd_log.touch()

        if Path("/etc/debian_version").exists() and not Path("/run/sshd").is_dir():
            run_cmd(
                ["sudo", "install", "-d", "-m", "0755", "-o", "root", "-g", "root", "/run/sshd"],
                capture=True,
            )

        test_cfg = run_cmd(["sudo", sshd_bin, "-t", "-f", str(sshd_cfg)], check=False, capture=True)
        if test_cfg.returncode != 0:
            raise RuntimeError(
                f"private sshd config test failed ({test_cfg.returncode}): "
                f"{(test_cfg.stderr or test_cfg.stdout).strip()}"
            )

        before_sids = {sid for sid, _ in list_user_sessions(uid_val)}
        handle["before_sids"] = sorted(before_sids)
        sshd_unit = f"sandyard-test-sshd-{os.getpid()}-{port}.service"
        handle["sshd_unit"] = sshd_unit
        if state_path is not None:
            _write_state_file(state_path, handle)
        start_sshd = run_cmd(
            [
                "sudo",
                "systemd-run",
                "--quiet",
                "--collect",
                f"--unit={sshd_unit}",
                "-p",
                "RuntimeMaxSec=2h",
                "--",
                sshd_bin,
                "-D",
                "-f",
                str(sshd_cfg),
                "-E",
                str(sshd_log),
            ],
            check=False,
            capture=True,
        )
        if start_sshd.returncode != 0:
            raise RuntimeError(
                f"failed to start private sshd unit {sshd_unit}: "
                f"{(start_sshd.stderr or start_sshd.stdout).strip()}"
            )

        if not wait_for_tcp(port, 10.0):
            raise RuntimeError(
                f"private sshd did not listen on 127.0.0.1:{port}; "
                f"sshd.log: {_read_tail(sshd_log)}"
            )

        remote_cmd = (
            f"/usr/bin/python3 -I {shlex.quote(str(marker_script))} {shlex.quote(str(marker_log))}"
        )
        ssh_cmd = [
            "ssh",
            "-F", "/dev/null",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-p", str(port),
            "-i", str(client_key),
            "-T",
            f"{user_name}@127.0.0.1",
            remote_cmd,
        ]

        err_file = ssh_err_path.open("w", encoding="utf-8")
        try:
            if detached:
                # Keeper holds ssh's stdin open until `stop` kills it (giving EOF on stop).
                keeper = subprocess.Popen(
                    ["/usr/bin/python3", "-I", "-c", "import signal; signal.pause()"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                handle["keeper"] = keeper
                handle["keeper_pid"] = keeper.pid
                proc = subprocess.Popen(
                    ssh_cmd,
                    stdin=keeper.stdout,
                    stdout=subprocess.PIPE,
                    stderr=err_file,
                    text=True,
                    start_new_session=True,
                )
                if keeper.stdout is not None:
                    keeper.stdout.close()
            else:
                proc = subprocess.Popen(
                    ssh_cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=err_file,
                    text=True,
                )
        finally:
            err_file.close()

        handle["proc"] = proc
        handle["ssh_pid"] = proc.pid
        if state_path is not None:
            _write_state_file(state_path, handle)

        # Wait for the remote marker program to print READY <sid> <remote_pid>.
        assert proc.stdout is not None
        ready_line = ""
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"local SSH login exited early ({proc.returncode}); "
                    f"ssh stderr: {_read_tail(ssh_err_path)}; "
                    f"sshd log: {_read_tail(sshd_log)}"
                )
            line = _readline_with_deadline(proc.stdout, deadline)
            if line:
                ready_line = line.strip()
                break

        if not ready_line.startswith("READY "):
            raise RuntimeError(
                f"local SSH login did not report READY (got {ready_line!r}); "
                f"ssh stderr: {_read_tail(ssh_err_path)}; "
                f"sshd log: {_read_tail(sshd_log)}"
            )
        parts = ready_line.split()
        sid = parts[1] if len(parts) >= 3 and parts[1] else ""
        if not sid:
            after_sids = [
                s for s, f in list_user_sessions(uid_val)
                if s not in before_sids and f.get("Class") == "user"
            ]
            if after_sids:
                sid = after_sids[0]
        if not sid:
            raise RuntimeError(
                f"could not determine session ID of local SSH login (READY={ready_line!r})"
            )
        handle["session_id"] = sid
        if state_path is not None:
            _write_state_file(state_path, handle)

        # Separate check 1: user D-Bus socket must exist.
        bus_deadline = time.monotonic() + 30.0
        while not runtime_bus.is_socket():
            if time.monotonic() >= bus_deadline:
                raise RuntimeError(f"user D-Bus socket {runtime_bus} did not appear")
            time.sleep(0.2)

        # Separate check 2: opened session must be active with Class=user.
        sess_deadline = time.monotonic() + 30.0
        while True:
            fields = _session_fields(sid)
            if fields and fields.get("Class") == "user" and fields.get("State") == "active":
                break
            if time.monotonic() >= sess_deadline:
                raise RuntimeError(
                    f"session {sid} did not become active Class=user (got {fields!r})"
                )
            time.sleep(0.2)

        # Wait until the remote login-session marker program has written its first marker.
        mark_deadline = time.monotonic() + 10.0
        while not marker_log.is_file() or marker_log.stat().st_size == 0:
            if time.monotonic() >= mark_deadline:
                raise RuntimeError(f"login marker log {marker_log} stayed empty")
            time.sleep(0.05)

        if detached:
            # Release child handles so this CLI process can exit while ssh stays alive.
            proc.stdout.close()
            handle["proc"] = None
            handle["keeper"] = None

        print(
            f"user_login: opened temporary local SSH login (session {sid}, Class=user, "
            f"127.0.0.1:{port}, tmpdir {tmpdir}; ~/.ssh and /etc/shadow untouched)",
            flush=True,
        )
        return handle
    except BaseException:
        stop_session(handle)
        if state_path is not None:
            state_path.unlink(missing_ok=True)
        raise


def _install_signal_handlers() -> None:
    def _on_signal(signum: int, _frame: object) -> None:
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, _on_signal)


def main(argv: list[str] | None = None) -> int:
    _install_signal_handlers()
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start", help="Open a temporary local Class=user SSH login.")
    p_start.add_argument("--state", type=Path, required=True, help="JSON file storing session state.")
    p_start.add_argument(
        "--env-out",
        type=Path,
        default=None,
        help="Optional shell file to write SANDYARD_TEST_LOGIN_MARKER_LOG export.",
    )

    p_stop = sub.add_parser("stop", help="End the login opened by start and clean up.")
    p_stop.add_argument("--state", type=Path, required=True, help="JSON file written by start.")

    p_check = sub.add_parser("check", help="Exit 0 iff the user bus and an active Class=user login exist.")
    p_check.add_argument("--uid", type=int, default=os.getuid())

    args = ap.parse_args(argv)

    if args.cmd == "check":
        bus = Path(f"/run/user/{args.uid}/bus")
        if not bus.is_socket():
            print(f"user_login: missing user D-Bus socket {bus}", file=sys.stderr)
            return 1
        if not has_active_user_session(args.uid):
            print(f"user_login: no active Class=user session for uid {args.uid}", file=sys.stderr)
            return 1
        return 0

    if args.cmd == "start":
        if args.state.exists():
            raise RuntimeError(
                f"refusing to start while state file {args.state} already exists; "
                f"run stop --state {args.state} first"
            )
        args.state.parent.mkdir(parents=True, exist_ok=True)
        handle = start_session(detached=True, state_path=args.state)
        try:
            _write_state_file(args.state, handle)
            if args.env_out is not None:
                marker = "" if handle is None else handle.get("marker_log", "")
                if marker:
                    args.env_out.write_text(
                        f"export SANDYARD_TEST_LOGIN_MARKER_LOG={shlex.quote(str(marker))}\n",
                        encoding="utf-8",
                    )
                else:
                    args.env_out.write_text(
                        "unset SANDYARD_TEST_LOGIN_MARKER_LOG\n",
                        encoding="utf-8",
                    )
        except BaseException:
            stop_session(handle)
            args.state.unlink(missing_ok=True)
            raise
        return 0

    if args.cmd == "stop":
        if not args.state.is_file():
            return 0
        try:
            payload = json.loads(args.state.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("expected a JSON object")
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"damaged state file {args.state}: {exc}. "
                "Before removing it, check for leftover sandyard-test-sshd-* systemd units, "
                "/run/sandyard-login-* folders, and Class=user SSH sessions in loginctl."
            ) from exc
        stop_session(payload)
        args.state.unlink(missing_ok=True)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
