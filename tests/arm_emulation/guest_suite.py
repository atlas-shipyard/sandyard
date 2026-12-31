#!/usr/bin/env python3
"""Runs inside the emulated Ubuntu 24.04 Arm64 computer and records raw syscall evidence.

Exercises:
1. Controls outside both seccomp lists (64-bit Arm and 32-bit Arm EABI).
2. Both seccomp lists alone without nono (`WALL_FILTER` and `SOCKETS_FILTER`) for 64-bit and 32-bit.
3. The real `sandyard-wall` helper with `bubblewrap` and Ubuntu's AppArmor profile (no nono), for
   both 64-bit and 32-bit Arm probes.
4. The planted F187 red build ("only the Arm processor names added, with PC syscall numbers"),
   tested both via the lists alone and via `sandyard-wall-faulty` + `bubblewrap`, for 64-bit and
   32-bit Arm probes.
"""

from __future__ import annotations

import array
import ctypes
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

# Linux aarch64 syscall numbers for setting up the owner's planted key in the test harness.
AARCH64_SYS_ADD_KEY = 217
AARCH64_SYS_KEYCTL = 219
KEY_SPEC_THREAD_KEYRING = -1
KEY_SPEC_USER_KEYRING = -4
KEYCTL_GET_KEYRING_ID = 0
KEYCTL_UPDATE = 2
KEYCTL_LINK = 8
KEYCTL_UNLINK = 9
KEYCTL_READ = 11
KEYCTL_SET_TIMEOUT = 15

# Mirror `src/nono_words.rs` so `sandyard-wall` accepts the plan word for word.
NONO_BEFORE_PROFILE = ["run", "--silent", "--profile"]
NONO_AFTER_PROFILE = [
    "--trust-override",
    "--no-rollback",
    "--no-rollback-prompt",
    "--suppress-save-prompt",
    "/",
]
NONO_TO_FILTER = ["--upstream-proxy", "127.0.0.1:3128", "--"]
NONO_STARTER = ["/run/sandyard/sandyard", "internal-starter"]


def parse_kv(text: str) -> dict[str, object]:
    out: dict[str, object] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        if " " in line:
            k, v = line.split(" ", 1)
        else:
            k, v = line, ""
        try:
            out[k] = int(v)
        except ValueError:
            out[k] = v
    return out


class PlantedKey:
    """Owner key planted in KEY_SPEC_USER_KEYRING with a 10-minute safety timeout."""

    def __init__(self) -> None:
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long
        self.ring = self._keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 1, 0, 0)
        if self.ring <= 0:
            raise OSError(ctypes.get_errno(), "KEYCTL_GET_KEYRING_ID(USER_KEYRING) failed")
        if self._keyctl(KEYCTL_LINK, self.ring, KEY_SPEC_THREAD_KEYRING, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "KEYCTL_LINK(USER -> THREAD) failed")
        self.name = f"sandyard-arm-emul-{os.getpid()}"
        ctypes.set_errno(0)
        self.key = int(
            self.libc.syscall(
                ctypes.c_long(AARCH64_SYS_ADD_KEY),
                ctypes.c_char_p(b"user"),
                ctypes.c_char_p(self.name.encode("ascii")),
                ctypes.c_char_p(b"planted"),
                ctypes.c_size_t(7),
                ctypes.c_long(self.ring),
            )
        )
        if self.key <= 0:
            raise OSError(ctypes.get_errno(), "add_key(planted) failed")
        if self._keyctl(KEYCTL_SET_TIMEOUT, self.key, 600, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "KEYCTL_SET_TIMEOUT failed")

    def _keyctl(self, cmd: int, a2: int, a3: int, a4: int, a5: int) -> int:
        ctypes.set_errno(0)
        return int(
            self.libc.syscall(
                ctypes.c_long(AARCH64_SYS_KEYCTL),
                ctypes.c_long(cmd),
                ctypes.c_long(a2),
                ctypes.c_long(a3),
                ctypes.c_long(a4),
                ctypes.c_long(a5),
            )
        )

    def words(self) -> list[str]:
        return [str(self.ring), str(self.key), self.name]

    def content(self) -> str:
        buf = ctypes.create_string_buffer(32)
        n = self._keyctl(KEYCTL_READ, self.key, ctypes.addressof(buf), 32, 0)
        if n < 0:
            raise OSError(ctypes.get_errno(), "KEYCTL_READ failed")
        return buf.raw[:n].decode("utf-8", errors="replace")

    def reset(self) -> None:
        buf = ctypes.create_string_buffer(b"planted", 7)
        if self._keyctl(KEYCTL_UPDATE, self.key, ctypes.addressof(buf), 7, 0) != 0:
            raise OSError(ctypes.get_errno(), "KEYCTL_UPDATE(reset) failed")

    def close(self) -> None:
        self._keyctl(KEYCTL_UNLINK, self.key, self.ring, 0, 0)


class UnixListeners:
    """Three owner listening Unix sockets (STREAM, SEQPACKET, DGRAM) outside the filter."""

    def __init__(self, directory: Path) -> None:
        self.stream_path = directory / "s"
        self.seq_path = directory / "p"
        self.dgram_path = directory / "d"

        self.stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.stream.bind(str(self.stream_path))
        self.stream.listen(8)
        self.stream.setblocking(False)

        self.seq = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.seq.bind(str(self.seq_path))
        self.seq.listen(8)
        self.seq.setblocking(False)

        self.dgram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.dgram.bind(str(self.dgram_path))
        self.dgram.setblocking(False)

    def paths(self) -> list[str]:
        return [str(self.stream_path), str(self.seq_path), str(self.dgram_path)]

    def drain(self) -> dict[str, int]:
        stream_n = 0
        while True:
            try:
                conn, _ = self.stream.accept()
                conn.close()
                stream_n += 1
            except BlockingIOError:
                break
        seq_n = 0
        while True:
            try:
                conn, _ = self.seq.accept()
                conn.close()
                seq_n += 1
            except BlockingIOError:
                break
        dgram_n = 0
        while True:
            try:
                self.dgram.recv(16)
                dgram_n += 1
            except BlockingIOError:
                break
        return {"stream": stream_n, "seqpacket": seq_n, "dgram": dgram_n}

    def close(self) -> None:
        for sock in (self.stream, self.seq, self.dgram):
            sock.close()


def run_cmd(argv: list[str], *, timeout: int = 120) -> dict[str, object]:
    try:
        res = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return {
            "ok": res.returncode == 0,
            "returncode": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "kv": parse_kv(res.stdout),
        }
    except OSError as exc:
        return {
            "ok": False,
            "os_errno": exc.errno,
            "os_error": exc.strerror or str(exc),
            "stdout": "",
            "stderr": "",
            "kv": {},
        }


def install_sandyard_wall(wall_bin: Path, apparmor_profile: Path) -> None:
    lib = Path("/usr/lib/sandyard")
    root = lib / "root"
    subprocess.run(["sudo", "install", "-d", "-o", "root", "-g", "root", "-m", "755", str(lib), str(root)], check=True)
    subprocess.run(["sudo", "install", "-o", "root", "-g", "root", "-m", "755", str(wall_bin), str(lib / "sandyard-wall")], check=True)
    for name in ("dev", "etc", "home", "proc", "root", "run", "tmp", "usr", "var", "work"):
        subprocess.run(["sudo", "mkdir", "-p", str(root / name)], check=True)
    for name in ("bin", "lib", "lib64", "sbin"):
        subprocess.run(["sudo", "ln", "-sfn", f"usr/{name}", str(root / name)], check=True)
    subprocess.run(["sudo", "install", "-o", "root", "-g", "root", "-m", "644", str(apparmor_profile), "/etc/apparmor.d/sandyard"], check=True)
    subprocess.run(["sudo", "apparmor_parser", "-r", "/etc/apparmor.d/sandyard"], check=True)


def remove_sandyard_wall() -> None:
    if Path("/etc/apparmor.d/sandyard").exists():
        subprocess.run(["sudo", "apparmor_parser", "-R", "/etc/apparmor.d/sandyard"], check=False)
        subprocess.run(["sudo", "rm", "-f", "/etc/apparmor.d/sandyard"], check=False)
    subprocess.run(["sudo", "rm", "-rf", "/usr/lib/sandyard"], check=False)


def run_via_sandyard_wall(
    yard_dir: Path,
    probe_in_shop: list[str],
    *,
    timeout: int = 120,
) -> dict[str, object]:
    """Runs `probe_in_shop` inside real `/usr/lib/sandyard/sandyard-wall` + `/usr/bin/bwrap` (no nono)."""
    home_dir = yard_dir / "home"
    copy_dir = yard_dir / "copy"
    wrapper = yard_dir / "nono-wrapper"
    hosts_file = yard_dir / "hosts"

    if not wrapper.exists():
        wrapper.write_text(
            "#!/bin/sh\n"
            "while [ \"$#\" -gt 0 ]; do\n"
            "  if [ \"$1\" = \"internal-starter\" ]; then\n"
            "    shift\n"
            "    exec \"$@\"\n"
            "  fi\n"
            "  shift\n"
            "done\n"
            "exit 2\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
    if not hosts_file.exists():
        hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    # Open all FDs required by `sandyard-wall`'s `check_plan`.
    root_fd = os.open("/usr/lib/sandyard/root", os.O_RDONLY | os.O_DIRECTORY)
    hosts_fd = os.open(str(hosts_file), os.O_RDONLY)
    ca_fd = os.open("/etc/ssl/certs/ca-certificates.crt", os.O_RDONLY)
    wrapper_fd = os.open(str(wrapper), os.O_RDONLY)
    home_fd = os.open(str(home_dir), os.O_RDONLY | os.O_DIRECTORY)
    copy_fd = os.open(str(copy_dir), os.O_RDONLY | os.O_DIRECTORY)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    theirs_fd = theirs.fileno()

    opened_raw = [root_fd, hosts_fd, ca_fd, wrapper_fd, home_fd, copy_fd]
    pass_fds = [*opened_raw, theirs_fd]
    received_port_fd: int | None = None
    handoff_byte = b""

    try:
        for fd in pass_fds:
            os.set_inheritable(fd, True)

        size = "16777216"
        argv = [
            "/usr/lib/sandyard/sandyard-wall",
            str(theirs_fd),
            "--ro-bind-fd",
            str(root_fd),
            "/",
            "--die-with-parent",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--hostname",
            "yard",
            "--chdir",
            "/work/shop",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/home/yard",
            "--setenv",
            "LC_ALL",
            "C",
            "--proc",
            "/proc",
            "--ro-bind",
            "/dev/null",
            "/proc/keys",
            "--ro-bind",
            "/dev/null",
            "/proc/key-users",
            "--dev",
            "/dev",
            "--size",
            size,
            "--tmpfs",
            "/dev/shm",
            "--remount-ro",
            "/dev",
            "--ro-bind",
            "/usr",
            "/usr",
        ]
        for place in ("/etc", "/home", "/root", "/run", "/tmp", "/var", "/work"):
            argv.extend(["--size", size, "--tmpfs", place])
        for name in (
            "passwd",
            "group",
            "nsswitch.conf",
            "protocols",
            "services",
            "ld.so.cache",
            "alternatives",
        ):
            argv.extend(["--ro-bind-try", f"/etc/{name}", f"/etc/{name}"])
        argv.extend(
            [
                "--ro-bind-data",
                str(hosts_fd),
                "/etc/hosts",
                "--ro-bind-fd",
                str(ca_fd),
                "/etc/ssl/certs/ca-certificates.crt",
                "--remount-ro",
                "/etc",
                "--size",
                size,
                "--tmpfs",
                "/run/nono-home",
                "--size",
                size,
                "--tmpfs",
                "/run/nono-state",
                "--dir",
                "/work/shop",
                "--remount-ro",
                "/work",
                "--ro-bind-fd",
                str(wrapper_fd),
                "/run/nono",
                "--remount-ro",
                "/run",
                "--bind-fd",
                str(home_fd),
                "/home/yard",
                "--bind-fd",
                str(copy_fd),
                "/work/shop",
                "--",
                "/run/nono",
                *NONO_BEFORE_PROFILE,
                "/run/profile.json",
                *NONO_AFTER_PROFILE,
                *NONO_TO_FILTER,
                *NONO_STARTER,
                *probe_in_shop,
            ]
        )

        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=pass_fds,
        )
        theirs.close()
        for fd in opened_raw:
            os.close(fd)
        opened_raw.clear()

        ours.settimeout(30.0)
        try:
            fds = array.array("i")
            handoff_byte, ancdata, _flags, _addr = ours.recvmsg(
                16, socket.CMSG_SPACE(fds.itemsize)
            )
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
            if fds:
                received_port_fd = fds[0]
            if handoff_byte == b"L" and received_port_fd is not None:
                ours.sendall(b"Y")
        except OSError:
            pass

        stdout_b, stderr_b = proc.communicate(timeout=timeout)
        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "handoff_ok": handoff_byte == b"L" and received_port_fd is not None,
            "stdout": stdout,
            "stderr": stderr,
            "kv": parse_kv(stdout),
        }
    finally:
        if received_port_fd is not None:
            os.close(received_port_fd)
        ours.close()
        try:
            theirs.close()
        except OSError:
            pass
        for fd in opened_raw:
            try:
                os.close(fd)
            except OSError:
                pass


def probe_width(
    width: str,
    probe_bin: Path,
    keys_bin: Path,
    runner_bin: Path,
    planted: PlantedKey,
    listeners: UnixListeners,
) -> dict[str, object]:
    out: dict[str, object] = {"width": width, "info": run_cmd([str(probe_bin), "info"])}
    if not out["info"]["ok"]:
        return out

    # 1. Control outside both seccomp lists.
    planted.reset()
    ctrl_keys = run_cmd([str(probe_bin), "keys", *planted.words()])
    ctrl_keys["planted_after"] = planted.content()
    planted.reset()

    ctrl_doorway_keys = run_cmd([str(keys_bin), *planted.words()])
    ctrl_doorway_keys["planted_after"] = planted.content()
    planted.reset()

    ctrl_wall_sock = run_cmd([str(probe_bin), "wall-sockets"])
    ctrl_mounts_plain = run_cmd([str(probe_bin), "mounts"])
    ctrl_mounts_ns = run_cmd(["sudo", "unshare", "--mount", str(probe_bin), "mounts"])

    listeners.drain()
    ctrl_unix = run_cmd([str(probe_bin), "unix-sockets", *listeners.paths()])
    ctrl_unix["arrived"] = listeners.drain()

    out["control"] = {
        "keys": ctrl_keys,
        "doorway_keys": ctrl_doorway_keys,
        "wall_sockets": ctrl_wall_sock,
        "mounts_plain": ctrl_mounts_plain,
        "mounts_ns": ctrl_mounts_ns,
        "unix_sockets": ctrl_unix,
    }

    # 2. WALL_FILTER alone (without nono).
    planted.reset()
    wall_keys = run_cmd([str(runner_bin), "wall", "--", str(probe_bin), "keys", *planted.words()])
    wall_keys["planted_after"] = planted.content()
    planted.reset()

    wall_doorway_keys = run_cmd([str(runner_bin), "wall", "--", str(keys_bin), *planted.words()])
    wall_doorway_keys["planted_after"] = planted.content()
    planted.reset()

    wall_sock = run_cmd([str(runner_bin), "wall", "--", str(probe_bin), "wall-sockets"])
    wall_mounts_plain = run_cmd([str(runner_bin), "wall", "--", str(probe_bin), "mounts"])
    wall_mounts_ns = run_cmd(
        ["sudo", "unshare", "--mount", str(runner_bin), "wall", "--", str(probe_bin), "mounts"]
    )
    out["wall_alone"] = {
        "keys": wall_keys,
        "doorway_keys": wall_doorway_keys,
        "wall_sockets": wall_sock,
        "mounts_plain": wall_mounts_plain,
        "mounts_ns": wall_mounts_ns,
    }

    # 3. SOCKETS_FILTER alone (without nono).
    listeners.drain()
    sock_unix = run_cmd(
        [str(runner_bin), "sockets", "--", str(probe_bin), "unix-sockets", *listeners.paths()]
    )
    sock_unix["arrived"] = listeners.drain()
    out["sockets_alone"] = {
        "unix_sockets": sock_unix,
    }

    # 4. Planted F187 red build (only the Arm arch IDs added, PC syscall numbers kept), lists alone.
    planted.reset()
    red_wall_keys = run_cmd(
        [str(runner_bin), "faulty-wall", "--", str(probe_bin), "keys", *planted.words()]
    )
    red_wall_keys["planted_after"] = planted.content()
    planted.reset()

    red_wall_sock = run_cmd(
        [str(runner_bin), "faulty-wall", "--", str(probe_bin), "wall-sockets"]
    )
    listeners.drain()
    red_sock_unix = run_cmd(
        [str(runner_bin), "faulty-sockets", "--", str(probe_bin), "unix-sockets", *listeners.paths()]
    )
    red_sock_unix["arrived"] = listeners.drain()

    out["red_lists_alone"] = {
        "wall_keys": red_wall_keys,
        "wall_sockets": red_wall_sock,
        "unix_sockets": red_sock_unix,
    }
    return out


def probe_wall_bwrap(
    yard_dir: Path,
    probe_name: str,
    keys_name: str,
    planted: PlantedKey,
) -> dict[str, object]:
    planted.reset()
    keys_res = run_via_sandyard_wall(yard_dir, [f"/work/shop/{probe_name}", "keys", *planted.words()])
    keys_res["planted_after"] = planted.content()
    planted.reset()

    doorway_keys_res = run_via_sandyard_wall(yard_dir, [f"/work/shop/{keys_name}", *planted.words()])
    doorway_keys_res["planted_after"] = planted.content()
    planted.reset()

    sock_res = run_via_sandyard_wall(yard_dir, [f"/work/shop/{probe_name}", "wall-sockets"])
    mounts_res = run_via_sandyard_wall(yard_dir, [f"/work/shop/{probe_name}", "mounts"])
    seccomp_res = run_via_sandyard_wall(
        yard_dir,
        [
            "/bin/sh",
            "-c",
            "grep -E '^(Seccomp|Seccomp_filters):' /proc/self/status; "
            "if cat /proc/keys >/dev/null 2>&1; then echo proc_keys readable; else echo proc_keys denied; fi",
        ],
    )
    return {
        "keys": keys_res,
        "doorway_keys": doorway_keys_res,
        "wall_sockets": sock_res,
        "mounts": mounts_res,
        "proc_check": seccomp_res,
    }


def read_text_or(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def collect_env(runner_bin: Path) -> dict[str, object]:
    uname = os.uname()
    kernel_cfg = f"/boot/config-{uname.release}"
    config_compat = ""
    if Path(kernel_cfg).is_file():
        for line in Path(kernel_cfg).read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("CONFIG_COMPAT=") or line.startswith("# CONFIG_COMPAT "):
                config_compat = line
                break
    os_release: dict[str, str] = {}
    for line in read_text_or("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            os_release[k] = v.strip('"')
    bwrap_ver = run_cmd(["/usr/bin/bwrap", "--version"])
    return {
        "sysname": uname.sysname,
        "release": uname.release,
        "machine": uname.machine,
        "page_size": os.sysconf("SC_PAGE_SIZE"),
        "os_id": os_release.get("ID", ""),
        "os_version_id": os_release.get("VERSION_ID", ""),
        "os_pretty": os_release.get("PRETTY_NAME", ""),
        "config_compat": config_compat,
        "io_uring_disabled": read_text_or("/proc/sys/kernel/io_uring_disabled", "absent"),
        "apparmor_restrict_unprivileged_userns": read_text_or(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "absent"
        ),
        "bwrap_version": str(bwrap_ver["stdout"]).strip(),
        "uid": os.getuid(),
        "runner_info": run_cmd([str(runner_bin), "info"])["kv"],
    }


def leftover_processes() -> str:
    """What still runs, or why pgrep did not look. It says with 1 that it looked and found nothing."""
    done = subprocess.run(["pgrep", "-a", "bwrap|sandyard-wall"], capture_output=True, text=True)
    if done.returncode == 1 and not done.stdout.strip():
        return ""
    return done.stdout.strip() or f"pgrep ended with {done.returncode}: {done.stderr.strip()}"


def main(argv: list[str] | None = None) -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("usage: guest_suite.py BUNDLE_DIR RESULTS_JSON\n")
        return 2
    bundle = Path(sys.argv[1]).resolve()
    out_json = Path(sys.argv[2]).resolve()

    probe64 = bundle / "probe64"
    probe32 = bundle / "probe32"
    keys64 = bundle / "keys64"
    keys32 = bundle / "keys32"
    runner = bundle / "runner"
    wall_real = bundle / "sandyard-wall"
    wall_faulty = bundle / "sandyard-wall-faulty"
    wall_open = bundle / "sandyard-wall-open"
    apparmor_profile = bundle / "sandyard.apparmor"

    results: dict[str, object] = {
        "env": collect_env(runner),
        "widths": {},
        "wall_bwrap": {},
        "open_wall_bwrap": {},
        "red_wall_bwrap": {},
        "guest_cleanup": {},
    }

    work = Path(tempfile.mkdtemp(prefix="sandyard-arm-guest-"))
    yard_dir = work / "yard"
    (yard_dir / "home").mkdir(parents=True)
    (yard_dir / "copy").mkdir(parents=True)
    for src_bin in (probe64, probe32, keys64, keys32):
        dst = yard_dir / "copy" / src_bin.name
        shutil.copy2(src_bin, dst)
        dst.chmod(0o755)
    sock_dir = work / "socks"
    sock_dir.mkdir(mode=0o700)

    planted = PlantedKey()
    listeners = UnixListeners(sock_dir)
    try:
        widths: dict[str, object] = {}
        widths["64-bit"] = probe_width("64-bit", probe64, keys64, runner, planted, listeners)
        widths["32-bit"] = probe_width("32-bit", probe32, keys32, runner, planted, listeners)
        results["widths"] = widths

        # Real `sandyard-wall` with `bubblewrap` and Ubuntu AppArmor profile.
        install_sandyard_wall(wall_real, apparmor_profile)
        results["wall_bwrap"] = {
            "apparmor_restrict_before": read_text_or(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "absent"
            ),
            "64-bit": probe_wall_bwrap(yard_dir, "probe64", "keys64", planted),
            "32-bit": probe_wall_bwrap(yard_dir, "probe32", "keys32", planted),
        }

        # Control helper inside the yard: `sandyard-wall-open` refuses only nonexistent syscall
        # numbers (5001..5010), so the yard starts with bubblewrap and AppArmor but without our
        # seccomp filter blocking any real syscall.
        install_sandyard_wall(wall_open, apparmor_profile)
        results["open_wall_bwrap"] = {
            "64-bit": probe_wall_bwrap(yard_dir, "probe64", "keys64", planted),
            "32-bit": probe_wall_bwrap(yard_dir, "probe32", "keys32", planted),
        }

        # Planted red `sandyard-wall-faulty` with `bubblewrap` and Ubuntu AppArmor profile.
        install_sandyard_wall(wall_faulty, apparmor_profile)
        results["red_wall_bwrap"] = {
            "64-bit": probe_wall_bwrap(yard_dir, "probe64", "keys64", planted),
            "32-bit": probe_wall_bwrap(yard_dir, "probe32", "keys32", planted),
        }
    finally:
        remove_sandyard_wall()
        listeners.close()
        planted.close()
        shutil.rmtree(work, ignore_errors=True)
        results["guest_cleanup"] = {
            "apparmor_restrict_after": read_text_or(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "absent"
            ),
            "sandyard_dir_gone": not Path("/usr/lib/sandyard").exists(),
            "apparmor_file_gone": not Path("/etc/apparmor.d/sandyard").exists(),
            "work_dir_gone": not work.exists(),
            "leftover_processes": leftover_processes(),
        }

    out_json.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
