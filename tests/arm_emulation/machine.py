#!/usr/bin/env python3
"""Reusable emulated Arm64 Ubuntu 24.04 computer (`qemu-system-aarch64`).

Boots a full Ubuntu 24.04 Arm64 cloud image in software emulation with an AArch32-capable CPU
(`cortex-a53` by default) so both 64-bit (`aarch64`) and 32-bit (`arm` EABI) Linux programs run.
Verifies the downloaded image's SHA-256 (and GPG signature when the Ubuntu cloud-image keyring is
present), uses an ephemeral SSH key inside a throwaway workdir (never touching `~/.ssh`), and
guarantees QEMU shutdown and cleanup by exact PID.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

DEFAULT_IMAGE_NAME = "ubuntu-24.04-server-cloudimg-arm64.img"
DEFAULT_RELEASE_BASE = "https://cloud-images.ubuntu.com/releases/24.04/release"
DEFAULT_IMAGE_URL = f"{DEFAULT_RELEASE_BASE}/{DEFAULT_IMAGE_NAME}"
DEFAULT_SUMS_URL = f"{DEFAULT_RELEASE_BASE}/SHA256SUMS"
DEFAULT_SUMS_GPG_URL = f"{DEFAULT_RELEASE_BASE}/SHA256SUMS.gpg"
UBUNTU_CLOUD_KEYRING = Path("/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg")

# ARMv8-A CPUs in qemu-system-aarch64 that implement AArch32 at EL0 without SVE/PAC TCG overhead.
AARCH32_CPUS = ("cortex-a53", "cortex-a57", "cortex-a72")
DEFAULT_CPU = "cortex-a53"

UEFI_CANDIDATES = (
    Path("/usr/share/AAVMF/AAVMF_CODE.fd"),
    Path("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"),
    Path("/usr/share/edk2/aarch64/QEMU_EFI.fd"),
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_sha256sums(text: str, filename: str) -> str:
    """Extracts the verified 64-hex SHA-256 digest for `filename` from a SHA256SUMS manifest."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].lower(), parts[1].strip()
        if name.startswith("*"):
            name = name[1:]
        if name == filename:
            if not SHA256_RE.match(digest):
                raise ValueError(f"malformed SHA-256 digest for {filename}: {digest!r}")
            return digest
    raise ValueError(f"{filename} not found in SHA256SUMS")


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_sha256(path: Path, expected: str) -> str:
    expected = expected.strip().lower()
    if not SHA256_RE.match(expected):
        raise ValueError(f"invalid expected SHA-256: {expected!r}")
    actual = compute_sha256(path)
    if actual != expected:
        raise ValueError(
            f"SHA-256 mismatch for {path.name}: expected {expected}, got {actual}"
        )
    return actual


def _download(url: str, dest: Path) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"refusing non-HTTPS image URL: {url}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        subprocess.run(
            [
                "curl",
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--retry",
                "5",
                "--retry-connrefused",
                "--proto",
                "=https",
                "--tlsv1.2",
                url,
                "-o",
                str(tmp),
            ],
            check=True,
        )
        os.replace(tmp, dest)
    finally:
        if tmp.exists():
            tmp.unlink()


def ensure_image(
    cache_dir: Path,
    image_url: str = DEFAULT_IMAGE_URL,
    sums_url: str = DEFAULT_SUMS_URL,
    sums_gpg_url: str = DEFAULT_SUMS_GPG_URL,
    expected_sha256: str | None = None,
    require_gpg: bool = False,
) -> tuple[Path, str, bool]:
    """Ensures the Ubuntu 24.04 Arm64 cloud image exists in `cache_dir` and passes SHA-256 check.

    Returns `(image_path, verified_sha256, gpg_verified)`.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    filename = Path(urllib.parse.urlparse(image_url).path).name or DEFAULT_IMAGE_NAME
    image_path = cache_dir / filename
    gpg_verified = False

    if expected_sha256 is None:
        sums_path = cache_dir / "SHA256SUMS"
        _download(sums_url, sums_path)
        gpg_path = cache_dir / "SHA256SUMS.gpg"
        if UBUNTU_CLOUD_KEYRING.is_file() and shutil.which("gpgv"):
            _download(sums_gpg_url, gpg_path)
            subprocess.run(
                [
                    "gpgv",
                    "--keyring",
                    str(UBUNTU_CLOUD_KEYRING),
                    str(gpg_path),
                    str(sums_path),
                ],
                check=True,
            )
            gpg_verified = True
        elif require_gpg:
            raise RuntimeError(
                f"GPG verification required, but gpgv or {UBUNTU_CLOUD_KEYRING} is missing"
            )
        expected_sha256 = parse_sha256sums(sums_path.read_text(encoding="utf-8"), filename)

    if image_path.is_file():
        try:
            verified = verify_sha256(image_path, expected_sha256)
            return image_path, verified, gpg_verified
        except ValueError:
            image_path.unlink()

    _download(image_url, image_path)
    verified = verify_sha256(image_path, expected_sha256)
    return image_path, verified, gpg_verified


def find_uefi_firmware(explicit: Path | None = None) -> Path:
    if explicit is not None:
        if not explicit.is_file():
            raise FileNotFoundError(f"UEFI firmware not found: {explicit}")
        return explicit
    for candidate in UEFI_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "Arm64 UEFI firmware not found (install qemu-efi-aarch64); checked: "
        + ", ".join(str(p) for p in UEFI_CANDIDATES)
    )


def pick_local_port() -> int:
    # QEMU needs a port number, not an inherited socket. Keep automatic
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


def is_port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def build_qemu_cmd(
    *,
    overlay: Path,
    seed: Path,
    uefi: Path,
    serial_log: Path,
    ssh_port: int,
    cpu: str = DEFAULT_CPU,
    memory_mb: int = 2048,
    cpus: int = 4,
    qemu_bin: str = "qemu-system-aarch64",
) -> list[str]:
    if not cpu:
        raise ValueError("cpu must not be empty")
    if memory_mb < 512:
        raise ValueError("memory_mb must be at least 512")
    if cpus < 1:
        raise ValueError("cpus must be at least 1")
    return [
        qemu_bin,
        "-machine",
        "virt,gic-version=3",
        "-accel",
        "tcg,thread=multi",
        "-cpu",
        cpu,
        "-smp",
        str(cpus),
        "-m",
        str(memory_mb),
        "-bios",
        str(uefi),
        "-drive",
        f"if=virtio,format=qcow2,file={overlay}",
        "-drive",
        f"if=virtio,format=raw,readonly=on,file={seed}",
        "-netdev",
        f"user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22",
        "-device",
        "virtio-net-pci,netdev=net0,romfile=",
        "-device",
        "virtio-rng-pci",
        "-display",
        "none",
        "-serial",
        f"file:{serial_log}",
        "-monitor",
        "none",
    ]


def create_seed_image(seed_path: Path, workdir: Path, ssh_pubkey: str, user: str = "yarduser") -> None:
    meta = workdir / "meta-data"
    user_data = workdir / "user-data"
    meta.write_text(
        "instance-id: sandyard-arm64-emulation\n"
        "local-hostname: arm64-yard\n",
        encoding="utf-8",
    )
    user_data.write_text(
        "#cloud-config\n"
        "users:\n"
        f"  - name: {user}\n"
        "    sudo: ALL=(ALL) NOPASSWD:ALL\n"
        "    shell: /bin/bash\n"
        "    ssh_authorized_keys:\n"
        f"      - {ssh_pubkey.strip()}\n"
        "ssh_pwauth: false\n"
        "package_update: false\n"
        "package_upgrade: false\n",
        encoding="utf-8",
    )
    if shutil.which("cloud-localds"):
        subprocess.run(
            ["cloud-localds", str(seed_path), str(user_data), str(meta)],
            check=True,
        )
    elif shutil.which("genisoimage"):
        subprocess.run(
            [
                "genisoimage",
                "-quiet",
                "-output",
                str(seed_path),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                str(user_data),
                str(meta),
            ],
            check=True,
        )
    elif shutil.which("xorriso"):
        subprocess.run(
            [
                "xorriso",
                "-as",
                "genisoimage",
                "-quiet",
                "-output",
                str(seed_path),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                str(user_data),
                str(meta),
            ],
            check=True,
        )
    else:
        raise RuntimeError(
            "need cloud-localds (cloud-image-utils), genisoimage, or xorriso to build cloud-init seed"
        )


class Arm64Machine:
    """Manages one throwaway emulated Ubuntu 24.04 Arm64 computer."""

    def __init__(
        self,
        base_image: Path,
        workdir: Path,
        *,
        cpu: str = DEFAULT_CPU,
        memory_mb: int = 2048,
        cpus: int | None = None,
        disk_gb: int = 8,
        boot_timeout_s: int = 1200,
        user: str = "yarduser",
        uefi: Path | None = None,
    ) -> None:
        self.base_image = base_image.resolve()
        self.workdir = workdir.resolve()
        self.cpu = cpu
        self.memory_mb = memory_mb
        self.cpus = cpus if cpus is not None else min(4, max(1, os.cpu_count() or 2))
        self.disk_gb = disk_gb
        self.boot_timeout_s = boot_timeout_s
        self.user = user
        self.uefi = find_uefi_firmware(uefi)
        self.proc: subprocess.Popen[bytes] | None = None
        self.pid: int | None = None
        self.ssh_port: int | None = None
        self.key_path: Path | None = None
        self.serial_log: Path | None = None
        self._ephemeral_dir: Path | None = None

    def _ssh_base_args(self) -> list[str]:
        assert self.key_path is not None and self.ssh_port is not None
        return [
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=10",
            "-i",
            str(self.key_path),
        ]

    def start(self) -> None:
        self.workdir.mkdir(parents=True, exist_ok=True)
        try:
            self._ephemeral_dir = Path(tempfile.mkdtemp(prefix="arm64-vm-", dir=self.workdir))
            overlay = self._ephemeral_dir / "disk.qcow2"
            seed = self._ephemeral_dir / "seed.img"
            self.key_path = self._ephemeral_dir / "id_ed25519"
            self.serial_log = self._ephemeral_dir / "serial.log"

            subprocess.run(
                [
                    "qemu-img",
                    "create",
                    "-q",
                    "-f",
                    "qcow2",
                    "-F",
                    "qcow2",
                    "-b",
                    str(self.base_image),
                    str(overlay),
                    f"{self.disk_gb}G",
                ],
                check=True,
            )
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key_path)],
                check=True,
            )
            pubkey = self.key_path.with_suffix(".pub").read_text(encoding="utf-8")
            create_seed_image(seed, self._ephemeral_dir, pubkey, user=self.user)

            self.ssh_port = pick_local_port()
            cmd = build_qemu_cmd(
                overlay=overlay,
                seed=seed,
                uefi=self.uefi,
                serial_log=self.serial_log,
                ssh_port=self.ssh_port,
                cpu=self.cpu,
                memory_mb=self.memory_mb,
                cpus=self.cpus,
            )
            self.proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            self.pid = self.proc.pid
            self._wait_for_ssh()
        except BaseException:
            self.close(graceful=False)
            raise

    def serial_tail(self, max_chars: int = 4000) -> str:
        if self.serial_log is None or not self.serial_log.is_file():
            return ""
        data = self.serial_log.read_bytes()
        return data[-max_chars:].decode("utf-8", errors="replace")

    def _wait_for_ssh(self) -> None:
        assert self.proc is not None and self.ssh_port is not None
        started = time.monotonic()
        deadline = started + self.boot_timeout_s
        last_report = started
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
                raise RuntimeError(
                    f"qemu-system-aarch64 exited early with code {self.proc.returncode}\n"
                    f"stderr: {stderr}\nserial tail:\n{self.serial_tail()}"
                )
            try:
                res = subprocess.run(
                    [
                        "ssh",
                        *self._ssh_base_args(),
                        "-p",
                        str(self.ssh_port),
                        f"{self.user}@127.0.0.1",
                        "true",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=60,
                )
                if res.returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            now = time.monotonic()
            if now - last_report >= 60:
                last_report = now
                elapsed = int(now - started)
                tail_lines = [ln.strip() for ln in self.serial_tail(600).splitlines() if ln.strip()]
                last_line = tail_lines[-1] if tail_lines else "(serial quiet)"
                print(f"  waiting for Arm64 guest SSH ({elapsed}s): {last_line[:120]}", flush=True)
            time.sleep(5)
        raise TimeoutError(
            f"Arm64 guest SSH did not become ready within {self.boot_timeout_s}s\n"
            f"serial tail:\n{self.serial_tail()}"
        )

    def run(
        self,
        command: str,
        *,
        timeout: int = 900,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        assert self.ssh_port is not None
        res = subprocess.run(
            [
                "ssh",
                *self._ssh_base_args(),
                "-p",
                str(self.ssh_port),
                f"{self.user}@127.0.0.1",
                command,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        if check and res.returncode != 0:
            raise RuntimeError(
                f"guest command failed (rc={res.returncode}): {command}\n"
                f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
            )
        return res

    def copy_in(self, local_path: Path, remote_path: str, *, timeout: int = 300) -> None:
        assert self.ssh_port is not None
        cmd = ["scp", *self._ssh_base_args(), "-P", str(self.ssh_port)]
        if local_path.is_dir():
            cmd.append("-r")
        cmd.extend([str(local_path), f"{self.user}@127.0.0.1:{remote_path}"])
        subprocess.run(cmd, stdin=subprocess.DEVNULL, check=True, timeout=timeout)

    def copy_out(self, remote_path: str, local_path: Path, *, timeout: int = 300) -> None:
        assert self.ssh_port is not None
        local_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "scp",
                *self._ssh_base_args(),
                "-P",
                str(self.ssh_port),
                f"{self.user}@127.0.0.1:{remote_path}",
                str(local_path),
            ],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=timeout,
        )

    def close(self, *, graceful: bool = True) -> dict[str, object]:
        pid = self.pid
        port = self.ssh_port
        try:
            if self.proc is not None:
                if self.proc.poll() is None:
                    if graceful and self.key_path is not None and self.ssh_port is not None:
                        try:
                            self.run("sudo poweroff", timeout=15, check=False)
                        except Exception:
                            pass
                        try:
                            self.proc.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            pass
                    if self.proc.poll() is None:
                        self.proc.terminate()
                        try:
                            self.proc.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            self.proc.kill()
                            self.proc.wait(timeout=15)
                if self.proc.stderr is not None:
                    self.proc.stderr.close()
        finally:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass
            if self.proc is not None and self.proc.stderr is not None:
                self.proc.stderr.close()
            self.proc = None
            if self._ephemeral_dir is not None and self._ephemeral_dir.exists():
                shutil.rmtree(self._ephemeral_dir, ignore_errors=True)
            dir_removed = self._ephemeral_dir is None or not self._ephemeral_dir.exists()
            self._ephemeral_dir = None

        pid_gone = True
        if pid is not None:
            try:
                os.kill(pid, 0)
                pid_gone = False
            except ProcessLookupError:
                pid_gone = True
            except PermissionError:
                pid_gone = False

        port_closed = True
        if port is not None:
            deadline = time.monotonic() + 5.0
            while is_port_open(port) and time.monotonic() < deadline:
                time.sleep(0.2)
            port_closed = not is_port_open(port)

        return {
            "qemu_pid": pid,
            "pid_gone": pid_gone,
            "ssh_port": port,
            "port_closed": port_closed,
            "ephemeral_dir_removed": dir_removed,
        }

    def __enter__(self) -> Arm64Machine:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Boot and control an emulated Ubuntu 24.04 Arm64 VM.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_img = sub.add_parser("image", help="Download and verify the Ubuntu 24.04 Arm64 cloud image.")
    p_img.add_argument("--cache-dir", type=Path, required=True)
    p_img.add_argument("--image-url", default=DEFAULT_IMAGE_URL)
    p_img.add_argument("--sums-url", default=DEFAULT_SUMS_URL)
    p_img.add_argument("--sha256", default=None)

    p_exec = sub.add_parser("exec", help="Boot a throwaway Arm64 VM, run a command, and shut down.")
    p_exec.add_argument("--image", type=Path, required=True)
    p_exec.add_argument("--workdir", type=Path, required=True)
    p_exec.add_argument("--cpu", default=DEFAULT_CPU)
    p_exec.add_argument("--memory-mb", type=int, default=2048)
    p_exec.add_argument("--cpus", type=int, default=None)
    p_exec.add_argument("--copy-in", action="append", default=[], help="LOCAL:REMOTE")
    p_exec.add_argument("command", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    if args.cmd == "image":
        path, digest, gpg_ok = ensure_image(
            args.cache_dir,
            image_url=args.image_url,
            sums_url=args.sums_url,
            expected_sha256=args.sha256,
        )
        print(f"image={path}")
        print(f"sha256={digest}")
        print(f"gpg_verified={gpg_ok}")
        return 0

    if args.cmd == "exec":
        cmd_words = list(args.command)
        if cmd_words and cmd_words[0] == "--":
            cmd_words = cmd_words[1:]
        if not cmd_words:
            parser.error("exec requires a command after --")
        command = " ".join(shlex.quote(w) for w in cmd_words)
        vm = Arm64Machine(
            args.image,
            args.workdir,
            cpu=args.cpu,
            memory_mb=args.memory_mb,
            cpus=args.cpus,
        )
        vm.start()
        try:
            for item in args.copy_in:
                local_s, remote_s = item.split(":", 1)
                vm.copy_in(Path(local_s), remote_s)
            res = vm.run(command, check=False)
            sys.stdout.write(res.stdout)
            sys.stderr.write(res.stderr)
            return res.returncode
        finally:
            vm.close()

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
