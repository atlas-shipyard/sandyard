#!/usr/bin/env python3
"""Run a first try of a Sandyard release archive on fresh official Linux images.

  python3 packaging/first_try.py \
    --archive ARCHIVE --commit SHA \
    --previous-version VER --previous-sha256 SHA \
    --out DIR --work-dir DIR [OPTIONS]

  python3 packaging/first_try.py --check-published \
    (--install-script PATH | --commit SHA) \
    [--expected-archive-sha256 SHA] [--expected-install-sha256 SHA]

Downloads untouched official cloud images from each distribution's own servers, verifies
their published checksums (and GPG signatures where published), boots disposable KVM/QEMU
machines, and runs the new-user journey as an ordinary user with only the packages named
in docs/install.md:

  1. Install from the archive with SHA-256 verification.
  2. sandyard setup (on Ubuntu) and sandyard check.
  3. A first yard in a real terminal running a plain command that edits a file.
  4. sandyard diff and sandyard land in a real terminal, verifying the user's repository.
  5. Remove everything from steps 1-4, install the previous public release first, create a
     yard and settings with it, update to this archive, verify the kept yard still opens,
     exercise checkpoint and undo (docs/going-back.md), verify going back to the previous
     release still opens the kept yard, and restore this archive.
  6. Remove Sandyard while keeping a yard, settings, and logs; verify those three stay,
     diff the full filesystem/runtime/unit inventory against docs/install.md, and finish
     the documented full cleanup.

For debian-13-desktop, the machine starts from the untouched official Debian 13 generic
cloud image and installs Debian's task-gnome-desktop packages inside the machine before
installing Sandyard; the JSON records that preparation step explicitly. Omarchy itself
is not tried and the Arch result states so plainly.

Requires a 64-bit Linux host with KVM (/dev/kvm), QEMU, SSH, curl, gpg, gpgv, and xorriso
(or bsdtar/genisoimage). Never installs Sandyard on the host and never touches ~/.gnupg.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Iterator

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent


def _load_sibling(mod_name: str, filename: str):
    path = HERE / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = sys.modules[mod_name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


judge = _load_sibling("sandyard_first_try_judge", "first_try_judge.py")
evidence = _load_sibling("sandyard_first_try_evidence", "evidence.py")

GIB = 1 << 30
MIB = 1 << 20
UBUNTU_CLOUD_KEY = "D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81"
ARCH_BOXES_KEY = "1B9A16984A4E8CB448712D2AE0B78BF4326C6F8F"
ARCH_BOXES_SIGNER = "656E4C5AC1CC3B86E539D97E343635A6859A9174"
PUBLIC_RELEASE_BASE = "https://github.com/atlas-shipyard/sandyard/releases/download"
# Run the slowest image first when running three machines side by side.
RUN_ORDER = ("debian-13-desktop", "arch", "ubuntu-26.04", "ubuntu-24.04", "debian-13")
OMARCHY_NOTE = "Omarchy itself was not tried; only the official Arch Linux cloud image was tested."
PROOF_PREFIX = "FIRST_TRY_PROOF "

# Download bounds matching packaging/install.sh (plus a larger size cap for OS cloud images).
CURL_CONNECT_TIMEOUT = 30
CURL_SPEED_LIMIT = 1000
CURL_SPEED_TIME = 60
CURL_SMALL_MAX_TIME = 120
CURL_ARCHIVE_MAX_TIME = 600
CURL_IMAGE_MAX_TIME = 1200
MAX_META_BYTES = 2 * MIB
MAX_ARCHIVE_BYTES = 256 * MIB
MAX_IMAGE_BYTES = 2 * GIB

STOP_EVENT = threading.Event()
_SIGNAL_LOCK = threading.Lock()
_SIGNAL_NUM: list[int] = []
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_PROCS: set[subprocess.Popen] = set()
_ACTIVE_VMS: set[DisposableVM] = set()
_LOG_LOCK = threading.Lock()


class FirstTryError(Exception):
    """Host-side preparation or VM infrastructure failure."""


class CancelledError(FirstTryError):
    """Raised when interrupted by SIGINT or SIGTERM."""


@dataclass(frozen=True)
class ImageInfo:
    path: Path
    name: str
    url: str
    checksum_algorithm: str
    checksum: str
    sha256: str
    verification: str
    backing_format: str


@dataclass(frozen=True)
class ReleaseBundle:
    archive: Path
    archive_sha256: str
    sandyard_sha256: str
    sandyard_wall_sha256: str
    install_script: Path
    install_script_sha256: str
    version: str


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def say(text: str) -> None:
    with _LOG_LOCK:
        print(f"first-try [{utc_now()}]: {text}", flush=True)


def check_cancelled() -> None:
    if STOP_EVENT.is_set():
        raise CancelledError("interrupted by signal")


def _kill_proc_group(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        with contextlib.suppress(OSError):
            proc.kill()


def _handle_stop_signal(signum: int, _frame: object) -> None:
    with _SIGNAL_LOCK:
        if not _SIGNAL_NUM:
            _SIGNAL_NUM.append(signum)
    STOP_EVENT.set()
    with _ACTIVE_LOCK:
        procs = list(_ACTIVE_PROCS)
        vms = list(_ACTIVE_VMS)
    for vm in vms:
        if vm.process is not None:
            _kill_proc_group(vm.process)
    for proc in procs:
        _kill_proc_group(proc)


def install_signal_handlers() -> None:
    signal.signal(signal.SIGINT, _handle_stop_signal)
    signal.signal(signal.SIGTERM, _handle_stop_signal)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def sha512_file(path: Path) -> str:
    digest = hashlib.sha512()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def available_memory_bytes() -> int:
    """Read MemAvailable from /proc/meminfo in bytes."""
    meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
    for line in meminfo.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    raise FirstTryError("could not read MemAvailable from /proc/meminfo")


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k in ("HOME", "USER", "PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "LANG", "TERM")
    }
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    env["LC_ALL"] = "C"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        env.update(extra)
    return env


def run_host(
    *cmd: object,
    cwd: Path | None = None,
    input_text: str | None = None,
    capture: bool = False,
    extra_env: dict[str, str] | None = None,
) -> str:
    check_cancelled()
    proc = subprocess.Popen(
        [str(c) for c in cmd],
        cwd=cwd,
        env=clean_env(extra_env),
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        start_new_session=True,
    )
    with _ACTIVE_LOCK:
        _ACTIVE_PROCS.add(proc)
    try:
        if input_text is not None and proc.stdin is not None:
            proc.stdin.write(input_text.encode("utf-8"))
            proc.stdin.close()
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        fds = [s for s in (proc.stdout, proc.stderr) if s is not None]
        while fds:
            if STOP_EVENT.is_set():
                _kill_proc_group(proc)
                proc.wait(timeout=10)
                raise CancelledError("interrupted by signal")
            ready, _, _ = select.select(fds, [], [], 0.25)
            for stream in ready:
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    fds.remove(stream)
                    continue
                if stream is proc.stdout:
                    stdout_chunks.append(chunk)
                else:
                    stderr_chunks.append(chunk)
        while proc.poll() is None:
            if STOP_EVENT.is_set():
                _kill_proc_group(proc)
                proc.wait(timeout=10)
                raise CancelledError("interrupted by signal")
            time.sleep(0.1)
        rc = proc.wait()
    finally:
        with _ACTIVE_LOCK:
            _ACTIVE_PROCS.discard(proc)
        if proc.poll() is None:
            _kill_proc_group(proc)
            with contextlib.suppress(Exception):
                proc.wait(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
    stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
    if rc != 0:
        check_cancelled()
        detail = (stderr_text or stdout_text).strip() if capture else ""
        raise FirstTryError(
            f"host command failed ({rc}): {shlex.join(map(str, cmd))[:240]}"
            + (f"\n{detail[:600]}" if detail else "")
        )
    return stdout_text if capture else ""


def fetch_https(
    url: str,
    target: Path,
    *,
    max_bytes: int = MAX_ARCHIVE_BYTES,
    max_time: int = CURL_ARCHIVE_MAX_TIME,
    connect_timeout: int = CURL_CONNECT_TIMEOUT,
    speed_limit: int = CURL_SPEED_LIMIT,
    speed_time: int = CURL_SPEED_TIME,
    retries: int = 3,
) -> None:
    check_cancelled()
    if not url.startswith("https://"):
        raise FirstTryError(f"refusing non-HTTPS download URL: {url}")
    part = target.with_name(target.name + f".part.{os.getpid()}.{threading.get_ident()}")
    try:
        run_host(
            "curl",
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--retry",
            str(retries),
            "--retry-delay",
            "2",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            str(connect_timeout),
            "--speed-limit",
            str(speed_limit),
            "--speed-time",
            str(speed_time),
            "--max-time",
            str(max_time),
            "--max-filesize",
            str(max_bytes),
            url,
            "-o",
            part,
            capture=True,
        )
        if part.stat().st_size > max_bytes:
            raise FirstTryError(f"download {url} exceeded {max_bytes} bytes")
        part.replace(target)
    finally:
        part.unlink(missing_ok=True)


def fetch_gpg_key(folder: Path, fingerprint: str) -> Path:
    key_asc = folder / f"{fingerprint}.asc"
    urls = (
        f"https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x{fingerprint}",
        f"https://keys.openpgp.org/vks/v1/by-fingerprint/{fingerprint}",
    )
    last_err = ""
    for url in urls:
        check_cancelled()
        try:
            fetch_https(url, key_asc, max_bytes=MAX_META_BYTES, max_time=CURL_SMALL_MAX_TIME)
            if "BEGIN PGP PUBLIC KEY BLOCK" in key_asc.read_text(encoding="utf-8", errors="replace"):
                return key_asc
        except CancelledError:
            raise
        except FirstTryError as exc:
            last_err = str(exc)
    raise FirstTryError(f"could not fetch GPG key {fingerprint}: {last_err}")


def verify_gpg_signature(
    folder: Path,
    primary_fpr: str,
    sig_path: Path,
    signed_path: Path,
    signer_fpr: str | None = None,
) -> None:
    gnupg_home = folder / "gnupg"
    gnupg_home.mkdir(mode=0o700, exist_ok=True)
    gpg_env = {"GNUPGHOME": str(gnupg_home)}
    key_asc = fetch_gpg_key(folder, primary_fpr)
    keyring = folder / f"{primary_fpr}.gpg"
    run_host(
        "gpg",
        "--homedir",
        gnupg_home,
        "--batch",
        "--quiet",
        "--yes",
        "-o",
        keyring,
        "--dearmor",
        key_asc,
        capture=True,
        extra_env=gpg_env,
    )
    listed = run_host(
        "gpg",
        "--homedir",
        gnupg_home,
        "--batch",
        "--with-colons",
        "--show-keys",
        "--fingerprint",
        key_asc,
        capture=True,
        extra_env=gpg_env,
    )
    fprs = [line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:")]
    if primary_fpr not in fprs or (signer_fpr and signer_fpr not in fprs):
        raise FirstTryError(f"fetched GPG key does not match expected fingerprint {signer_fpr or primary_fpr}")
    status = run_host(
        "gpgv",
        "--homedir",
        gnupg_home,
        "--status-fd",
        "1",
        "--keyring",
        keyring,
        sig_path,
        signed_path,
        capture=True,
        extra_env=gpg_env,
    )
    valid = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    expected_signer = signer_fpr or primary_fpr
    if len(valid) != 1 or valid[0][2] != expected_signer or (signer_fpr and valid[0][-1] != primary_fpr):
        raise FirstTryError(f"{signed_path.name} has no unique valid GPG signature from {expected_signer}")


def detect_image_format(image_path: Path) -> str:
    info = json.loads(run_host("qemu-img", "info", "--output=json", image_path, capture=True))
    fmt = info.get("format")
    if fmt not in ("qcow2", "raw"):
        raise FirstTryError(f"unsupported disk image format {fmt!r} for {image_path}")
    return fmt


def flock_interruptible(fh, *, wait_msg: str | None = None) -> None:
    announced = False
    while True:
        check_cancelled()
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if wait_msg and not announced:
                say(wait_msg)
                announced = True
            time.sleep(0.2)


def ensure_official_image(system: str, cache_dir: Path) -> ImageInfo:
    """Download (if absent or stale) and cryptographically verify the official image for `system`."""
    check_cancelled()
    cache_dir.mkdir(parents=True, exist_ok=True)
    image_key = "debian-13" if system == "debian-13-desktop" else system
    lock_path = cache_dir / f".{image_key}.lock"
    with lock_path.open("w", encoding="utf-8") as lock_file:
        flock_interruptible(lock_file)
        with tempfile.TemporaryDirectory(dir=cache_dir, prefix=f"verify-{image_key}-") as tmp:
            work = Path(tmp)
            if image_key in ("ubuntu-24.04", "ubuntu-26.04"):
                codename = "noble" if image_key == "ubuntu-24.04" else "resolute"
                base_url = f"https://cloud-images.ubuntu.com/{codename}/current"
                name = f"{codename}-server-cloudimg-amd64.img"
                url = f"{base_url}/{name}"
                fetch_https(f"{base_url}/SHA256SUMS", work / "SHA256SUMS", max_bytes=MAX_META_BYTES, max_time=CURL_SMALL_MAX_TIME)
                fetch_https(f"{base_url}/SHA256SUMS.gpg", work / "SHA256SUMS.gpg", max_bytes=MAX_META_BYTES, max_time=CURL_SMALL_MAX_TIME)
                verify_gpg_signature(work, UBUNTU_CLOUD_KEY, work / "SHA256SUMS.gpg", work / "SHA256SUMS")
                matches = [
                    line for line in (work / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
                    if line.endswith(f"*{name}") or line.endswith(f" {name}")
                ]
                if len(matches) != 1:
                    raise FirstTryError(f"expected one SHA256SUMS entry for {name}, found {len(matches)}")
                expected_sha256 = matches[0].split()[0]
                if not judge.HEX64_RE.fullmatch(expected_sha256):
                    raise FirstTryError(f"malformed SHA-256 for {name}: {expected_sha256!r}")
                target = cache_dir / name
                if not target.is_file() or sha256_file(target) != expected_sha256:
                    say(f"downloading official image {name} from {base_url}")
                    fetch_https(url, target, max_bytes=MAX_IMAGE_BYTES, max_time=CURL_IMAGE_MAX_TIME)
                    actual = sha256_file(target)
                    if actual != expected_sha256:
                        target.unlink(missing_ok=True)
                        raise FirstTryError(f"{name} SHA-256 mismatch: expected {expected_sha256}, got {actual}")
                else:
                    say(f"verified cached official image {name} ({expected_sha256[:12]})")
                return ImageInfo(
                    path=target,
                    name=name,
                    url=url,
                    checksum_algorithm="sha256",
                    checksum=expected_sha256,
                    sha256=expected_sha256,
                    verification=f"gpg-signed SHA256SUMS (key {UBUNTU_CLOUD_KEY})",
                    backing_format=detect_image_format(target),
                )

            if image_key == "debian-13":
                base_url = "https://cloud.debian.org/images/cloud/trixie/latest"
                name = "debian-13-generic-amd64.qcow2"
                url = f"{base_url}/{name}"
                fetch_https(f"{base_url}/SHA512SUMS", work / "SHA512SUMS", max_bytes=MAX_META_BYTES, max_time=CURL_SMALL_MAX_TIME)
                matches = [
                    line for line in (work / "SHA512SUMS").read_text(encoding="utf-8").splitlines()
                    if line.endswith(f"  {name}")
                ]
                if len(matches) != 1:
                    raise FirstTryError(f"expected one SHA512SUMS entry for {name}, found {len(matches)}")
                expected_sha512 = matches[0].split()[0]
                if not judge.HEX128_RE.fullmatch(expected_sha512):
                    raise FirstTryError(f"malformed SHA-512 for {name}: {expected_sha512!r}")
                target = cache_dir / name
                if not target.is_file() or sha512_file(target) != expected_sha512:
                    say(f"downloading official image {name} from {base_url}")
                    fetch_https(url, target, max_bytes=MAX_IMAGE_BYTES, max_time=CURL_IMAGE_MAX_TIME)
                    actual = sha512_file(target)
                    if actual != expected_sha512:
                        target.unlink(missing_ok=True)
                        raise FirstTryError(f"{name} SHA-512 mismatch: expected {expected_sha512}, got {actual}")
                else:
                    say(f"verified cached official image {name} ({expected_sha512[:12]})")
                return ImageInfo(
                    path=target,
                    name=name,
                    url=url,
                    checksum_algorithm="sha512",
                    checksum=expected_sha512,
                    sha256=sha256_file(target),
                    verification="official HTTPS SHA512SUMS from cloud.debian.org",
                    backing_format=detect_image_format(target),
                )

            if image_key == "arch":
                base_url = "https://geo.mirror.pkgbuild.com/images/latest"
                name = "Arch-Linux-x86_64-cloudimg.qcow2"
                url = f"{base_url}/{name}"
                fetch_https(f"{url}.SHA256", work / f"{name}.SHA256", max_bytes=MAX_META_BYTES, max_time=CURL_SMALL_MAX_TIME)
                fetch_https(f"{url}.sig", work / f"{name}.sig", max_bytes=MAX_META_BYTES, max_time=CURL_SMALL_MAX_TIME)
                matches = [
                    line for line in (work / f"{name}.SHA256").read_text(encoding="utf-8").splitlines()
                    if line.strip().endswith(name)
                ]
                if len(matches) != 1:
                    raise FirstTryError(f"expected one SHA256 entry for {name}, found {len(matches)}")
                expected_sha256 = matches[0].split()[0]
                if not judge.HEX64_RE.fullmatch(expected_sha256):
                    raise FirstTryError(f"malformed SHA-256 for {name}: {expected_sha256!r}")
                target = cache_dir / name
                if not target.is_file() or sha256_file(target) != expected_sha256:
                    say(f"downloading official image {name} from {base_url}")
                    fetch_https(url, target, max_bytes=MAX_IMAGE_BYTES, max_time=CURL_IMAGE_MAX_TIME)
                    actual = sha256_file(target)
                    if actual != expected_sha256:
                        target.unlink(missing_ok=True)
                        raise FirstTryError(f"{name} SHA-256 mismatch: expected {expected_sha256}, got {actual}")
                else:
                    say(f"verified cached official image {name} ({expected_sha256[:12]})")
                verify_gpg_signature(work, ARCH_BOXES_KEY, work / f"{name}.sig", target, ARCH_BOXES_SIGNER)
                return ImageInfo(
                    path=target,
                    name=name,
                    url=url,
                    checksum_algorithm="sha256",
                    checksum=expected_sha256,
                    sha256=expected_sha256,
                    verification=f"SHA256 + gpg .sig (primary {ARCH_BOXES_KEY}, signer {ARCH_BOXES_SIGNER})",
                    backing_format=detect_image_format(target),
                )

            raise FirstTryError(f"unknown system {system!r}")


def verify_sidecar(file_path: Path) -> str:
    sidecar = file_path.with_name(file_path.name + ".sha256")
    if not sidecar.is_file():
        raise FirstTryError(f"missing checksum sidecar: {sidecar}")
    parts = sidecar.read_text(encoding="utf-8").strip().split()
    if len(parts) != 2 or parts[1] != file_path.name or not judge.HEX64_RE.fullmatch(parts[0]):
        raise FirstTryError(f"invalid checksum sidecar format in {sidecar}")
    actual = sha256_file(file_path)
    if actual != parts[0]:
        raise FirstTryError(f"SHA-256 mismatch for {file_path}: sidecar {parts[0]}, actual {actual}")
    return actual


def read_commit_install_script(repo: Path, commit: str, work_dir: Path) -> Path:
    """Extract packaging/install.sh from the tested commit so working-tree edits never sneak in."""
    try:
        data = evidence.git(repo, "show", f"{commit}:packaging/install.sh")
    except evidence.Unknown as exc:
        raise FirstTryError(
            f"could not read packaging/install.sh from commit {commit} in {repo}: {exc}"
        ) from exc
    if not data:
        raise FirstTryError(f"packaging/install.sh in commit {commit} in {repo} is empty")
    dest = work_dir / f"install-{commit[:12]}.sh"
    dest.write_bytes(data)
    return dest


def load_candidate_bundle(
    archive_path: Path,
    install_script: Path | None,
    *,
    repo: Path,
    commit: str,
    work_dir: Path,
) -> ReleaseBundle:
    if not archive_path.is_file():
        raise FirstTryError(f"candidate archive not found: {archive_path}")
    verify_sidecar(archive_path)
    info = judge.inspect_archive_bytes(archive_path)
    if install_script is None:
        resolved_script = read_commit_install_script(repo, commit, work_dir)
    else:
        if not install_script.is_file():
            raise FirstTryError(f"install script not found: {install_script}")
        resolved_script = install_script.resolve()
    return ReleaseBundle(
        archive=archive_path.resolve(),
        archive_sha256=info["archive_sha256"],
        sandyard_sha256=info["sandyard_sha256"],
        sandyard_wall_sha256=info["sandyard_wall_sha256"],
        install_script=resolved_script,
        install_script_sha256=sha256_file(resolved_script),
        version="candidate",
    )


def load_previous_bundle(
    previous_dir: Path | None,
    previous_version: str,
    previous_sha256: str,
    work_dir: Path,
) -> ReleaseBundle:
    if previous_dir is None:
        folder = work_dir / f"previous-v{previous_version}"
        folder.mkdir(parents=True, exist_ok=True)
        for name in (
            judge.ARCHIVE_NAME,
            f"{judge.ARCHIVE_NAME}.sha256",
            "install.sh",
            "install.sh.sha256",
        ):
            target = folder / name
            if not target.is_file():
                url = f"{PUBLIC_RELEASE_BASE}/v{previous_version}/{name}"
                say(f"downloading previous public release asset {name} (v{previous_version})")
                cap = MAX_ARCHIVE_BYTES if name.endswith(".tar.gz") else MAX_META_BYTES
                tmax = CURL_ARCHIVE_MAX_TIME if name.endswith(".tar.gz") else CURL_SMALL_MAX_TIME
                fetch_https(url, target, max_bytes=cap, max_time=tmax)
    else:
        folder = previous_dir.resolve()
        if not folder.is_dir():
            raise FirstTryError(f"previous release directory not found: {folder}")

    archive = folder / judge.ARCHIVE_NAME
    script = folder / "install.sh"
    if not archive.is_file() or not script.is_file():
        raise FirstTryError(f"previous release directory {folder} must hold {judge.ARCHIVE_NAME} and install.sh")
    actual_sha = verify_sidecar(archive)
    if actual_sha != previous_sha256:
        raise FirstTryError(
            f"previous release archive SHA-256 {actual_sha} does not match --previous-sha256 {previous_sha256}"
        )
    install_sha = verify_sidecar(script)
    info = judge.inspect_archive_bytes(archive)
    return ReleaseBundle(
        archive=archive,
        archive_sha256=info["archive_sha256"],
        sandyard_sha256=info["sandyard_sha256"],
        sandyard_wall_sha256=info["sandyard_wall_sha256"],
        install_script=script,
        install_script_sha256=install_sha,
        version=previous_version,
    )


def only_web_ports() -> None:
    """Restrict QEMU outbound TCP connections to DNS/HTTP/HTTPS via Landlock."""
    call = ctypes.CDLL(None, use_errno=True).syscall
    # 444 = landlock_create_ruleset, 445 = landlock_add_rule, 446 = landlock_restrict_self, 157/38 = PR_SET_NO_NEW_PRIVS
    rules = call(444, struct.pack("QQ", 0, 2), 16, 0)
    ok = rules >= 0 and all(call(445, rules, 2, struct.pack("QQ", 2, port), 0) == 0 for port in (53, 80, 443))
    if not ok or call(157, 38, 1, 0, 0, 0) or call(446, rules, 0):
        raise OSError("Landlock TCP port restriction failed")


def check_host_resources(work_dir: Path, reserve_gib: int, memory_gib: int, mem_reserve_gib: int) -> None:
    check_cancelled()
    free_disk = shutil.disk_usage(work_dir).free
    need_disk = (reserve_gib + 5) * GIB
    if free_disk < need_disk:
        raise FirstTryError(
            f"insufficient free disk space under {work_dir}: "
            f"{free_disk / GIB:.1f} GiB free, need at least {need_disk / GIB:.0f} GiB"
        )
    avail_mem = available_memory_bytes()
    need_mem = (memory_gib + mem_reserve_gib) * GIB
    if avail_mem < need_mem:
        raise FirstTryError(
            f"insufficient available memory: {avail_mem / GIB:.1f} GiB available, "
            f"need at least {need_mem / GIB:.0f} GiB ({memory_gib} GiB VM + {mem_reserve_gib} GiB reserve)"
        )


@contextlib.contextmanager
def acquire_slot(
    slot_dir: Path | None,
    reserve_gib: int,
    memory_gib: int,
    mem_reserve_gib: int,
    work_dir: Path,
) -> Iterator[None]:
    """Optional shared machine slot lock (queue.lock + slotN.lock + places), interruptible by signals."""
    check_cancelled()
    if slot_dir is None:
        check_host_resources(work_dir, reserve_gib, memory_gib, mem_reserve_gib)
        yield
        return

    with contextlib.ExitStack() as stack:
        queue_path = slot_dir / "queue.lock"
        with queue_path.open("w", encoding="utf-8") as queue_lock:
            flock_interruptible(queue_lock, wait_msg="waiting in machine queue for a free slot")

            announced = False
            while True:
                check_cancelled()
                places_file = slot_dir / "places"
                if places_file.is_file():
                    count = max(1, int(places_file.read_text(encoding="utf-8").strip()))
                else:
                    count = 4
                acquired = False
                for idx in range(1, count + 1):
                    slot_file = (slot_dir / f"slot{idx}.lock").open("w", encoding="utf-8")
                    try:
                        fcntl.flock(slot_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        stack.enter_context(slot_file)
                        acquired = True
                        break
                    except BlockingIOError:
                        slot_file.close()
                if acquired:
                    break
                if not announced:
                    say("all machine slots are busy; waiting for one to finish")
                    announced = True
                time.sleep(0.25)

        check_host_resources(work_dir, reserve_gib, memory_gib, mem_reserve_gib)
        yield


def build_seed_iso(folder: Path, client_pub: str, host_priv: str, host_pub: str) -> Path:
    user_data = {
        "disable_root": False,
        "ssh_authorized_keys": [client_pub],
        "users": [
            {
                "name": "tester",
                "shell": "/bin/bash",
                "sudo": "ALL=(ALL) NOPASSWD:ALL",
                "ssh_authorized_keys": [client_pub],
            }
        ],
        "ssh_keys": {
            "ed25519_private": host_priv,
            "ed25519_public": host_pub,
        },
    }
    (folder / "user-data").write_text("#cloud-config\n" + json.dumps(user_data) + "\n", encoding="utf-8")
    (folder / "meta-data").write_text("instance-id: sandyard-first-try\nlocal-hostname: sandyard-first-try\n", encoding="utf-8")
    seed = folder / "seed.iso"
    if shutil.which("xorriso"):
        run_host(
            "xorriso",
            "-as",
            "mkisofs",
            "-quiet",
            "-volid",
            "cidata",
            "-joliet",
            "-rock",
            "-output",
            seed,
            folder / "user-data",
            folder / "meta-data",
            capture=True,
        )
    elif shutil.which("bsdtar"):
        run_host(
            "bsdtar",
            "-cf",
            seed,
            "--format=iso9660",
            "--options",
            "volume-id=cidata",
            "-C",
            folder,
            "user-data",
            "meta-data",
            capture=True,
        )
    elif shutil.which("genisoimage"):
        run_host(
            "genisoimage",
            "-quiet",
            "-volid",
            "cidata",
            "-joliet",
            "-rock",
            "-output",
            seed,
            folder / "user-data",
            folder / "meta-data",
            capture=True,
        )
    else:
        raise FirstTryError("need xorriso, bsdtar, or genisoimage to build cloud-init seed ISO")
    return seed


def has_user_systemd_scope() -> bool:
    if not shutil.which("systemd-run"):
        return False
    done = subprocess.run(
        ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--", "true"],
        env=clean_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return done.returncode == 0


class DisposableVM:
    """One ephemeral KVM/QEMU virtual machine with an unlinked copy-on-write disk."""

    def __init__(
        self,
        *,
        system: str,
        image: ImageInfo,
        work_dir: Path,
        memory_gib: int,
        cpus: int,
        disk_gib: int,
        reserve_gib: int,
        use_bwrap: bool,
        use_scope: bool,
        use_landlock: bool,
    ) -> None:
        check_cancelled()
        self.system = system
        self.image = image
        self.work_dir = work_dir
        self.reserve_gib = reserve_gib
        self.tmp_dir = Path(tempfile.mkdtemp(dir=work_dir, prefix=f"vm-{os.getpid()}-{system}-"))
        self.console = tempfile.TemporaryFile()
        self.client_key = self.tmp_dir / "client_ed25519"
        self.host_key = self.tmp_dir / "host_ed25519"
        self.known_hosts = self.tmp_dir / "known_hosts"
        self.disk_file = None
        self.alive_fd: int | None = None
        self.process: subprocess.Popen[bytes] | None = None

        with _ACTIVE_LOCK:
            _ACTIVE_VMS.add(self)
        try:
            run_host("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "first-try-client", "-f", self.client_key, capture=True)
            run_host("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "first-try-host", "-f", self.host_key, capture=True)
            client_pub = self.client_key.with_suffix(".pub").read_text(encoding="utf-8").strip()
            host_priv = self.host_key.read_text(encoding="utf-8")
            host_pub = self.host_key.with_suffix(".pub").read_text(encoding="utf-8").strip()
            self.known_hosts.write_text(f"first-try-guest {host_pub}\n", encoding="utf-8")
            seed = build_seed_iso(self.tmp_dir, client_pub, host_priv, host_pub)

            overlay = self.tmp_dir / "overlay.qcow2"
            backing_ref = "/image" if use_bwrap else str(image.path)
            run_host(
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                "-u",
                "-b",
                backing_ref,
                "-F",
                image.backing_format,
                overlay,
                f"{disk_gib}G",
                capture=True,
            )
            self.disk_file = overlay.open("r+b")
            overlay.unlink()
            reader_fd = os.open(f"/proc/self/fd/{self.disk_file.fileno()}", os.O_RDONLY)
            self.alive_fd, theirs_fd = os.pipe()

            with socket.create_server(("127.0.0.1", 0)) as sock:
                self.port = sock.getsockname()[1]

            cmd: list[str] = []
            if use_scope:
                unit = f"sandyard-first-try-{os.getpid()}-{self.port}"
                mem_max = memory_gib + 2
                cmd.extend([
                    "systemd-run", "--user", "--scope", "--quiet", "--collect", f"--unit={unit}",
                    "-p", f"MemoryMax={mem_max}G",
                    "-p", "MemorySwapMax=0",
                    "-p", f"CPUQuota={cpus * 100}%",
                    "-p", "TasksMax=300",
                    "-p", "CPUWeight=40",
                    "-p", "IOWeight=40",
                    "--",
                ])

            if use_bwrap:
                lib64_target = "usr/lib64" if Path("/usr/lib64").exists() else "usr/lib"
                cmd.extend([
                    "bwrap",
                    "--die-with-parent",
                    "--unshare-user",
                    "--unshare-pid",
                    "--unshare-ipc",
                    "--unshare-uts",
                    "--clearenv",
                    "--ro-bind", "/usr", "/usr",
                    "--symlink", "usr/lib", "/lib",
                    "--symlink", lib64_target, "/lib64",
                    "--proc", "/proc",
                    "--dev", "/dev",
                    "--dev-bind", "/dev/kvm", "/dev/kvm",
                    "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf",
                    "--tmpfs", "/tmp",
                    "--ro-bind", str(image.path), "/image",
                    "--ro-bind", str(seed), "/seed",
                ])

            seed_ref = "/seed" if use_bwrap else str(seed)
            cmd.extend([
                "/usr/bin/qemu-system-x86_64",
                "-L", "/usr/share/qemu",
                "-L", "/usr/share/seabios",
                "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                "-nodefaults",
                "-no-user-config",
                "-display", "none",
                "-serial", "stdio",
                "-machine", "q35,accel=kvm",
                "-cpu", "host",
                "-smp", str(cpus),
                "-m", f"{memory_gib}G",
                "-device", "virtio-rng-pci",
                "-add-fd", f"fd={self.disk_file.fileno()},set=1",
                "-add-fd", f"fd={reader_fd},set=1",
                "-drive", "file=/dev/fdset/1,format=qcow2,if=virtio,cache=unsafe,discard=unmap,file.locking=off",
                "-drive", f"file={seed_ref},format=raw,if=virtio,readonly=on",
                "-netdev", f"user,id=net,ipv6=off,restrict=off,hostfwd=tcp:127.0.0.1:{self.port}-:22",
                "-device", "virtio-net-pci,netdev=net,romfile=,addr=0x10",
            ])
            if system.startswith("debian-"):
                cmd.extend(["-device", "virtio-vga"])
            if system == "debian-13-desktop":
                cmd.extend(["-device", "qemu-xhci", "-device", "usb-kbd", "-device", "usb-tablet"])

            check_cancelled()
            try:
                self.process = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=self.console,
                    stderr=self.console,
                    env=clean_env(),
                    start_new_session=True,
                    pass_fds=(self.disk_file.fileno(), reader_fd, theirs_fd),
                    preexec_fn=only_web_ports if use_landlock else None,
                )
            finally:
                os.close(reader_fd)
                os.close(theirs_fd)
        except Exception:
            self.cleanup()
            raise

    def cleanup(self) -> None:
        with _ACTIVE_LOCK:
            _ACTIVE_VMS.discard(self)
        try:
            if self.process is not None:
                _kill_proc_group(self.process)
                with contextlib.suppress(Exception):
                    self.process.wait(timeout=20)
        finally:
            if self.alive_fd is not None:
                with contextlib.suppress(OSError):
                    select.select([self.alive_fd], [], [], 15)
                    os.close(self.alive_fd)
                self.alive_fd = None
            if self.disk_file is not None:
                with contextlib.suppress(OSError):
                    self.disk_file.close()
                self.disk_file = None
            with contextlib.suppress(OSError):
                self.console.close()
            shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def __enter__(self) -> DisposableVM:
        return self

    def __exit__(self, *_: object) -> None:
        self.cleanup()

    def last_console(self, limit: int = 3000) -> str:
        self.console.seek(max(0, self.console.seek(0, 2) - limit))
        return self.console.read().decode("utf-8", errors="replace")

    def ssh_cmd(self, user: str, remote_cmd: str, *, tty: bool = False) -> list[str]:
        cmd = ["ssh"]
        if tty:
            cmd.append("-tt")
        cmd.extend([
            "-F", "/dev/null",
            "-i", str(self.client_key),
            "-p", str(self.port),
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none",
            "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "HostKeyAlias=first-try-guest",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=8",
            f"{user}@127.0.0.1",
            remote_cmd,
        ])
        return cmd

    def wait_ssh(self, user: str, timeout: float = 240.0) -> None:
        deadline = time.monotonic() + timeout
        last_err = ""
        while time.monotonic() < deadline:
            check_cancelled()
            if self.process is not None and self.process.poll() is not None:
                raise FirstTryError(f"{self.system} VM exited early:\n{self.last_console()}")
            done = subprocess.run(
                self.ssh_cmd(user, "true"),
                env=clean_env(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            if done.returncode == 0:
                return
            last_err = done.stderr.strip()
            time.sleep(0.4)
        raise FirstTryError(
            f"{self.system} SSH as {user} did not become ready in {timeout:.0f}s "
            f"(last error: {last_err}):\n{self.last_console()}"
        )

    def run_ssh(self, user: str, script: str, timeout: float = 600.0, *, tty: bool = False) -> tuple[int, str]:
        check_cancelled()
        deadline = time.monotonic() + timeout
        chunks: list[bytes] = []
        # Pass the script as an argument to `sh -c` with /dev/null on stdin so a command
        # inside the step (such as `sandyard run`) can never drain remaining script lines
        # when `/bin/sh` is bash (for example on Arch Linux).
        proc = subprocess.Popen(
            self.ssh_cmd(user, f"sh -c {shlex.quote(script)}", tty=tty),
            env=clean_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        with _ACTIVE_LOCK:
            _ACTIVE_PROCS.add(proc)
        try:
            assert proc.stdout is not None
            while True:
                if STOP_EVENT.is_set():
                    _kill_proc_group(proc)
                    proc.wait(timeout=10)
                    raise CancelledError("interrupted by signal")
                if select.select([proc.stdout], [], [], 0.25)[0]:
                    data = os.read(proc.stdout.fileno(), 65536)
                    if not data:
                        break
                    chunks.append(data)
                if time.monotonic() > deadline:
                    _kill_proc_group(proc)
                    proc.wait(timeout=10)
                    return 124, b"".join(chunks).decode("utf-8", errors="replace") + "\n[timed out]\n"
                if shutil.disk_usage(self.work_dir).free < self.reserve_gib * GIB:
                    _kill_proc_group(proc)
                    proc.wait(timeout=10)
                    raise FirstTryError(f"free disk space fell below {self.reserve_gib} GiB; stopped VM")
            code = proc.wait()
        finally:
            with _ACTIVE_LOCK:
                _ACTIVE_PROCS.discard(proc)
            if proc.poll() is None:
                _kill_proc_group(proc)
                with contextlib.suppress(Exception):
                    proc.wait(timeout=5)
            if proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()
        return code, b"".join(chunks).decode("utf-8", errors="replace")

    def upload_files(self, user: str, remote_dir: str, files: dict[str, Path | bytes]) -> None:
        check_cancelled()
        with tempfile.TemporaryDirectory(dir=self.tmp_dir, prefix="upload-") as stage:
            stage_path = Path(stage)
            for name, src in files.items():
                dest = stage_path / name
                if isinstance(src, Path):
                    shutil.copyfile(src, dest)
                else:
                    dest.write_bytes(src)
            tar = subprocess.Popen(
                ["tar", "-cC", str(stage_path), "."],
                env=clean_env(),
                stdout=subprocess.PIPE,
                start_new_session=True,
            )
            assert tar.stdout is not None
            unpack = subprocess.Popen(
                self.ssh_cmd(user, f"umask 022 && mkdir -p {shlex.quote(remote_dir)} && tar -xC {shlex.quote(remote_dir)}"),
                env=clean_env(),
                stdin=tar.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            tar.stdout.close()
            with _ACTIVE_LOCK:
                _ACTIVE_PROCS.add(tar)
                _ACTIVE_PROCS.add(unpack)
            try:
                out, _ = unpack.communicate(timeout=180)
                tar_rc = tar.wait(timeout=30)
            finally:
                with _ACTIVE_LOCK:
                    _ACTIVE_PROCS.discard(tar)
                    _ACTIVE_PROCS.discard(unpack)
                for p in (tar, unpack):
                    if p.poll() is None:
                        _kill_proc_group(p)
            if unpack.returncode != 0 or tar_rc != 0:
                check_cancelled()
                raise FirstTryError(f"failed uploading files to {remote_dir}: {out.decode('utf-8', errors='replace')}")


def parse_proofs(output: str) -> dict[str, str]:
    proofs: dict[str, str] = {}
    for line in output.splitlines():
        cleaned = line.strip()
        if cleaned.startswith(PROOF_PREFIX):
            rest = cleaned[len(PROOF_PREFIX):]
            key, sep, value = rest.partition("=")
            if sep and key:
                proofs[key.strip()] = value.strip()
    return proofs


def run_step(
    name: str,
    action,
    *,
    check_builder=None,
) -> dict:
    """Execute one timed step and return its structured JSON entry."""
    check_cancelled()
    started = utc_now()
    t0 = time.monotonic()
    try:
        rc, output = action()
    except CancelledError:
        raise
    except Exception as exc:
        ended = utc_now()
        elapsed = round(time.monotonic() - t0, 2)
        return {
            "name": name,
            "result": "failed",
            "returncode": 1,
            "started": started,
            "ended": ended,
            "seconds": elapsed,
            "output": f"step raised {type(exc).__name__}: {exc}\n",
            "checks": {},
        }
    ended = utc_now()
    elapsed = round(time.monotonic() - t0, 2)
    checks = check_builder(rc, output) if check_builder else {}
    ok = rc == 0 and bool(output.strip()) and not judge.SKIPPED_RE.search(output)
    return {
        "name": name,
        "result": "passed" if ok else "failed",
        "returncode": rc,
        "started": started,
        "ended": ended,
        "seconds": elapsed,
        "output": output,
        "checks": checks,
    }


def snapshot_guest_state(vm: DisposableVM, tag: str) -> tuple[int, str]:
    """Capture complete $HOME, system install dirs, $XDG_RUNTIME_DIR, and user systemd units."""
    script = f"""
set -eu
tag={shlex.quote(tag)}
find "$HOME" -mindepth 1 \\( -path "$HOME/stage-new" -o -path "$HOME/stage-old" -o -path "$HOME/demo-repo" -o -path "$HOME/upgrade-repo" -o -path "$HOME/.bash_history" \\) -prune -o -print | LC_ALL=C sort > "/var/tmp/first-try-${{tag}}.home"
sudo sh -c 'for d in /etc/apparmor.d /usr/lib /usr/local /opt; do [ -d "$d" ] && find "$d" -maxdepth 3 -print; done | LC_ALL=C sort' > "/var/tmp/first-try-${{tag}}.sys"
rt_dir="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
if [ -d "$rt_dir" ]; then
    ls -A "$rt_dir" | LC_ALL=C sort > "/var/tmp/first-try-${{tag}}.run"
else
    : > "/var/tmp/first-try-${{tag}}.run"
fi
systemctl --user list-units --all --plain --no-legend | awk '{{print $1}}' | LC_ALL=C sort > "/var/tmp/first-try-${{tag}}.units"
printf 'Snapshot %s captured.\n' "$tag"
"""
    return vm.run_ssh("tester", script, timeout=120.0)


def step_desktop_packages(vm: DisposableVM) -> tuple[int, str]:
    install_script = """
set -eu
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null 2>&1 || true
apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 update -q
apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 install --install-recommends -qy task-gnome-desktop
systemctl stop gdm3.service || true
sed -i '/^\\[daemon\\]$/a AutomaticLoginEnable=true\\nAutomaticLogin=tester' /etc/gdm3/daemon.conf
grep -Fx 'AutomaticLogin=tester' /etc/gdm3/daemon.conf
systemctl set-default graphical.target
sync
echo "Installed task-gnome-desktop and configured GDM automatic login."
"""
    rc, out1 = vm.run_ssh("root", install_script, timeout=1200.0)
    if rc != 0:
        return rc, out1

    rc_boot, old_boot = vm.run_ssh("root", "cat /proc/sys/kernel/random/boot_id", timeout=30.0)
    if rc_boot != 0 or not old_boot.strip():
        return 1, out1 + "\nCould not read boot_id before reboot.\n"
    old_boot_id = old_boot.strip()

    # Reboot so the machine enters graphical.target cleanly via GDM.
    vm.run_ssh("root", "nohup sh -c 'sleep 1; systemctl reboot' >/dev/null 2>&1 &", timeout=30.0)
    deadline = time.monotonic() + 240.0
    rebooted = False
    while time.monotonic() < deadline:
        check_cancelled()
        time.sleep(2.0)
        rc_new, new_boot = vm.run_ssh("root", "cat /proc/sys/kernel/random/boot_id", timeout=15.0)
        if rc_new == 0 and new_boot.strip() and new_boot.strip() != old_boot_id:
            rebooted = True
            break
    if not rebooted:
        return 1, out1 + "\nTimed out waiting for a new boot_id after systemctl reboot.\n"
    vm.wait_ssh("tester", timeout=120.0)

    wait_script = """
set -eu
end=$(( $(date +%s) + 150 ))
while true; do
    session=$(loginctl show-user tester -p Display --value 2>/dev/null || true)
    if [ -n "$session" ]; then
        stype=$(loginctl show-session "$session" -p Type --value 2>/dev/null || true)
        active=$(loginctl show-session "$session" -p Active --value 2>/dev/null || true)
        case "$stype" in
            wayland|x11)
                if [ "$active" = "yes" ] && pgrep -u tester -x gnome-shell >/dev/null 2>&1 && systemctl --user is-active --quiet graphical-session.target; then
                    loginctl show-session "$session" -p Type -p State -p Desktop -p Service
                    printf 'FIRST_TRY_PROOF display_active=1\n'
                    printf 'FIRST_TRY_PROOF graphical_target=1\n'
                    exit 0
                fi
                ;;
        esac
    fi
    if [ "$(date +%s)" -ge "$end" ]; then
        loginctl list-sessions || true
        sudo journalctl -b -u gdm3 -n 30 --no-pager || true
        echo "Timed out waiting for GNOME graphical session." >&2
        exit 1
    fi
    sleep 1
done
"""
    rc2, out2 = vm.run_ssh("tester", wait_script, timeout=200.0)
    return rc2, out1 + "\n--- after reboot ---\n" + out2


def step_system_packages(vm: DisposableVM, system: str) -> tuple[int, str]:
    if system in ("ubuntu-24.04", "ubuntu-26.04"):
        script = """
set -eu
cloud-init status --wait >/dev/null 2>&1 || true
sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 update -q
sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 install -qy bubblewrap git curl ca-certificates apparmor
command -v bwrap git curl >/dev/null
test -x /usr/sbin/apparmor_parser
installed=$(dpkg-query -W -f='${Package}=${Version}\n' bubblewrap git curl ca-certificates apparmor | tr '\n' ',' | sed 's/,$//')
printf 'Installed packages: %s\n' "$installed"
printf 'FIRST_TRY_PROOF packages=%s\n' "$installed"
"""
        return vm.run_ssh("tester", script, timeout=600.0)

    if system in ("debian-13", "debian-13-desktop"):
        script = """
set -eu
cloud-init status --wait >/dev/null 2>&1 || true
sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 update -q
sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 install -qy bubblewrap git curl ca-certificates dbus-user-session
command -v bwrap git curl >/dev/null
installed=$(dpkg-query -W -f='${Package}=${Version}\n' bubblewrap git curl ca-certificates dbus-user-session | tr '\n' ',' | sed 's/,$//')
printf 'Installed packages: %s\n' "$installed"
printf 'FIRST_TRY_PROOF packages=%s\n' "$installed"
"""
        rc, out = vm.run_ssh("tester", script, timeout=600.0)
        if rc != 0:
            return rc, out
        if system == "debian-13":
            # docs/install.md: after installing dbus-user-session, end all sessions, wait ~10s, and sign in again.
            reset_script = """
set -eu
uid=$(id -u tester)
loginctl terminate-user tester || true
end=$(( $(date +%s) + 30 ))
while systemctl is-active --quiet "user@${uid}.service"; do
    [ "$(date +%s)" -lt "$end" ] || break
    sleep 1
done
sleep 2
echo "Restarted user session after installing dbus-user-session."
"""
            rc2, out2 = vm.run_ssh("root", reset_script, timeout=60.0)
            if rc2 != 0:
                return rc2, out + "\n" + out2
            rc3, out3 = vm.run_ssh("tester", 'set -eu; test -S "$XDG_RUNTIME_DIR/bus"; echo "User D-Bus socket active."', timeout=60.0)
            return rc3, out + "\n" + out2 + "\n" + out3
        return rc, out

    if system == "arch":
        # Matches docs/install.md (`sudo pacman -Syu --needed bubblewrap git curl ca-certificates`).
        script = """
set -eu
cloud-init status --wait >/dev/null 2>&1 || true
end=$(( $(date +%s) + 180 ))
while true; do
    state=$(systemctl show -p ActiveState --value pacman-init.service 2>/dev/null || echo inactive)
    [ "$state" != "activating" ] || [ "$(date +%s)" -ge "$end" ] && break
    sleep 1
done
sudo pacman -Syu --needed --noconfirm bubblewrap git curl ca-certificates
command -v bwrap git curl >/dev/null
installed=$(pacman -Q bubblewrap git curl ca-certificates | awk '{printf "%s=%s,", $1, $2}' | sed 's/,$//')
printf 'Installed packages: %s\n' "$installed"
printf 'FIRST_TRY_PROOF packages=%s\n' "$installed"
"""
        return vm.run_ssh("tester", script, timeout=600.0)

    raise FirstTryError(f"unsupported system {system!r}")


def step_install(
    vm: DisposableVM,
    candidate: ReleaseBundle,
    *,
    commit: str,
    source_digest: str | None,
) -> tuple[int, str]:
    expected_tag = f"(source {source_digest[:12]})" if source_digest else f"({commit[:12]})"
    fallback_tag = f"({commit[:12]})"
    script = f"""
set -eu
cd "$HOME/stage-new"
sha256sum -c install.sh.sha256
printf 'FIRST_TRY_PROOF install_script_sha256_verified=1\n'
sha256sum -c {shlex.quote(judge.ARCHIVE_NAME)}.sha256
printf 'FIRST_TRY_PROOF archive_sha256_verified=1\n'
sh install.sh {shlex.quote(judge.ARCHIVE_NAME)}
export PATH="$HOME/.local/bin:$PATH"
ver=$(sandyard --version | head -n 1)
printf 'Installed version: %s\n' "$ver"
printf 'FIRST_TRY_PROOF installed_version=%s\n' "$ver"
case "$ver" in
    *"commit unknown"*|*", changed"*)
        echo "Refused version string: $ver" >&2
        exit 1
        ;;
    *{shlex.quote(expected_tag)}|*{shlex.quote(fallback_tag)})
        printf 'FIRST_TRY_PROOF version_commit_verified=1\n'
        ;;
    *)
        echo "Version does not name expected commit/source {expected_tag}: $ver" >&2
        exit 1
        ;;
esac
s_sha=$(sha256sum "$HOME/.local/lib/sandyard/current/sandyard" | awk '{{print $1}}')
w_sha=$(sha256sum "$HOME/.local/lib/sandyard/current/sandyard-wall" | awk '{{print $1}}')
printf 'FIRST_TRY_PROOF installed_sandyard_sha256=%s\n' "$s_sha"
printf 'FIRST_TRY_PROOF installed_wall_sha256=%s\n' "$w_sha"
test "$s_sha" = {shlex.quote(candidate.sandyard_sha256)}
test "$w_sha" = {shlex.quote(candidate.sandyard_wall_sha256)}
"""
    return vm.run_ssh("tester", script, timeout=300.0)


def step_setup_and_check(vm: DisposableVM, needs_setup: bool) -> tuple[int, str]:
    if needs_setup:
        script = """
set -eu
export PATH="$HOME/.local/bin:$PATH"
sandyard setup
printf 'FIRST_TRY_PROOF setup_ran=1\n'
restrict=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)
printf 'kernel.apparmor_restrict_unprivileged_userns=%s\n' "$restrict"
test "$restrict" = "1"
printf 'FIRST_TRY_PROOF userns_restricted=1\n'
sandyard check
printf 'FIRST_TRY_PROOF check_passed=1\n'
"""
    else:
        script = """
set -eu
export PATH="$HOME/.local/bin:$PATH"
sandyard setup
test ! -e /usr/lib/sandyard
test ! -e /etc/apparmor.d/sandyard
printf 'FIRST_TRY_PROOF setup_skipped_cleanly=1\n'
sandyard check
printf 'FIRST_TRY_PROOF check_passed=1\n'
"""
    return vm.run_ssh("tester", script, timeout=180.0)


def step_first_yard(vm: DisposableVM) -> tuple[int, str]:
    # Run inside a real terminal (ssh -tt) so terminal-mode regressions fail immediately.
    script = """
set -eu
export PATH="$HOME/.local/bin:$PATH"
test -t 0
printf 'FIRST_TRY_PROOF terminal_attached=1\n'
rm -rf "$HOME/demo-repo"
mkdir -p "$HOME/demo-repo"
cd "$HOME/demo-repo"
git init -q -b main
git config user.name "Demo User"
git config user.email "demo@example.invalid"
printf 'before\n' > hello.txt
git add hello.txt
git commit -qm "Initial commit"
sandyard run --dry-run -- /usr/bin/true
sandyard run --yard first -- /bin/sh -ec 'printf "after\n" > hello.txt && git add hello.txt && git -c user.name="Yard User" -c user.email="yard@example.invalid" commit -qm "Update hello"'
ls_out=$(sandyard ls)
printf '%s\n' "$ls_out"
printf '%s\n' "$ls_out" | grep -q 'first'
printf 'FIRST_TRY_PROOF yard_created=1\n'
test "$(cat "$HOME/demo-repo/hello.txt")" = "before"
printf 'FIRST_TRY_PROOF host_repo_unchanged=1\n'
"""
    return vm.run_ssh("tester", script, timeout=240.0, tty=True)


def step_diff_and_land(vm: DisposableVM) -> tuple[int, str]:
    # Run both diff and land attached directly to a real terminal (ssh -tt).
    script = """
set -eu
export PATH="$HOME/.local/bin:$PATH"
test -t 0
printf 'FIRST_TRY_PROOF terminal_attached=1\n'
cd "$HOME/demo-repo"
sandyard diff --yard first
sandyard land --yard first
test "$(cat hello.txt)" = "after"
test "$(git log -1 --format=%s)" = "Update hello"
test -z "$(git status --porcelain)"
printf 'FIRST_TRY_PROOF host_repo_updated=1\n'
"""
    return vm.run_ssh("tester", script, timeout=240.0, tty=True)


def step_update_and_back(
    vm: DisposableVM,
    *,
    needs_setup: bool,
    previous_version: str,
    candidate_version: str,
) -> tuple[int, str]:
    setup_cmd = "sandyard setup" if needs_setup else "true"
    script = f"""
set -eu
export PATH="$HOME/.local/bin:$PATH"

# Remove everything from steps 1-4 so the previous public release creates its own store from scratch.
cd "$HOME/demo-repo"
sandyard delete --yard first
sh "$HOME/stage-new/install.sh" --remove --yes
rm -rf "$HOME/.config/sandyard" "$HOME/.local/state/sandyard" "$HOME/.local/share/sandyard"
test ! -e "$HOME/.local/bin/sandyard"
test ! -e "$HOME/.local/lib/sandyard"
test ! -e "$HOME/.config/sandyard"
test ! -e "$HOME/.local/state/sandyard"
test ! -e "$HOME/.local/share/sandyard"
printf 'FIRST_TRY_PROOF clean_before_old=1\n'

# Install the previous public release first and create settings + a yard using only it.
cd "$HOME/stage-old"
sha256sum -c install.sh.sha256
sha256sum -c {shlex.quote(judge.ARCHIVE_NAME)}.sha256
sh install.sh {shlex.quote(judge.ARCHIVE_NAME)}
{setup_cmd}
old_ver=$(sandyard --version | head -n 1)
printf 'Previous version installed: %s\n' "$old_ver"
printf '%s\n' "$old_ver" | grep -q {shlex.quote(previous_version)}

mkdir -p "$HOME/.config/sandyard"
printf '# first-try setting\n' > "$HOME/.config/sandyard/config.toml"

rm -rf "$HOME/upgrade-repo"
mkdir -p "$HOME/upgrade-repo"
cd "$HOME/upgrade-repo"
git init -q -b main
git config user.name "Demo User"
git config user.email "demo@example.invalid"
printf 'v1\n' > note.txt
git add note.txt
git commit -qm "Base note"
sandyard run --yard kept -- /bin/sh -ec 'printf "from-old-release\n" > note.txt && git add note.txt && git -c user.name="Yard User" -c user.email="yard@example.invalid" commit -qm "Old release work"'
printf 'FIRST_TRY_PROOF old_version_ran=1\n'

# Update to the candidate archive while keeping the old-release store and yard intact.
cd "$HOME/stage-new"
sha256sum -c {shlex.quote(judge.ARCHIVE_NAME)}.sha256
sh install.sh {shlex.quote(judge.ARCHIVE_NAME)}
{setup_cmd}
new_ver=$(sandyard --version | head -n 1)
printf 'Updated version: %s\n' "$new_ver"
test "$new_ver" = {shlex.quote(candidate_version)}
printf 'FIRST_TRY_PROOF updated_to_new=1\n'

# Verify the kept yard still opens and holds its work after the update.
cd "$HOME/upgrade-repo"
kept_out=$(sandyard run --yard kept -- /bin/sh -ec 'cat note.txt')
printf 'Kept yard note.txt after update: %s\n' "$kept_out"
test "$kept_out" = "from-old-release"
printf 'FIRST_TRY_PROOF kept_yard_opened=1\n'

# Way back as docs/going-back.md describes: checkpoint, unwanted change, undo.
cp_out=$(sandyard checkpoint --yard kept)
printf '%s\n' "$cp_out"
printf '%s\n' "$cp_out" | grep -q 'Saved checkpoint'
printf 'FIRST_TRY_PROOF checkpoint_saved=1\n'
sandyard run --yard kept -- /bin/sh -ec 'printf "unwanted\n" > note.txt && printf "extra\n" > unwanted.txt'
sandyard undo --yard kept
sandyard run --yard kept -- /bin/sh -ec 'test "$(cat note.txt)" = "from-old-release" && test ! -e unwanted.txt'
printf 'FIRST_TRY_PROOF undo_restored=1\n'

# Way back to the previous public release: reinstall previous version and verify the kept yard still opens.
cd "$HOME/stage-old"
sh install.sh {shlex.quote(judge.ARCHIVE_NAME)}
{setup_cmd}
back_ver=$(sandyard --version | head -n 1)
printf 'Downgraded version: %s\n' "$back_ver"
printf '%s\n' "$back_ver" | grep -q {shlex.quote(previous_version)}
cd "$HOME/upgrade-repo"
back_out=$(sandyard run --yard kept -- /bin/sh -ec 'cat note.txt')
printf 'Kept yard note.txt after going back: %s\n' "$back_out"
test "$back_out" = "from-old-release"
printf 'FIRST_TRY_PROOF downgrade_opened_kept_yard=1\n'

# Restore the candidate archive (keeping yard 'kept', settings, and logs for step 6).
cd "$HOME/stage-new"
sh install.sh {shlex.quote(judge.ARCHIVE_NAME)}
{setup_cmd}
test "$(sandyard --version | head -n 1)" = {shlex.quote(candidate_version)}
"""
    return vm.run_ssh("tester", script, timeout=420.0)


def step_remove(vm: DisposableVM, *, needs_setup: bool, is_desktop: bool) -> tuple[int, str]:
    script = f"""
set -eu
export PATH="$HOME/.local/bin:$PATH"

# Exercise delete on a throwaway yard while keeping yard 'kept', settings, and logs across --remove.
cd "$HOME/upgrade-repo"
sandyard run --yard temp-del -- /usr/bin/true
sandyard delete --yard temp-del

sh "$HOME/stage-new/install.sh" --remove --yes

test ! -e "$HOME/.local/bin/sandyard"
test ! -L "$HOME/.local/bin/sandyard"
printf 'FIRST_TRY_PROOF binary_gone=1\n'
test ! -e "$HOME/.local/lib/sandyard"
test ! -L "$HOME/.local/lib/sandyard"
printf 'FIRST_TRY_PROOF lib_dir_gone=1\n'
test ! -e /usr/lib/sandyard
test ! -L /usr/lib/sandyard
test ! -e /etc/apparmor.d/sandyard
test ! -L /etc/apparmor.d/sandyard
printf 'FIRST_TRY_PROOF setup_files_gone=1\n'

# docs/install.md promises --remove keeps settings, logs, and yards.
test -f "$HOME/.config/sandyard/config.toml"
grep -Fx '# first-try setting' "$HOME/.config/sandyard/config.toml" >/dev/null
printf 'FIRST_TRY_PROOF settings_kept_after_remove=1\n'
test -d "$HOME/.local/state/sandyard/logs"
test -n "$(ls -A "$HOME/.local/state/sandyard/logs")"
printf 'FIRST_TRY_PROOF logs_kept_after_remove=1\n'
test -d "$HOME/.local/share/sandyard/yards/kept"
grep -rFxq --include=note.txt from-old-release "$HOME/.local/share/sandyard/yards/kept"
printf 'FIRST_TRY_PROOF yards_kept_after_remove=1\n'

# Full after-removal snapshots compared against pre-install snapshots.
find "$HOME" -mindepth 1 \\( -path "$HOME/stage-new" -o -path "$HOME/stage-old" -o -path "$HOME/demo-repo" -o -path "$HOME/upgrade-repo" -o -path "$HOME/.bash_history" \\) -prune -o -print | LC_ALL=C sort > /var/tmp/first-try-after.home
sudo sh -c 'for d in /etc/apparmor.d /usr/lib /usr/local /opt; do [ -d "$d" ] && find "$d" -maxdepth 3 -print; done | LC_ALL=C sort' > /var/tmp/first-try-after.sys
rt_dir="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
if [ -d "$rt_dir" ]; then
    ls -A "$rt_dir" | LC_ALL=C sort > /var/tmp/first-try-after.run
else
    : > /var/tmp/first-try-after.run
fi
systemctl --user list-units --all --plain --no-legend | awk '{{print $1}}' | LC_ALL=C sort > /var/tmp/first-try-after.units

unexpected=""
add_unexpected() {{
    if [ -z "$unexpected" ]; then unexpected="$1"; else unexpected="$unexpected,$1"; fi
}}

# 1. Check all new files under $HOME.
while IFS= read -r p; do
    [ -n "$p" ] || continue
    case "$p" in
        "$HOME/.config"|"$HOME/.config/sandyard"|"$HOME/.config/sandyard/"*|\
        "$HOME/.local"|"$HOME/.local/bin"|"$HOME/.local/lib"|"$HOME/.local/state"|"$HOME/.local/share"|\
        "$HOME/.local/state/sandyard"|"$HOME/.local/state/sandyard/"*|\
        "$HOME/.local/share/sandyard"|"$HOME/.local/share/sandyard/"*)
            ;;
        *)
            if [ {1 if is_desktop else 0} -eq 1 ]; then
                case "$p" in
                    *sandyard*|"$HOME/.config/systemd"*)
                        add_unexpected "$p"
                        ;;
                    "$HOME/.cache"|"$HOME/.cache/mesa"*|"$HOME/.cache/fontconfig"*|"$HOME/.cache/tracker"*|"$HOME/.cache/gnome-shell"*|"$HOME/.cache/gstreamer"*|"$HOME/.cache/thumbnails"*|\
                    "$HOME/.config/dconf"*|"$HOME/.config/pulse"*|"$HOME/.config/gtk-"*|\
                    "$HOME/.local/share/gvfs-metadata"*|"$HOME/.local/share/tracker"*|"$HOME/.local/share/gnome-shell"*|"$HOME/.local/share/recently-used.xbel"*|"$HOME/.local/share/keyrings"*|"$HOME/.local/share/flatpak"*)
                        ;;
                    *)
                        add_unexpected "$p"
                        ;;
                esac
            else
                add_unexpected "$p"
            fi
            ;;
    esac
done < <(comm -13 /var/tmp/first-try-before.home /var/tmp/first-try-after.home)

# 2. Check all new files under system paths.
while IFS= read -r p; do
    [ -n "$p" ] || continue
    case "$p" in
        /etc/apparmor.d/.sandyard.old-*|/usr/lib/.sandyard.old-*|/usr/lib/.sandyard.old-*/*)
            if [ {1 if needs_setup else 0} -eq 1 ]; then
                printf 'Documented Ubuntu update backup: %s\n' "$p"
            else
                add_unexpected "$p"
            fi
            ;;
        *)
            add_unexpected "$p"
            ;;
    esac
done < <(comm -13 /var/tmp/first-try-before.sys /var/tmp/first-try-after.sys)

# 3. Check all new entries in /run/user/UID ($XDG_RUNTIME_DIR).
# docs/install.md allows until logout: empty sandyard/, regular 0600 sandyard-orders,
# and empty sandyard-offline-1.lock / sandyard-offline-2.lock.
while IFS= read -r name; do
    [ -n "$name" ] || continue
    full="$rt_dir/$name"
    case "$name" in
        sandyard)
            if [ ! -d "$full" ] || [ -L "$full" ]; then
                add_unexpected "$full"
            else
                rt_entries=$(find "$full" -mindepth 1)
                if [ -n "$rt_entries" ]; then
                    add_unexpected "$full(non-empty)"
                fi
            fi
            ;;
        sandyard-orders)
            if [ ! -f "$full" ] || [ -L "$full" ]; then
                add_unexpected "$full"
            else
                mode=$(stat -c '%a' "$full")
                if [ "$mode" != "600" ]; then
                    add_unexpected "$full(mode=$mode)"
                fi
            fi
            ;;
        sandyard-offline-1.lock|sandyard-offline-2.lock)
            if [ ! -f "$full" ] || [ -L "$full" ] || [ -s "$full" ]; then
                add_unexpected "$full"
            fi
            ;;
        dbus-1)
            # Created lazily by dbus-daemon on Ubuntu/Debian server sessions on first user D-Bus call.
            if [ ! -d "$full" ] || [ -L "$full" ]; then
                add_unexpected "$full"
            fi
            ;;
        *)
            if [ {1 if is_desktop else 0} -eq 1 ]; then
                case "$name" in
                    *sandyard*) add_unexpected "$full" ;;
                    *) ;;
                esac
            else
                add_unexpected "$full"
            fi
            ;;
    esac
done < <(comm -13 /var/tmp/first-try-before.run /var/tmp/first-try-after.run)

# 4. Strict systemctl and pgrep checks (fail if either command cannot run).
unit_lines=$(systemctl --user list-units --all --plain --no-legend 'sandyard-*')
printf 'FIRST_TRY_PROOF systemctl_checked=1\n'
units=$(printf '%s\n' "$unit_lines" | awk 'NF {{print $1}}' | tr '\n' ',' | sed 's/,$//')

# Also flag any newly added user unit (e.g. a leftover unit dropped in ~/.config/systemd/user).
new_units=$(comm -13 /var/tmp/first-try-before.units /var/tmp/first-try-after.units | grep -i sandyard || true)
if [ -n "$new_units" ]; then
    for u in $new_units; do add_unexpected "unit:$u"; done
fi

pgrep_rc=0
proc_lines=$(pgrep -u "$(id -u)" -x 'sandyard|sandyard-wall|nono|bwrap') || pgrep_rc=$?
if [ "$pgrep_rc" -ne 0 ] && [ "$pgrep_rc" -ne 1 ]; then
    echo "pgrep failed with exit code $pgrep_rc" >&2
    exit 1
fi
printf 'FIRST_TRY_PROOF pgrep_checked=1\n'
procs=$(printf '%s\n' "$proc_lines" | awk 'NF {{print $1}}' | tr '\n' ',' | sed 's/,$//')

printf 'FIRST_TRY_PROOF unexpected_leftovers=%s\n' "$unexpected"
printf 'FIRST_TRY_PROOF leftover_units=%s\n' "$units"
printf 'FIRST_TRY_PROOF leftover_processes=%s\n' "$procs"

test -z "$unexpected"
test -z "$units"
test -z "$procs"

# Finish the documented Remove everything cleanup.
rm -rf "$HOME/.config/sandyard" "$HOME/.local/state/sandyard" "$HOME/.local/share/sandyard"
test ! -e "$HOME/.config/sandyard"
test ! -e "$HOME/.local/state/sandyard"
test ! -e "$HOME/.local/share/sandyard"
printf 'FIRST_TRY_PROOF remove_everything_clean=1\n'
"""
    # Note: process substitution `< <(...)` needs bash (all 5 images have /bin/bash as tester's shell).
    return vm.run_ssh("tester", f"bash -eu -o pipefail -c {shlex.quote(script)}", timeout=180.0)


def split_csv(raw: str) -> list[str]:
    return [part for part in raw.split(",") if part]


def run_one_system(
    *,
    system: str,
    commit: str,
    first_try_commit: str,
    source_digest: str | None,
    candidate: ReleaseBundle,
    previous: ReleaseBundle,
    image: ImageInfo,
    out_dir: Path,
    work_dir: Path,
    slot_dir: Path | None,
    memory_gib: int,
    mem_reserve_gib: int,
    cpus: int,
    reserve_gib: int,
    use_bwrap: bool,
    use_scope: bool,
    use_landlock: bool,
) -> dict:
    check_cancelled()
    spec = judge.SYSTEM_SPECS[system]
    steps: list[dict] = []
    os_id = ""
    os_version_id = ""
    kernel = ""
    arch = ""
    installed_version = ""
    disk_gib = 32 if spec.is_desktop else 24

    say(f"{system}: acquiring slot and starting official image {image.name}")
    queue_start = time.monotonic()
    with acquire_slot(slot_dir, reserve_gib, memory_gib, mem_reserve_gib, work_dir):
        queue_wait = round(time.monotonic() - queue_start, 2)
        started = utc_now()
        t0 = time.monotonic()
        with DisposableVM(
            system=system,
            image=image,
            work_dir=work_dir,
            memory_gib=memory_gib,
            cpus=cpus,
            disk_gib=disk_gib,
            reserve_gib=reserve_gib,
            use_bwrap=use_bwrap,
            use_scope=use_scope,
            use_landlock=use_landlock,
        ) as vm:
            boot_wait = 600.0 if system == "arch" else 240.0
            vm.wait_ssh("root", timeout=boot_wait)
            vm.wait_ssh("tester", timeout=120.0)

            rc_id, id_out = vm.run_ssh(
                "tester",
                """
set -eu
. /etc/os-release
printf 'FIRST_TRY_PROOF os_id=%s\n' "${ID:-}"
printf 'FIRST_TRY_PROOF os_version_id=%s\n' "${VERSION_ID:-}"
printf 'FIRST_TRY_PROOF kernel=%s\n' "$(uname -r)"
printf 'FIRST_TRY_PROOF arch=%s\n' "$(uname -m)"
""",
                timeout=60.0,
            )
            if rc_id != 0:
                raise FirstTryError(f"{system}: failed reading OS facts: {id_out}")
            facts = parse_proofs(id_out)
            os_id = facts.get("os_id", "")
            os_version_id = facts.get("os_version_id", "")
            kernel = facts.get("kernel", "")
            arch = facts.get("arch", "")
            say(f"{system}: booted ({os_id} {os_version_id}, kernel {kernel}, {arch})")

            new_files: dict[str, Path | bytes] = {
                judge.ARCHIVE_NAME: candidate.archive,
                f"{judge.ARCHIVE_NAME}.sha256": f"{candidate.archive_sha256}  {judge.ARCHIVE_NAME}\n".encode("utf-8"),
                "install.sh": candidate.install_script,
                "install.sh.sha256": f"{candidate.install_script_sha256}  install.sh\n".encode("utf-8"),
            }
            old_files: dict[str, Path | bytes] = {
                judge.ARCHIVE_NAME: previous.archive,
                f"{judge.ARCHIVE_NAME}.sha256": f"{previous.archive_sha256}  {judge.ARCHIVE_NAME}\n".encode("utf-8"),
                "install.sh": previous.install_script,
                "install.sh.sha256": f"{previous.install_script_sha256}  install.sh\n".encode("utf-8"),
            }

            vm.upload_files("tester", "stage-new", new_files)
            vm.upload_files("tester", "stage-old", old_files)

            stop = False

            if spec.is_desktop:
                say(f"{system}: step desktop_packages")
                st = run_step(
                    "desktop_packages",
                    lambda: step_desktop_packages(vm),
                    check_builder=lambda _rc, out: {
                        "display_active": parse_proofs(out).get("display_active") == "1",
                        "graphical_target": parse_proofs(out).get("graphical_target") == "1",
                    },
                )
                steps.append(st)
                if st["result"] != "passed":
                    stop = True

            if not stop:
                say(f"{system}: step system_packages")
                st = run_step(
                    "system_packages",
                    lambda: step_system_packages(vm, system),
                    check_builder=lambda _rc, out: {
                        "packages_installed": split_csv(parse_proofs(out).get("packages", "")),
                    },
                )
                steps.append(st)
                if st["result"] != "passed":
                    stop = True

            # Capture the clean pre-install filesystem/runtime/unit baseline after system packages are in place.
            if not stop:
                rc_snap, snap_out = snapshot_guest_state(vm, "before")
                if rc_snap != 0:
                    raise FirstTryError(f"{system}: failed capturing pre-install baseline snapshot: {snap_out}")

            if not stop:
                say(f"{system}: step install")
                st = run_step(
                    "install",
                    lambda: step_install(vm, candidate, commit=commit, source_digest=source_digest),
                    check_builder=lambda _rc, out: {
                        "install_script_sha256_verified": parse_proofs(out).get("install_script_sha256_verified") == "1",
                        "archive_sha256_verified": parse_proofs(out).get("archive_sha256_verified") == "1",
                        "version_commit_verified": parse_proofs(out).get("version_commit_verified") == "1",
                        "installed_sandyard_sha256": parse_proofs(out).get("installed_sandyard_sha256", ""),
                        "installed_wall_sha256": parse_proofs(out).get("installed_wall_sha256", ""),
                    },
                )
                installed_version = parse_proofs(st["output"]).get("installed_version", "")
                steps.append(st)
                if st["result"] != "passed":
                    stop = True

            if not stop:
                say(f"{system}: step setup_and_check")
                if spec.needs_setup:
                    cb = lambda _rc, out: {
                        "setup_ran": parse_proofs(out).get("setup_ran") == "1",
                        "userns_restricted": parse_proofs(out).get("userns_restricted") == "1",
                        "check_passed": parse_proofs(out).get("check_passed") == "1",
                    }
                else:
                    cb = lambda _rc, out: {
                        "setup_skipped_cleanly": parse_proofs(out).get("setup_skipped_cleanly") == "1",
                        "check_passed": parse_proofs(out).get("check_passed") == "1",
                    }
                st = run_step("setup_and_check", lambda: step_setup_and_check(vm, spec.needs_setup), check_builder=cb)
                steps.append(st)
                if st["result"] != "passed":
                    stop = True

            if not stop:
                say(f"{system}: step first_yard")
                st = run_step(
                    "first_yard",
                    lambda: step_first_yard(vm),
                    check_builder=lambda _rc, out: {
                        "terminal_attached": parse_proofs(out).get("terminal_attached") == "1",
                        "yard_created": parse_proofs(out).get("yard_created") == "1",
                        "host_repo_unchanged": parse_proofs(out).get("host_repo_unchanged") == "1",
                    },
                )
                steps.append(st)
                if st["result"] != "passed":
                    stop = True

            if not stop:
                say(f"{system}: step diff_and_land")
                st = run_step(
                    "diff_and_land",
                    lambda: step_diff_and_land(vm),
                    check_builder=lambda _rc, out: {
                        "terminal_attached": parse_proofs(out).get("terminal_attached") == "1",
                        "diff_showed_change": "hello.txt" in out and "after" in out,
                        "host_repo_updated": parse_proofs(out).get("host_repo_updated") == "1",
                    },
                )
                steps.append(st)
                if st["result"] != "passed":
                    stop = True

            if not stop:
                say(f"{system}: step update_and_back")
                st = run_step(
                    "update_and_back",
                    lambda: step_update_and_back(
                        vm,
                        needs_setup=spec.needs_setup,
                        previous_version=previous.version,
                        candidate_version=installed_version,
                    ),
                    check_builder=lambda _rc, out: {
                        "clean_before_old": parse_proofs(out).get("clean_before_old") == "1",
                        "old_version_ran": parse_proofs(out).get("old_version_ran") == "1",
                        "updated_to_new": parse_proofs(out).get("updated_to_new") == "1",
                        "kept_yard_opened": parse_proofs(out).get("kept_yard_opened") == "1",
                        "checkpoint_saved": parse_proofs(out).get("checkpoint_saved") == "1",
                        "undo_restored": parse_proofs(out).get("undo_restored") == "1",
                        "downgrade_opened_kept_yard": parse_proofs(out).get("downgrade_opened_kept_yard") == "1",
                    },
                )
                steps.append(st)
                if st["result"] != "passed":
                    stop = True

            if not stop:
                say(f"{system}: step remove")
                st = run_step(
                    "remove",
                    lambda: step_remove(vm, needs_setup=spec.needs_setup, is_desktop=spec.is_desktop),
                    check_builder=lambda _rc, out: {
                        "binary_gone": parse_proofs(out).get("binary_gone") == "1",
                        "lib_dir_gone": parse_proofs(out).get("lib_dir_gone") == "1",
                        "setup_files_gone": parse_proofs(out).get("setup_files_gone") == "1",
                        "settings_kept_after_remove": parse_proofs(out).get("settings_kept_after_remove") == "1",
                        "logs_kept_after_remove": parse_proofs(out).get("logs_kept_after_remove") == "1",
                        "yards_kept_after_remove": parse_proofs(out).get("yards_kept_after_remove") == "1",
                        "systemctl_checked": parse_proofs(out).get("systemctl_checked") == "1",
                        "pgrep_checked": parse_proofs(out).get("pgrep_checked") == "1",
                        "remove_everything_clean": parse_proofs(out).get("remove_everything_clean") == "1",
                        "unexpected_leftovers": split_csv(parse_proofs(out).get("unexpected_leftovers", "")),
                        "leftover_units": split_csv(parse_proofs(out).get("leftover_units", "")),
                        "leftover_processes": split_csv(parse_proofs(out).get("leftover_processes", "")),
                    },
                )
                steps.append(st)

    ended = utc_now()
    elapsed = round(time.monotonic() - t0, 2)
    image_note = (
        "Started from the untouched official Debian 13 generic cloud image (debian-13-generic-amd64.qcow2) "
        "and installed task-gnome-desktop from Debian's own repositories inside the machine before Sandyard; "
        "this is not a separate maker desktop image."
        if spec.is_desktop
        else f"Untouched official {system} cloud image downloaded from {spec.official_host}."
    )
    record = {
        "format_version": judge.FORMAT_VERSION,
        "script": judge.SCRIPT_PATH,
        "system": system,
        "os_id": os_id,
        "os_version_id": os_version_id,
        "arch": arch,
        "kernel": kernel,
        "commit": commit,
        "first_try_commit": first_try_commit,
        "source_digest": source_digest or "",
        "archive_name": judge.ARCHIVE_NAME,
        "archive_sha256": candidate.archive_sha256,
        "sandyard_sha256": candidate.sandyard_sha256,
        "sandyard_wall_sha256": candidate.sandyard_wall_sha256,
        "install_script_sha256": candidate.install_script_sha256,
        "offline_tools_used": False,
        "installed_version": installed_version,
        "previous_version": previous.version,
        "previous_archive_sha256": previous.archive_sha256,
        "image": {
            "name": image.name,
            "url": image.url,
            "checksum_algorithm": image.checksum_algorithm,
            "checksum": image.checksum,
            "sha256": image.sha256,
            "verification": image.verification,
            "origin": spec.image_origin,
            "note": image_note,
        },
        "omarchy_note": OMARCHY_NOTE if spec.needs_omarchy_note else "",
        "started": started,
        "ended": ended,
        "seconds": elapsed,
        "queue_wait_seconds": queue_wait,
        "result": "passed" if len(steps) == len(spec.steps) and all(s["result"] == "passed" for s in steps) else "failed",
        "steps": steps,
    }
    _, rec_errors = judge.validate_record(
        record,
        source_name=f"{system}.json",
        expected_commit=commit,
        expected_archive_sha256=candidate.archive_sha256,
        expected_install_sha256=candidate.install_script_sha256,
        expected_previous_version=previous.version,
        expected_previous_sha256=previous.archive_sha256,
        expected_source_digest=source_digest,
    )
    if rec_errors:
        record["result"] = "failed"
        record["validation_errors"] = rec_errors

    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{system}.json"
    tmp_file = out_file.with_suffix(".json.new")
    tmp_file.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    tmp_file.replace(out_file)
    say(f"{system}: {record['result'].upper()} in {elapsed:.1f}s -> {out_file}")
    return record


def running_tool_digest() -> str:
    """Digest of the first_try.py and first_try_judge.py files that are running, not HEAD of --repo."""
    return judge.tool_digest_of({
        judge.SCRIPT_PATH: (HERE / "first_try.py").read_bytes(),
        judge.JUDGE_PATH: (HERE / "first_try_judge.py").read_bytes(),
    })


def resolve_commit(repo: Path, given: str | None) -> str:
    if given:
        if not judge.HEX40_RE.fullmatch(given):
            raise FirstTryError("--commit must be a 40-character lowercase hex SHA")
        return given
    try:
        out = evidence.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode("utf-8", errors="replace").strip()
    except evidence.Unknown as exc:
        raise FirstTryError(f"could not determine 40-char commit SHA from git: {exc}") from exc
    if not judge.HEX40_RE.fullmatch(out):
        raise FirstTryError(f"could not determine 40-char commit SHA from git: {out!r}")
    return out


def try_source_digest(repo: Path, commit: str) -> str | None:
    """Return 40-hex evidence.source_digest if the commit carries packaging/program-files.txt."""
    try:
        return evidence.source_digest(repo, commit)
    except evidence.Unknown:
        return None


def extract_release_url(install_script: Path) -> str:
    text = install_script.read_text(encoding="utf-8")
    matches = re.findall(r"(?m)^release=(\S+)$", text)
    if len(matches) != 1:
        raise FirstTryError(f"expected exactly one release= line in {install_script}, found {len(matches)}")
    url = matches[0].strip().strip("'\"")
    if not url.startswith("https://") or not url.endswith("/" + judge.ARCHIVE_NAME):
        raise FirstTryError(f"unexpected release URL in {install_script}: {url!r}")
    return url


def check_published_url(
    *,
    install_script: Path,
    work_dir: Path,
    expected_archive_sha256: str | None = None,
    expected_install_sha256: str | None = None,
) -> int:
    """Post-publish check: verify the release= URL inside install.sh serves the archive and sidecars."""
    url = extract_release_url(install_script)
    base_url = url.rsplit("/", 1)[0]
    work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work_dir, prefix="check-published-") as tmp:
        stage = Path(tmp)
        for name, cap, tmax in (
            (judge.ARCHIVE_NAME, MAX_ARCHIVE_BYTES, CURL_ARCHIVE_MAX_TIME),
            (f"{judge.ARCHIVE_NAME}.sha256", MAX_META_BYTES, CURL_SMALL_MAX_TIME),
            ("install.sh", MAX_META_BYTES, CURL_SMALL_MAX_TIME),
            ("install.sh.sha256", MAX_META_BYTES, CURL_SMALL_MAX_TIME),
        ):
            fetch_https(f"{base_url}/{name}", stage / name, max_bytes=cap, max_time=tmax)
        arch_sha = verify_sidecar(stage / judge.ARCHIVE_NAME)
        inst_sha = verify_sidecar(stage / "install.sh")
        judge.inspect_archive_bytes(stage / judge.ARCHIVE_NAME)
        if expected_archive_sha256 and arch_sha != expected_archive_sha256:
            raise FirstTryError(f"published archive SHA-256 {arch_sha} != expected {expected_archive_sha256}")
        if expected_install_sha256 and inst_sha != expected_install_sha256:
            raise FirstTryError(f"published install.sh SHA-256 {inst_sha} != expected {expected_install_sha256}")
        print(f"GREEN: published URL verified: {url}")
        print(f"  archive sha256:    {arch_sha}")
        print(f"  install.sh sha256: {inst_sha}")
    return 0


def check_host_tools(use_bwrap: bool) -> None:
    missing = [
        tool
        for tool in ("qemu-system-x86_64", "qemu-img", "ssh", "ssh-keygen", "curl", "gpg", "gpgv", "tar")
        if not shutil.which(tool)
    ]
    if use_bwrap and not shutil.which("bwrap"):
        missing.append("bwrap")
    if not any(shutil.which(tool) for tool in ("xorriso", "bsdtar", "genisoimage")):
        missing.append("xorriso|bsdtar|genisoimage")
    if missing:
        raise FirstTryError(f"missing required host tools: {', '.join(missing)}")
    if not Path("/dev/kvm").exists() or not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise FirstTryError("/dev/kvm is missing or not accessible; KVM is required")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="packaging/first_try.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--check-published", action="store_true", help="Post-publish check of the download URL inside install.sh.")
    parser.add_argument("--expected-archive-sha256", help="For --check-published: expected 64-hex archive SHA-256.")
    parser.add_argument("--expected-install-sha256", help="For --check-published: expected 64-hex install.sh SHA-256.")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Git repository checkout (default: repository holding this script).")
    parser.add_argument("--archive", type=Path, help="Candidate sandyard-x86_64-linux.tar.gz (with .sha256 beside it).")
    parser.add_argument(
        "--install-script",
        type=Path,
        default=None,
        help="Optional installer script path (defaults to packaging/install.sh read from --commit).",
    )
    parser.add_argument("--commit", help="40-char commit SHA of the candidate archive (defaults to git HEAD).")
    parser.add_argument(
        "--tool-commit",
        help="Optional 64-char digest of the running first_try.py and first_try_judge.py files.",
    )
    parser.add_argument("--previous-version", help="Required previous public release version (e.g. 0.5.0; no default).")
    parser.add_argument("--previous-sha256", help="Required 64-char SHA-256 of the previous public release archive.")
    parser.add_argument("--previous-dir", type=Path, help="Folder containing previous release archive, install.sh, and .sha256 sidecars.")
    parser.add_argument("--out", type=Path, help="Empty or non-existent output directory for per-system JSON files.")
    parser.add_argument("--work-dir", type=Path, help="Working directory on disk for image cache and overlays (never /tmp or /dev/shm).")
    parser.add_argument("--systems", nargs="+", choices=judge.REQUIRED_SYSTEMS, default=list(RUN_ORDER), help="Systems to run (default: all five).")
    parser.add_argument("--parallel", type=int, default=3, choices=(1, 2, 3), help="Maximum machines to run side by side (default: 3).")
    parser.add_argument("--memory-gib", type=int, default=4, help="Memory per VM in GiB (default: 4).")
    parser.add_argument("--mem-reserve-gib", type=int, default=4, help="Minimum extra free host memory in GiB required before starting a VM (default: 4).")
    parser.add_argument("--cpus", type=int, default=4, help="vCPUs per VM (default: 4).")
    parser.add_argument("--disk-reserve-gib", type=int, default=15, help="Minimum free GiB required under --work-dir (default: 15).")
    parser.add_argument("--slot-dir", type=Path, help="Optional shared slot directory holding queue.lock, slotN.lock, and places.")
    parser.add_argument("--no-bwrap", action="store_true", help="Run QEMU without Bubblewrap isolation.")
    parser.add_argument("--no-systemd-scope", action="store_true", help="Run QEMU without systemd-run --user --scope.")
    parser.add_argument("--no-landlock", action="store_true", help="Disable Landlock TCP port restriction around QEMU.")
    args = parser.parse_args(argv)

    if args.check_published:
        if args.expected_archive_sha256 and not judge.HEX64_RE.fullmatch(args.expected_archive_sha256):
            parser.error("--expected-archive-sha256 must be 64-character lowercase hex")
        if args.expected_install_sha256 and not judge.HEX64_RE.fullmatch(args.expected_install_sha256):
            parser.error("--expected-install-sha256 must be 64-character lowercase hex")
        return args

    missing = [
        flag
        for flag, val in (
            ("--archive", args.archive),
            ("--previous-version", args.previous_version),
            ("--previous-sha256", args.previous_sha256),
            ("--out", args.out),
            ("--work-dir", args.work_dir),
        )
        if not val
    ]
    if missing:
        parser.error(f"missing required option(s): {', '.join(missing)}")
    if not judge.SEMVER_RE.fullmatch(args.previous_version):
        parser.error("--previous-version must have the form X.Y.Z")
    if not judge.HEX64_RE.fullmatch(args.previous_sha256):
        parser.error("--previous-sha256 must be a 64-character lowercase hexadecimal SHA-256")
    return args


def sweep_own_vm_dirs(work_dir: Path) -> None:
    prefix = f"vm-{os.getpid()}-"
    if work_dir.is_dir():
        for entry in work_dir.iterdir():
            if entry.is_dir() and entry.name.startswith(prefix):
                shutil.rmtree(entry, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    STOP_EVENT.clear()
    with _SIGNAL_LOCK:
        _SIGNAL_NUM.clear()
    install_signal_handlers()

    args = parse_args(argv)
    repo = args.repo.resolve()

    if args.check_published:
        work_dir = (args.work_dir or (repo / "target" / "first-try-published")).resolve()
        for forbidden in (Path("/tmp"), Path("/dev/shm")):
            if work_dir == forbidden or forbidden in work_dir.parents:
                print(f"Refusing --work-dir inside {forbidden}; use a real disk folder.", file=sys.stderr)
                return 2
        try:
            if args.install_script is not None:
                script_path = args.install_script.resolve()
            else:
                commit = resolve_commit(repo, args.commit)
                work_dir.mkdir(parents=True, exist_ok=True)
                script_path = read_commit_install_script(repo, commit, work_dir)
            return check_published_url(
                install_script=script_path,
                work_dir=work_dir,
                expected_archive_sha256=args.expected_archive_sha256,
                expected_install_sha256=args.expected_install_sha256,
            )
        except CancelledError:
            return 128 + (_SIGNAL_NUM[0] if _SIGNAL_NUM else signal.SIGINT)
        except FirstTryError as exc:
            print(f"first-try: error: {exc}", file=sys.stderr)
            return 1

    work_dir = args.work_dir.resolve()
    out_dir = args.out.resolve()
    for forbidden in (Path("/tmp"), Path("/dev/shm")):
        if work_dir == forbidden or forbidden in work_dir.parents:
            print(f"Refusing --work-dir inside {forbidden}; use a real disk folder.", file=sys.stderr)
            return 2

    # Refuse an existing non-empty --out so stale JSONs can never produce a false GREEN.
    if out_dir.exists():
        if not out_dir.is_dir():
            print(f"first-try: error: --out exists and is not a directory: {out_dir}", file=sys.stderr)
            return 1
        if any(out_dir.iterdir()):
            print(
                f"first-try: error: --out directory is not empty ({out_dir}); pass an empty or new directory.",
                file=sys.stderr,
            )
            return 1

    use_bwrap = not args.no_bwrap
    use_scope = (not args.no_systemd_scope) and has_user_systemd_scope()
    use_landlock = not args.no_landlock
    if not args.no_systemd_scope and not use_scope:
        say("systemd-run --user --scope is unavailable on this host; running QEMU without a user scope")

    try:
        check_host_tools(use_bwrap)
        work_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        commit = resolve_commit(repo, args.commit)
        first_try_commit = running_tool_digest()
        if args.tool_commit and args.tool_commit != first_try_commit:
            raise FirstTryError(
                "--tool-commit must be the digest of the running first_try.py and first_try_judge.py files"
            )
        source_digest = try_source_digest(repo, commit)
        candidate = load_candidate_bundle(
            args.archive,
            args.install_script,
            repo=repo,
            commit=commit,
            work_dir=work_dir,
        )
        previous = load_previous_bundle(
            args.previous_dir,
            args.previous_version,
            args.previous_sha256,
            work_dir,
        )
    except CancelledError:
        sweep_own_vm_dirs(work_dir)
        return 128 + (_SIGNAL_NUM[0] if _SIGNAL_NUM else signal.SIGINT)
    except FirstTryError as exc:
        print(f"first-try: error: {exc}", file=sys.stderr)
        return 1

    ordered = [s for s in RUN_ORDER if s in args.systems]
    image_cache = work_dir / "images"
    distinct_image_systems: list[str] = []
    for s in ordered:
        key = "debian-13" if s == "debian-13-desktop" else s
        if key not in distinct_image_systems:
            distinct_image_systems.append(key)

    say(f"verifying official images for {', '.join(ordered)} (parallel={args.parallel})")
    images: dict[str, ImageInfo] = {}
    t_all = time.monotonic()
    try:
        with ThreadPoolExecutor(max_workers=min(4, len(distinct_image_systems))) as dl_pool:
            futs = {dl_pool.submit(ensure_official_image, s, image_cache): s for s in distinct_image_systems}
            for fut in as_completed(futs):
                if STOP_EVENT.is_set():
                    for other in futs:
                        other.cancel()
                    break
                key = futs[fut]
                images[key] = fut.result()
        check_cancelled()
    except CancelledError:
        sweep_own_vm_dirs(work_dir)
        return 128 + (_SIGNAL_NUM[0] if _SIGNAL_NUM else signal.SIGINT)
    except FirstTryError as exc:
        print(f"first-try: image verification failed: {exc}", file=sys.stderr)
        return 1

    failed = False
    completed: set[str] = set()
    try:
        with ThreadPoolExecutor(max_workers=args.parallel) as vm_pool:
            futs = {}
            for system in ordered:
                if STOP_EVENT.is_set():
                    break
                img_key = "debian-13" if system == "debian-13-desktop" else system
                fut = vm_pool.submit(
                    run_one_system,
                    system=system,
                    commit=commit,
                    first_try_commit=first_try_commit,
                    source_digest=source_digest,
                    candidate=candidate,
                    previous=previous,
                    image=images[img_key],
                    out_dir=out_dir,
                    work_dir=work_dir,
                    slot_dir=args.slot_dir.resolve() if args.slot_dir else None,
                    memory_gib=args.memory_gib,
                    mem_reserve_gib=args.mem_reserve_gib,
                    cpus=args.cpus,
                    reserve_gib=args.disk_reserve_gib,
                    use_bwrap=use_bwrap,
                    use_scope=use_scope,
                    use_landlock=use_landlock,
                )
                futs[fut] = system

            pending = set(futs.keys())
            while pending:
                if STOP_EVENT.is_set():
                    for other in pending:
                        other.cancel()
                    break
                done_now = {f for f in pending if f.done()}
                if not done_now:
                    time.sleep(0.2)
                    continue
                for fut in done_now:
                    pending.remove(fut)
                    system = futs[fut]
                    try:
                        rec = fut.result()
                        completed.add(system)
                        if rec.get("result") != "passed":
                            failed = True
                    except CancelledError:
                        failed = True
                    except Exception as exc:
                        failed = True
                        say(f"{system}: ERROR: {exc}")
    finally:
        with _ACTIVE_LOCK:
            remaining_vms = list(_ACTIVE_VMS)
            remaining_procs = list(_ACTIVE_PROCS)
        for vm in remaining_vms:
            vm.cleanup()
        for proc in remaining_procs:
            _kill_proc_group(proc)
        sweep_own_vm_dirs(work_dir)

    if STOP_EVENT.is_set():
        sig = _SIGNAL_NUM[0] if _SIGNAL_NUM else signal.SIGINT
        say(f"interrupted by signal {sig}; all machines stopped and temporary folders removed")
        return 128 + sig

    wall = round(time.monotonic() - t_all, 1)
    say(f"all requested systems finished in {wall}s wall time")

    if failed or completed != set(ordered):
        print("RED: one or more systems failed or did not complete.", file=sys.stderr)
        return 1

    if set(ordered) == set(judge.REQUIRED_SYSTEMS):
        judge_args = [
            "--commit", commit,
            "--archive", str(candidate.archive),
            "--install-sha256", candidate.install_script_sha256,
            "--previous-version", previous.version,
            "--previous-sha256", previous.archive_sha256,
        ]
        if source_digest:
            judge_args.extend(["--source-digest", source_digest])
        judge_args.append(str(out_dir))
        return judge.main(judge_args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
