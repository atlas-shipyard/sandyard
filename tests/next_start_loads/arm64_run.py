#!/usr/bin/env python3
"""Runs the full Arm64 F190 start-load verification inside `Arm64Machine`:
- Cross-compiled Arm64 `tests/omp` (`locks` for `pi_natives.linux-arm64.node` and
  `embedded_addon_restored_on_restart`) and `tests/codex` unit tests.
- Unmodified `sandyard check` on Ubuntu 24.04 Arm64 (4 KiB pages).
- Full F190 Run 1 strace + Run 1 in-yard mutations + Run 2 next-start verification +
  unlocked positive controls for all 4 pinned Arm64 agents, plus the live OMP RED check.
- Guest and host cleanup verification.
"""

from __future__ import annotations

from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tests/arm_emulation"))

import machine


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def fetch_arm64_debs(work_dir: Path, packages: list[str], dest_dir: Path) -> list[Path]:
    apt_dir = work_dir / "apt-arm64-a3"
    if apt_dir.exists():
        shutil.rmtree(apt_dir)
    for sub in ("lists/partial", "archives/partial", "state", "cache", "dl"):
        (apt_dir / sub).mkdir(parents=True, exist_ok=True)
    (apt_dir / "status").write_text("", encoding="utf-8")
    keyring = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
    sources = apt_dir / "sources.list"
    sources.write_text(
        f"deb [arch=arm64 signed-by={keyring}] http://ports.ubuntu.com/ubuntu-ports noble main\n"
        f"deb [arch=arm64 signed-by={keyring}] http://ports.ubuntu.com/ubuntu-ports noble-updates main\n"
        f"deb [arch=arm64 signed-by={keyring}] http://ports.ubuntu.com/ubuntu-ports noble-security main\n",
        encoding="utf-8",
    )
    opts = [
        "-o", "APT::Architecture=arm64",
        "-o", "APT::Architectures=arm64",
        "-o", f"Dir::Etc::sourcelist={sources}",
        "-o", "Dir::Etc::sourceparts=-",
        "-o", f"Dir::State={apt_dir / 'state'}",
        "-o", f"Dir::State::lists={apt_dir / 'lists'}",
        "-o", f"Dir::State::status={apt_dir / 'status'}",
        "-o", f"Dir::Cache={apt_dir / 'cache'}",
        "-o", f"Dir::Cache::archives={apt_dir / 'archives'}",
        "-o", "Acquire::Languages=none",
        "-o", "Acquire::ForceIPv4=true",
    ]
    subprocess.run(["apt-get", *opts, "update", "-qq"], check=True)
    dl_dir = apt_dir / "dl"
    subprocess.run(["apt-get", *opts, "download", *packages], cwd=dl_dir, check=True)
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for deb in sorted(dl_dir.glob("*.deb")):
        target = dest_dir / deb.name
        shutil.copy2(deb, target)
        copied.append(target)
    return copied


def main() -> int:
    work_dir = Path(os.environ.get("A3_WORK_DIR", str(ROOT / "target/a3-arm64-suite")))
    work_dir.mkdir(parents=True, exist_ok=True)

    debs_dir = work_dir / "arm64-debs"
    debs = fetch_arm64_debs(
        work_dir,
        ["bubblewrap:arm64", "strace:arm64", "libdw1t64:arm64", "libelf1t64:arm64", "libunwind8:arm64"],
        debs_dir,
    )
    image_path, verified_sha, gpg_verified = machine.ensure_image(
        work_dir / "arm64-image-cache", require_gpg=False
    )
    print(f"Arm64 image sha256={verified_sha} gpg={gpg_verified}", flush=True)

    stage = work_dir / "stage"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    files_to_serve: list[tuple[str, Path]] = [
        ("sandyard", Path(os.environ["A3_ARM64_SANDYARD"])),
        ("sandyard-wall", Path(os.environ["A3_ARM64_WALL"])),
        ("nono", Path(os.environ["A3_ARM64_NONO"])),
        ("pixi", Path(os.environ["A3_ARM64_PIXI"])),
        ("test_omp", Path(os.environ["A3_ARM64_TEST_OMP"])),
        ("test_codex", Path(os.environ["A3_ARM64_TEST_CODEX"])),
        ("apparmor-sandyard", ROOT / "packaging/apparmor/sandyard"),
        ("bwrap.sh", ROOT / "tests/bwrap.sh"),
        ("agents.json", HERE / "agents.json"),
        ("inventory.json", HERE / "inventory.json"),
        ("strace_parser.py", HERE / "strace_parser.py"),
        ("mutate_in_yard.py", HERE / "mutate_in_yard.py"),
        ("judge.py", HERE / "judge.py"),
        ("pc_suite.py", HERE / "pc_suite.py"),
        ("claude", Path(os.environ["A3_ARM64_CLAUDE"])),
        ("codex", Path(os.environ["A3_ARM64_CODEX"])),
        ("grok", Path(os.environ["A3_ARM64_GROK"])),
        ("omp", Path(os.environ["A3_ARM64_OMP"])),
    ]
    for d in debs:
        files_to_serve.append((d.name, d))

    manifest_lines: list[str] = []
    for name, src in files_to_serve:
        dest = stage / name
        shutil.copy2(src, dest)
        manifest_lines.append(f"{sha256_file(dest)}  {name}")
    (stage / "SHA256SUMS").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    handler = partial(QuietHandler, directory=str(stage))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    http_port = httpd.server_address[1]
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()

    vcpus = 4
    vm = machine.Arm64Machine(
        image_path,
        work_dir / "vm",
        memory_mb=6144,
        cpus=vcpus,
        disk_gb=20,
        boot_timeout_s=1200,
    )
    t0 = time.monotonic()
    vm.start()
    print(f"Arm64Machine booted in {round(time.monotonic() - t0, 1)}s (vcpus={vcpus})", flush=True)
    try:
        vm.copy_in(HERE / "arm64_guest.sh", "/tmp/arm64_guest.sh", timeout=60)
        proc = vm.run(f"bash /tmp/arm64_guest.sh {http_port} {ROOT}", timeout=9000)
        print("GUEST STDOUT:\n" + proc.stdout, flush=True)
        if proc.stderr:
            print("GUEST STDERR:\n" + proc.stderr, flush=True)
        verdict_local = work_dir / "arm64-verdict.json"
        obs_local = work_dir / "arm64-observations.json"
        if verdict_local.exists():
            verdict_local.unlink()
        if obs_local.exists():
            obs_local.unlink()
        copy_rc = 0
        try:
            vm.copy_out("/tmp/arm64-verdict.json", verdict_local, timeout=60)
            print("Copied Arm64 verdict out to", verdict_local, flush=True)
        except Exception as e:
            print(f"ERROR: could not copy /tmp/arm64-verdict.json: {e}", flush=True)
            copy_rc = 1
        try:
            vm.copy_out("/tmp/arm64-observations.json", obs_local, timeout=60)
            print("Copied Arm64 observations out to", obs_local, flush=True)
        except Exception as e:
            print(f"ERROR: could not copy /tmp/arm64-observations.json: {e}", flush=True)
            copy_rc = 1
        return proc.returncode if proc.returncode != 0 else copy_rc
    finally:
        vm.close()
        httpd.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
