#!/usr/bin/env python3
"""Cross-compiles Arm64/Arm32 probes and `sandyard-wall`, boots the emulated Ubuntu 24.04 Arm64
machine, runs `guest_suite.py`, verifies cleanup, and judges the results.

Must be run only inside a throwaway machine (never on an owner's daily computer).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import judge
import machine


FAULTY_CURRENT_OLD = """pub const CURRENT: Processor = Processor {
    native: native_abi(AARCH64, None),
    compat: ARM_ABI,
    new_mounts: NEW_MOUNTS,
    new_ring: NEW_RING,
};"""

FAULTY_CURRENT_NEW = """pub const CURRENT: Processor = Processor {
    native: Abi {
        arch: AARCH64,
        mask_bit: None,
        socket: 41,
        socketpair: 53,
        socketcall: None,
        add_key: 248,
        request_key: 249,
        keyctl: 250,
    },
    compat: Abi {
        arch: ARM,
        mask_bit: None,
        socket: 359,
        socketpair: 360,
        socketcall: None,
        add_key: 286,
        request_key: 287,
        keyctl: 288,
    },
    new_mounts: NEW_MOUNTS,
    new_ring: NEW_RING,
};"""

# Control helper table for inside-the-yard controls: names only syscall numbers that no kernel
# implements (5001..5010), so sandyard-wall + bubblewrap + AppArmor starts cleanly while refusing
# no real syscall through our seccomp list.
OPEN_CURRENT_NEW = """pub const CURRENT: Processor = Processor {
    native: Abi {
        arch: AARCH64,
        mask_bit: None,
        socket: 5006,
        socketpair: 5007,
        socketcall: None,
        add_key: 5008,
        request_key: 5009,
        keyctl: 5010,
    },
    compat: Abi {
        arch: ARM,
        mask_bit: None,
        socket: 5006,
        socketpair: 5007,
        socketcall: None,
        add_key: 5008,
        request_key: 5009,
        keyctl: 5010,
    },
    new_mounts: [5001, 5002, 5003, 5004],
    new_ring: 5005,
};"""


def verify_static_arm64_elf(path: Path) -> None:
    """Confirms `path` is a little-endian 64-bit Arm static-PIE ELF with no shared libraries."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path}: not a 64-bit little-endian ELF")
    e_type = int.from_bytes(data[16:18], "little")
    e_machine = int.from_bytes(data[18:20], "little")
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"{path}: expected EM_AARCH64 (183), got {e_machine}")
    if e_type != 3:  # ET_DYN (PIE)
        raise ValueError(f"{path}: expected PIE (ET_DYN=3), got {e_type}")
    phoff = int.from_bytes(data[32:40], "little")
    phentsize = int.from_bytes(data[54:56], "little")
    phnum = int.from_bytes(data[56:58], "little")
    for i in range(phnum):
        at = phoff + i * phentsize
        p_type = int.from_bytes(data[at : at + 4], "little")
        if p_type == 3:  # PT_INTERP
            raise ValueError(f"{path}: unexpected PT_INTERP dynamic loader")
        if p_type == 2:  # PT_DYNAMIC
            off = int.from_bytes(data[at + 8 : at + 16], "little")
            size = int.from_bytes(data[at + 32 : at + 40], "little")
            for pos in range(off, off + size, 16):
                tag = int.from_bytes(data[pos : pos + 8], "little")
                if tag == 1:  # DT_NEEDED
                    raise ValueError(f"{path}: unexpected DT_NEEDED shared library")


def find_arm64_libc_rlib(deps_dir: Path) -> Path:
    candidates = sorted(deps_dir.glob("liblibc-*.rlib"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not candidates:
        candidates = sorted(
            deps_dir.parent.rglob("liblibc-*.rlib"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    if not candidates:
        raise FileNotFoundError(f"no liblibc-*.rlib found under {deps_dir.parent}")
    return candidates[0]


def write_static_linker_scripts(dir_path: Path) -> None:
    """Matches `build.rs` so standalone `sandyard-wall-faulty` links static-PIE cleanly."""
    dir_path.mkdir(parents=True, exist_ok=True)
    for name, libs in (
        ("c", "libc.a"),
        ("m", "libm.a"),
        ("gcc_s", "libgcc_eh.a libgcc.a libc.a"),
    ):
        (dir_path / f"lib{name}.so").write_text(f"GROUP({libs})\n", encoding="utf-8")


def fetch_arm64_bubblewrap_deb(work_dir: Path, dest: Path) -> Path:
    """Downloads the signed Ubuntu 24.04 `bubblewrap:arm64` .deb on the fast x86-64 host."""
    apt_dir = work_dir / "apt-arm64"
    if apt_dir.exists():
        shutil.rmtree(apt_dir)
    for sub in ("lists/partial", "archives/partial", "state", "cache", "dl"):
        (apt_dir / sub).mkdir(parents=True, exist_ok=True)
    status = apt_dir / "status"
    status.write_text("", encoding="utf-8")
    sources = apt_dir / "sources.list"
    keyring = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
    sources.write_text(
        f"deb [arch=arm64 signed-by={keyring}] http://ports.ubuntu.com/ubuntu-ports noble main\n"
        f"deb [arch=arm64 signed-by={keyring}] http://ports.ubuntu.com/ubuntu-ports noble-updates main\n"
        f"deb [arch=arm64 signed-by={keyring}] http://ports.ubuntu.com/ubuntu-ports noble-security main\n",
        encoding="utf-8",
    )
    opts = [
        "-o",
        "APT::Architecture=arm64",
        "-o",
        "APT::Architectures=arm64",
        "-o",
        f"Dir::Etc::sourcelist={sources}",
        "-o",
        "Dir::Etc::sourceparts=-",
        "-o",
        f"Dir::State={apt_dir / 'state'}",
        "-o",
        f"Dir::State::lists={apt_dir / 'lists'}",
        "-o",
        f"Dir::State::status={status}",
        "-o",
        f"Dir::Cache={apt_dir / 'cache'}",
        "-o",
        f"Dir::Cache::archives={apt_dir / 'archives'}",
        "-o",
        "Acquire::Languages=none",
        "-o",
        "Acquire::ForceIPv4=true",
    ]
    subprocess.run(["apt-get", *opts, "update", "-qq"], check=True)
    dl_dir = apt_dir / "dl"
    subprocess.run(["apt-get", *opts, "download", "bubblewrap:arm64"], cwd=dl_dir, check=True)
    debs = sorted(dl_dir.glob("bubblewrap_*_arm64.deb"))
    if not debs:
        raise FileNotFoundError(f"apt-get download did not produce bubblewrap_*_arm64.deb in {dl_dir}")
    shutil.copy2(debs[0], dest)
    return debs[0]


def cross_compile(bundle_dir: Path, work_dir: Path) -> None:
    """Cross-compiles all Arm64 and 32-bit Arm binaries on the x86-64 side."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1. Freestanding 64-bit Arm and 32-bit Arm EABI probes.
    common_flags = [
        "-Wall",
        "-Werror",
        "-O1",
        "-nostdlib",
        "-static",
        "-ffreestanding",
        "-fno-stack-protector",
        "-fno-builtin",
    ]
    subprocess.run(
        ["aarch64-linux-gnu-gcc", *common_flags, "-o", str(bundle_dir / "probe64"), str(HERE / "probe.c")],
        check=True,
    )
    subprocess.run(
        [
            "arm-linux-gnueabihf-gcc",
            "-marm",
            "-fomit-frame-pointer",
            *common_flags,
            "-o",
            str(bundle_dir / "probe32"),
            str(HERE / "probe.c"),
        ],
        check=True,
    )
    # Also cross-compile the repo's own `tests/doorway/keys.c` for both 64-bit and 32-bit Arm.
    keys_c = ROOT / "tests" / "doorway" / "keys.c"
    subprocess.run(
        ["aarch64-linux-gnu-gcc", *common_flags, "-o", str(bundle_dir / "keys64"), str(keys_c)],
        check=True,
    )
    subprocess.run(
        [
            "arm-linux-gnueabihf-gcc",
            "-marm",
            "-fomit-frame-pointer",
            *common_flags,
            "-o",
            str(bundle_dir / "keys32"),
            str(keys_c),
        ],
        check=True,
    )

    # 2. Real `sandyard-wall` binary for `aarch64-unknown-linux-gnu`.
    env = dict(os.environ)
    env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = "aarch64-linux-gnu-gcc"
    env["CC_aarch64_unknown_linux_gnu"] = "aarch64-linux-gnu-gcc"
    env["AR_aarch64_unknown_linux_gnu"] = "aarch64-linux-gnu-ar"
    build = subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "--target",
            "aarch64-unknown-linux-gnu",
            "--bin",
            "sandyard-wall",
            "--message-format=json-render-diagnostics",
        ],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    wall_built: Path | None = None
    libc_rlib: Path | None = None
    for line in build.stdout.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        name = target.get("name")
        if name == "sandyard-wall" and msg.get("executable"):
            wall_built = Path(msg["executable"])
        elif name == "libc":
            for fname in msg.get("filenames") or []:
                if fname.endswith(".rlib") and "aarch64-unknown-linux-gnu" in fname:
                    libc_rlib = Path(fname)

    target_dir = Path(env.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    arm_debug = target_dir / "aarch64-unknown-linux-gnu" / "debug"
    if wall_built is None:
        wall_built = arm_debug / "sandyard-wall"
    verify_static_arm64_elf(wall_built)
    shutil.copy2(wall_built, bundle_dir / "sandyard-wall")

    # 3. Standalone `runner` compiled against the exact `src/calls.rs` + `libc` rlib.
    if libc_rlib is None:
        libc_rlib = find_arm64_libc_rlib(arm_debug / "deps")
    deps_dir = libc_rlib.parent
    linker_scripts = work_dir / "static-linker-scripts"
    write_static_linker_scripts(linker_scripts)

    subprocess.run(
        [
            "rustc",
            "--edition=2024",
            "--target=aarch64-unknown-linux-gnu",
            "-C",
            "linker=aarch64-linux-gnu-gcc",
            "-C",
            f"link-arg=-L{linker_scripts}",
            "-C",
            "link-arg=-static-pie",
            "-L",
            f"dependency={deps_dir}",
            "--extern",
            f"libc={libc_rlib}",
            "-o",
            str(bundle_dir / "runner"),
            str(HERE / "runner.rs"),
        ],
        check=True,
    )
    verify_static_arm64_elf(bundle_dir / "runner")

    # 4. Throwaway `sandyard-wall-faulty` (only Arm arch IDs added, PC syscall numbers kept)
    #    and `sandyard-wall-open` (unused syscall numbers 5001..5010, in-yard control).
    calls_text = (ROOT / "src" / "calls.rs").read_text(encoding="utf-8")
    if calls_text.count(FAULTY_CURRENT_OLD) != 1:
        raise RuntimeError("src/calls.rs does not contain one exact aarch64 CURRENT block")
    for bin_name, replacement in (
        ("sandyard-wall-faulty", FAULTY_CURRENT_NEW),
        ("sandyard-wall-open", OPEN_CURRENT_NEW),
    ):
        patched_src = work_dir / f"{bin_name}-src"
        if patched_src.exists():
            shutil.rmtree(patched_src)
        (patched_src / "bin").mkdir(parents=True)
        shutil.copy2(
            ROOT / "src" / "bin" / "sandyard-wall.rs",
            patched_src / "bin" / "sandyard-wall.rs",
        )
        shutil.copy2(ROOT / "src" / "nono_words.rs", patched_src / "nono_words.rs")
        (patched_src / "calls.rs").write_text(
            calls_text.replace(FAULTY_CURRENT_OLD, replacement, 1),
            encoding="utf-8",
        )
        subprocess.run(
            [
                "rustc",
                "--edition=2024",
                "--target=aarch64-unknown-linux-gnu",
                "-C",
                "linker=aarch64-linux-gnu-gcc",
                "-C",
                f"link-arg=-L{linker_scripts}",
                "-C",
                "link-arg=-static-pie",
                "-L",
                f"dependency={deps_dir}",
                "--extern",
                f"libc={libc_rlib}",
                "-o",
                str(bundle_dir / bin_name),
                str(patched_src / "bin" / "sandyard-wall.rs"),
            ],
            check=True,
        )
        verify_static_arm64_elf(bundle_dir / bin_name)

    # 5. Guest scripts, AppArmor profile, and signed Ubuntu 24.04 bubblewrap:arm64 package.
    shutil.copy2(ROOT / "packaging" / "apparmor" / "sandyard", bundle_dir / "sandyard.apparmor")
    shutil.copy2(HERE / "guest_suite.py", bundle_dir / "guest_suite.py")
    deb = fetch_arm64_bubblewrap_deb(work_dir, bundle_dir / "bubblewrap_arm64.deb")
    print(f"Fetched signed Ubuntu 24.04 arm64 package: {deb.name}", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the Arm64 emulation proof (64-bit & 32-bit Arm seccomp lists)."
    )
    parser.add_argument(
        "--throwaway-machine",
        action="store_true",
        help="Confirm this runs inside a disposable VM, never on an owner's daily computer.",
    )
    parser.add_argument("--work-dir", type=Path, default=ROOT / "target" / "arm-emulation")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "target" / "arm-emulation" / "out")
    parser.add_argument("--image-cache", type=Path, default=None)
    parser.add_argument("--image-url", default=machine.DEFAULT_IMAGE_URL)
    parser.add_argument("--sums-url", default=machine.DEFAULT_SUMS_URL)
    parser.add_argument("--image-sha256", default=None)
    parser.add_argument("--cpu", default=machine.DEFAULT_CPU)
    parser.add_argument("--memory-mb", type=int, default=2048)
    parser.add_argument("--cpus", type=int, default=None)
    parser.add_argument("--boot-timeout", type=int, default=1200)
    args = parser.parse_args(argv)

    if not args.throwaway_machine:
        sys.stderr.write("refusing to start emulation without --throwaway-machine\n")
        return 2

    work_dir = args.work_dir.resolve()
    out_dir = args.out_dir.resolve()
    bundle_dir = work_dir / "bundle"
    cache_dir = (args.image_cache or (work_dir / "images")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print("Step 1/4: cross-compiling Arm64/Arm32 probes and sandyard-wall...", flush=True)
    cross_compile(bundle_dir, work_dir)

    print("Step 2/4: fetching and verifying Ubuntu 24.04 Arm64 cloud image...", flush=True)
    image_path, image_sha256, gpg_ok = machine.ensure_image(
        cache_dir,
        image_url=args.image_url,
        sums_url=args.sums_url,
        expected_sha256=args.image_sha256,
    )
    print(f"Verified image: {image_path.name} sha256={image_sha256} gpg={gpg_ok}", flush=True)

    print(
        f"Step 3/4: booting emulated Arm64 Ubuntu 24.04 (cpu={args.cpu}, memory_mb={args.memory_mb})...",
        flush=True,
    )
    vm = machine.Arm64Machine(
        image_path,
        work_dir,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        cpus=args.cpus,
        boot_timeout_s=args.boot_timeout,
    )
    vm.start()
    results_local = out_dir / "results.json"
    try:
        print("Guest SSH ready; copying bundle and installing bubblewrap...", flush=True)
        vm.run("rm -rf ~/bundle", timeout=120)
        vm.copy_in(bundle_dir, "~/bundle")
        vm.run(
            "chmod 755 ~/bundle/probe64 ~/bundle/probe32 ~/bundle/keys64 ~/bundle/keys32 "
            "~/bundle/runner ~/bundle/sandyard-wall ~/bundle/sandyard-wall-faulty "
            "~/bundle/sandyard-wall-open ~/bundle/guest_suite.py && "
            "for i in $(seq 1 30); do sudo dpkg -i ~/bundle/bubblewrap_arm64.deb && break; sleep 2; done && "
            "/usr/bin/bwrap --version",
            timeout=300,
        )
        print("Running guest syscall and wall+bubblewrap suite...", flush=True)
        vm.run("python3 -B ~/bundle/guest_suite.py ~/bundle ~/results.json", timeout=900)
        vm.copy_out("~/results.json", results_local)
    finally:
        host_cleanup = vm.close()

    data = json.loads(results_local.read_text(encoding="utf-8"))
    data["host_cleanup"] = host_cleanup
    data["image"] = {
        "url": args.image_url,
        "sha256": image_sha256,
        "gpg_verified": gpg_ok,
        "cpu": args.cpu,
        "memory_mb": args.memory_mb,
    }
    results_local.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print("Step 4/4: judging results...", flush=True)
    for line in judge.format_raw_lines(data):
        print(line, flush=True)
    verdict = judge.judge_results(data)
    report_md = judge.render_markdown(verdict)
    (out_dir / "verdict.json").write_text(json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "report.md").write_text(report_md, encoding="utf-8")
    sys.stdout.write(report_md)
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
