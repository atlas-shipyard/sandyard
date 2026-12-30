#!/usr/bin/env python3
"""Offline judge, product-list coverage verifier, and report renderer for Arm64 emulation.

Enforces three strict invariants:
1. Outside controls (for list-alone rows) and in-yard controls via `sandyard-wall-open` (for the
   wall-helper + bubblewrap rows) must prove every tested call works in the same place without our
   seccomp list. Any call that refuses with the same errno even without our list (such as
   `open_tree_clone`, `fsopen`, and `fspick` inside bubblewrap) is reported explicitly as
   `"not tested in the yard, proved by the list alone"` rather than claimed as proved in the yard.
   If any required control fails or is missing, the row is `"not tested"` and the run fails.
2. Completeness is strict: missing `env`, wrong architecture (e.g. `x86_64`), missing `doorway_keys`
   controls or results, missing neighbour calls, missing `open_wall_bwrap`, or missing guest/host
   cleanup records never produce `passed=True` or `server_rental_allowed=True`.
3. Every call, mount, ring, and allowed socket family named in `src/calls.rs` must have a matching
   attempt in `probe.c` and check in this judge; adding a call to `src/calls.rs` without adding a
   probe turns the check red.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

ENOSYS = -38
EPERM = -1
EACCES = -13
EAFNOSUPPORT = -97
EOPNOTSUPP = -95

KEY_CALLS = ("join", "link", "find", "request", "read", "update", "add")
ALLOWED_WALL_SOCKETS = (
    "sock_unix_stream",
    "sock_inet_stream",
    "sock_inet6_stream",
    "pair_unix_stream",
    "pair_unix_seqpacket",
    "pair_unix_dgram",
    "pair_unix_raw",
)
FORBIDDEN_WALL_SOCKETS = ("sock_vsock", "sock_alg", "sock_netlink")
FORBIDDEN_WALL_PAIRS = ("pair_vsock", "pair_alg", "pair_netlink")
FORBIDDEN_WALL_UPPER_64 = ("sock_vsock_upper", "sock_alg_upper", "sock_netlink_upper")
MOUNT_CALLS = ("open_tree_plain", "open_tree_clone", "fsopen", "fspick", "open_tree_attr")
UNIX_REFUSED_CALLS = (
    "unix_stream",
    "unix_seqpacket",
    "unix_dgram",
    "unix_raw",
    "pair_unix_dgram",
    "pair_unix_raw",
)
UNIX_ALLOWED_CALLS = (
    "pair_unix_stream",
    "pair_unix_seqpacket",
    "sock_inet_stream",
    "sock_inet6_stream",
)

# Exact neighbour calls required in controls and inside each filter for each width.
EXPECTED_KEY_NEIGHBOURS: dict[str, tuple[str, ...]] = {
    "64-bit": ("n_key_lo", "n_key_hi"),
    "32-bit": ("n_key_lo", "n_key_hi"),
}
EXPECTED_WALL_SOCK_NEIGHBOURS: dict[str, tuple[str, ...]] = {
    "64-bit": ("n_424", "n_426", "n_427", "n_sock_lo", "n_sock_hi"),
    "32-bit": (
        "n_424",
        "n_426",
        "n_427",
        "n_sock_lo",
        "n_sock_hi",
        "n_pair_lo",
        "n_pair_hi",
        "n_arm_cacheflush",
    ),
}
EXPECTED_MOUNT_NEIGHBOURS: tuple[str, ...] = ("n_429", "n_431", "n_432", "n_434")
EXPECTED_UNIX_SOCK_NEIGHBOURS: dict[str, tuple[str, ...]] = {
    "64-bit": ("n_sock_lo", "n_sock_hi"),
    "32-bit": ("n_sock_lo", "n_sock_hi", "n_pair_lo", "n_pair_hi", "n_arm_cacheflush"),
}

# Mapping from canonical names extracted out of `src/calls.rs` to probe.c markers and judge keys.
ABI_SYSCALL_COVERAGE: dict[str, tuple[str, tuple[str, ...]]] = {
    "socket": ("NR_SOCKET", ("sock_vsock", "sock_alg", "sock_netlink", "unix_stream")),
    "socketpair": ("NR_SOCKETPAIR", ("pair_vsock", "pair_unix_dgram", "pair_unix_stream")),
    "socketcall": ("__NR_socketcall", ()),  # Explicitly verified absent in 32-bit Arm EABI.
    "add_key": ("NR_ADD_KEY", ("add",)),
    "request_key": ("NR_REQUEST_KEY", ("request",)),
    "keyctl": ("NR_KEYCTL", ("join", "link", "find", "read", "update")),
}
PROCESSOR_FIELD_COVERAGE: set[str] = {"new_mounts", "new_ring"}
MOUNT_COVERAGE: dict[str, tuple[str, tuple[str, ...]]] = {
    "open_tree": ("NR_OPEN_TREE", ("open_tree_plain", "open_tree_clone")),
    "fsopen": ("NR_FSOPEN", ("fsopen",)),
    "fspick": ("NR_FSPICK", ("fspick",)),
    "open_tree_attr": ("NR_OPEN_TREE_ATTR", ("open_tree_attr",)),
}
RING_COVERAGE: dict[str, tuple[str, str]] = {
    "io_uring_setup": ("NR_IO_URING_SETUP", "io_uring_setup"),
}
FAMILY_COVERAGE: dict[str, tuple[str, str]] = {
    "AF_UNIX": ("AF_UNIX", "sock_unix_stream"),
    "AF_INET": ("AF_INET", "sock_inet_stream"),
    "AF_INET6": ("AF_INET6", "sock_inet6_stream"),
}
SOCKPAIR_KIND_COVERAGE: dict[str, tuple[str, str]] = {
    "SOCK_STREAM": ("SOCK_STREAM", "pair_unix_stream"),
    "SOCK_SEQPACKET": ("SOCK_SEQPACKET", "pair_unix_seqpacket"),
}


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"//.*", "", text)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)


def _extract_brace_block(text: str, header_pattern: str) -> str:
    m = re.search(header_pattern, text, flags=re.DOTALL)
    if not m:
        raise ValueError(f"could not find block matching {header_pattern!r} in src/calls.rs")
    start = m.end()
    depth = 1
    i = start
    while i < len(text) and depth > 0:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    if depth != 0:
        raise ValueError(f"unterminated block for {header_pattern!r}")
    return text[start : i - 1]


def _normalize_syscall_expr(expr: str) -> str:
    expr = expr.strip()
    m = re.match(r"libc::SYS_([A-Za-z0-9_]+)\s+as\s+u32$", expr)
    if m:
        return m.group(1)
    if re.match(r"^[A-Z0-9_]+$", expr):
        return expr.lower()
    return expr


def _normalize_family_expr(expr: str) -> str:
    expr = expr.strip()
    m = re.match(r"libc::(AF_[A-Za-z0-9_]+)\s+as\s+u32$", expr)
    if m:
        return m.group(1)
    return expr


def extract_product_calls(calls_rs_text: str) -> dict[str, Any]:
    """Parses `src/calls.rs` to extract every call, mount, ring, family, and Arm ABI entry."""
    clean = _strip_rust_comments(calls_rs_text)

    abi_body = _extract_brace_block(clean, r"pub\s+struct\s+Abi\s*\{")
    abi_fields = re.findall(r"pub\s+([a-z0-9_]+)\s*:", abi_body)
    abi_syscalls = [f for f in abi_fields if f not in ("arch", "mask_bit")]

    proc_body = _extract_brace_block(clean, r"pub\s+struct\s+Processor\s*\{")
    proc_fields = re.findall(r"pub\s+([a-z0-9_]+)\s*:", proc_body)
    proc_extra = [f for f in proc_fields if f not in ("native", "compat")]

    m_mounts = re.search(
        r"pub\s+const\s+NEW_MOUNTS\s*:\s*\[u32;\s*\d+\]\s*=\s*\[(.*?)\];",
        clean,
        flags=re.DOTALL,
    )
    if not m_mounts:
        raise ValueError("could not parse NEW_MOUNTS from src/calls.rs")
    mounts = [
        _normalize_syscall_expr(item)
        for item in m_mounts.group(1).split(",")
        if item.strip()
    ]

    m_ring = re.search(r"pub\s+const\s+NEW_RING\s*:\s*u32\s*=\s*(.*?);", clean, flags=re.DOTALL)
    if not m_ring:
        raise ValueError("could not parse NEW_RING from src/calls.rs")
    ring = _normalize_syscall_expr(m_ring.group(1))

    m_fam = re.search(
        r"pub\s+const\s+FAMILIES\s*:\s*\[u32;\s*\d+\]\s*=\s*\[(.*?)\];",
        clean,
        flags=re.DOTALL,
    )
    if not m_fam:
        raise ValueError("could not parse FAMILIES from src/calls.rs")
    families = [
        _normalize_family_expr(item)
        for item in m_fam.group(1).split(",")
        if item.strip()
    ]

    arm_body = _extract_brace_block(clean, r"pub\s+const\s+ARM_ABI\s*:\s*Abi\s*=\s*Abi\s*\{")
    arm_abi: dict[str, int | str | None] = {}
    for line in arm_body.split(","):
        line = line.strip()
        if not line or ":" not in line:
            continue
        k, v = (part.strip() for part in line.split(":", 1))
        if v == "None":
            arm_abi[k] = None
        elif v.isdigit():
            arm_abi[k] = int(v)
        else:
            arm_abi[k] = v

    sock_fn = _extract_brace_block(clean, r"pub\s+const\s+fn\s+sockets_filter\s*\([^)]*\)[^{]*\{")
    sockpair_kinds = re.findall(r"libc::(SOCK_[A-Z0-9_]+)\s+as\s+u32", sock_fn)

    return {
        "abi_syscalls": abi_syscalls,
        "processor_extra": proc_extra,
        "new_mounts": mounts,
        "new_ring": ring,
        "families": families,
        "arm_abi": arm_abi,
        "sockpair_kinds": sockpair_kinds,
    }


def verify_product_calls_covered(
    calls_rs_text: str | None = None,
    probe_c_text: str | None = None,
) -> dict[str, Any]:
    """Fails if `src/calls.rs` names any call, mount, ring, or family not tried by probe.c & judge.py."""
    if calls_rs_text is None:
        calls_rs_text = (ROOT / "src" / "calls.rs").read_text(encoding="utf-8")
    if probe_c_text is None:
        probe_c_text = (HERE / "probe.c").read_text(encoding="utf-8")

    spec = extract_product_calls(calls_rs_text)
    errors: list[str] = []

    all_judged_keys = set(KEY_CALLS) | set(ALLOWED_WALL_SOCKETS) | set(FORBIDDEN_WALL_SOCKETS) | set(
        FORBIDDEN_WALL_PAIRS
    ) | set(MOUNT_CALLS) | set(UNIX_REFUSED_CALLS) | set(UNIX_ALLOWED_CALLS) | {"io_uring_setup"}

    for field_name in spec["abi_syscalls"]:
        if field_name not in ABI_SYSCALL_COVERAGE:
            errors.append(f"uncovered Abi syscall field in src/calls.rs: {field_name}")
            continue
        macro, judge_keys = ABI_SYSCALL_COVERAGE[field_name]
        if macro not in probe_c_text:
            errors.append(f"probe.c missing attempt/check for Abi.{field_name} ({macro})")
        for jk in judge_keys:
            if jk not in all_judged_keys:
                errors.append(f"judge.py missing assertion key {jk} for Abi.{field_name}")

    for field_name in spec["processor_extra"]:
        if field_name not in PROCESSOR_FIELD_COVERAGE:
            errors.append(f"uncovered Processor field in src/calls.rs: {field_name}")

    for mount_name in spec["new_mounts"]:
        if mount_name not in MOUNT_COVERAGE:
            errors.append(f"uncovered NEW_MOUNTS call in src/calls.rs: {mount_name}")
            continue
        macro, judge_keys = MOUNT_COVERAGE[mount_name]
        if macro not in probe_c_text:
            errors.append(f"probe.c missing mount call {mount_name} ({macro})")
        for jk in judge_keys:
            if jk not in MOUNT_CALLS:
                errors.append(f"judge.py MOUNT_CALLS missing {jk} for {mount_name}")

    ring_name = spec["new_ring"]
    if ring_name not in RING_COVERAGE:
        errors.append(f"uncovered NEW_RING call in src/calls.rs: {ring_name}")
    else:
        macro, jk = RING_COVERAGE[ring_name]
        if macro not in probe_c_text:
            errors.append(f"probe.c missing ring call {ring_name} ({macro})")
        if jk not in all_judged_keys:
            errors.append(f"judge.py missing ring check {jk}")

    for fam in spec["families"]:
        if fam not in FAMILY_COVERAGE:
            errors.append(f"uncovered FAMILIES entry in src/calls.rs: {fam}")
            continue
        macro, jk = FAMILY_COVERAGE[fam]
        if macro not in probe_c_text:
            errors.append(f"probe.c missing allowed family {fam} ({macro})")
        if jk not in ALLOWED_WALL_SOCKETS:
            errors.append(f"judge.py ALLOWED_WALL_SOCKETS missing {jk} for {fam}")

    for kind in spec["sockpair_kinds"]:
        if kind not in SOCKPAIR_KIND_COVERAGE:
            errors.append(f"uncovered sockets_filter socketpair kind in src/calls.rs: {kind}")
            continue
        macro, jk = SOCKPAIR_KIND_COVERAGE[kind]
        if macro not in probe_c_text:
            errors.append(f"probe.c missing socketpair kind {kind} ({macro})")
        if jk not in UNIX_ALLOWED_CALLS:
            errors.append(f"judge.py UNIX_ALLOWED_CALLS missing {jk} for {kind}")

    arm_abi = spec["arm_abi"]
    for field_name in spec["abi_syscalls"]:
        val = arm_abi.get(field_name)
        if field_name == "socketcall":
            if val is not None:
                errors.append(f"ARM_ABI.socketcall changed to {val!r}, not attempted by probe.c")
            elif "#ifdef __NR_socketcall" not in probe_c_text:
                errors.append("probe.c does not assert __NR_socketcall absent on 32-bit Arm")
            continue
        if not isinstance(val, int):
            errors.append(f"ARM_ABI.{field_name} has non-integer value {val!r}")
            continue
        expected_assert = f"__NR_{field_name} == {val}"
        if expected_assert not in probe_c_text:
            errors.append(
                f"probe.c missing 32-bit Arm _Static_assert for ARM_ABI.{field_name} ({expected_assert})"
            )

    if errors:
        raise ValueError("product call list coverage check failed:\n- " + "\n- ".join(errors))
    return spec


@dataclass
class RowVerdict:
    name: str
    list_kind: str
    width: str
    status: str  # "passed" | "failed" | "not tested"
    controls_ok: bool
    missing_controls: list[str]
    failures: list[str]
    notes: list[str]
    not_tested_in_yard: list[str] = field(default_factory=list)


def _kv(block: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(block, dict):
        return {}
    kv = block.get("kv")
    return kv if isinstance(kv, dict) else {}


def _kernel_at_least(release: str, major: int, minor: int) -> bool:
    parts = release.split(".")
    try:
        maj = int(parts[0])
        min_s = ""
        for ch in parts[1]:
            if ch.isdigit():
                min_s += ch
            else:
                break
        min_v = int(min_s) if min_s else 0
        return (maj, min_v) >= (major, minor)
    except (IndexError, ValueError):
        return False


def _check_required_neighbours_in_control(
    ctrl_kv: dict[str, Any],
    expected_names: tuple[str, ...],
    label: str,
    missing: list[str],
) -> None:
    for name in expected_names:
        if name not in ctrl_kv:
            missing.append(f"{label}: missing required neighbour {name} in control")
            continue
        cv = ctrl_kv[name]
        if not isinstance(cv, int):
            missing.append(f"{label}: non-integer neighbour {name}={cv!r} in control")
        elif cv == ENOSYS:
            missing.append(f"{label}: neighbour {name} returned ENOSYS in control")


def _neighbours_match(
    ctrl_kv: dict[str, Any],
    inside_kv: dict[str, Any],
    expected_names: tuple[str, ...],
    label: str,
    failures: list[str],
) -> None:
    for name in expected_names:
        if name not in ctrl_kv:
            failures.append(f"{label}: missing neighbour {name} in control")
            continue
        if name not in inside_kv:
            failures.append(f"{label}: missing neighbour {name} under filter")
            continue
        cv = ctrl_kv[name]
        iv = inside_kv[name]
        if cv == ENOSYS:
            failures.append(f"{label}: neighbour {name} returned ENOSYS in control")
        elif iv != cv:
            failures.append(
                f"{label}: neighbour {name} changed under filter (control={cv}, inside={iv})"
            )


def evaluate_env(env: Any) -> list[str]:
    """Requires a complete, authentic Ubuntu 24.04 Arm64 guest environment."""
    issues: list[str] = []
    if not isinstance(env, dict) or not env:
        return ["missing or empty env record"]
    if env.get("machine") != "aarch64":
        issues.append(f"env.machine must be 'aarch64', got {env.get('machine')!r}")
    if env.get("os_id") != "ubuntu":
        issues.append(f"env.os_id must be 'ubuntu', got {env.get('os_id')!r}")
    if env.get("os_version_id") != "24.04":
        issues.append(f"env.os_version_id must be '24.04', got {env.get('os_version_id')!r}")
    release = env.get("release")
    if not isinstance(release, str) or not release.strip():
        issues.append(f"env.release missing or empty ({release!r})")
    if env.get("page_size") != 4096:
        issues.append(f"env.page_size must be 4096, got {env.get('page_size')!r}")
    if env.get("config_compat") != "CONFIG_COMPAT=y":
        issues.append(f"env.config_compat must be 'CONFIG_COMPAT=y', got {env.get('config_compat')!r}")
    if env.get("apparmor_restrict_unprivileged_userns") != "1":
        issues.append(
            f"env.apparmor_restrict_unprivileged_userns must be '1', got {env.get('apparmor_restrict_unprivileged_userns')!r}"
        )
    if env.get("io_uring_disabled") != "0":
        issues.append(f"env.io_uring_disabled must be '0', got {env.get('io_uring_disabled')!r}")
    bwrap_ver = env.get("bwrap_version")
    if not isinstance(bwrap_ver, str) or not bwrap_ver.startswith("bubblewrap "):
        issues.append(f"env.bwrap_version missing or invalid ({bwrap_ver!r})")
    ri = env.get("runner_info")
    if not isinstance(ri, dict) or not ri:
        issues.append("env.runner_info missing")
    else:
        for k, want in (
            ("target_arch", "aarch64"),
            ("native_arch", "0xc00000b7"),
            ("compat_arch", "0x40000028"),
            ("wall_len", 27),
            ("sockets_len", 21),
        ):
            if ri.get(k) != want:
                issues.append(f"env.runner_info.{k}: expected {want!r}, got {ri.get(k)!r}")
    return issues


def evaluate_cleanup(guest_cleanup: Any, host_cleanup: Any) -> list[str]:
    """Requires both guest and host cleanup records to be present and completely clean."""
    issues: list[str] = []
    if not isinstance(guest_cleanup, dict) or not guest_cleanup:
        issues.append("missing guest_cleanup record")
    else:
        if guest_cleanup.get("sandyard_dir_gone") is not True:
            issues.append("guest /usr/lib/sandyard remained or status missing")
        if guest_cleanup.get("apparmor_file_gone") is not True:
            issues.append("guest /etc/apparmor.d/sandyard remained or status missing")
        if guest_cleanup.get("work_dir_gone") is not True:
            issues.append("guest work dir remained or status missing")
        if guest_cleanup.get("apparmor_restrict_after") != "1":
            issues.append(
                f"guest apparmor_restrict_after must be '1', got {guest_cleanup.get('apparmor_restrict_after')!r}"
            )
        if guest_cleanup.get("leftover_processes") != "":
            issues.append(
                f"guest leftover_processes not empty ({guest_cleanup.get('leftover_processes')!r})"
            )

    if not isinstance(host_cleanup, dict) or not host_cleanup:
        issues.append("missing host_cleanup record")
    else:
        pid = host_cleanup.get("qemu_pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            issues.append(f"host_cleanup.qemu_pid missing or invalid ({pid!r})")
        if host_cleanup.get("pid_gone") is not True:
            issues.append(f"host QEMU process {pid} still running or status missing")
        port = host_cleanup.get("ssh_port")
        if not isinstance(port, int) or isinstance(port, bool) or port <= 0:
            issues.append(f"host_cleanup.ssh_port missing or invalid ({port!r})")
        if host_cleanup.get("port_closed") is not True:
            issues.append(f"host forwarded SSH port {port} still open or status missing")
        if host_cleanup.get("ephemeral_dir_removed") is not True:
            issues.append("host ephemeral VM directory remained or status missing")
    return issues


def _check_keys_control_block(
    ck: Any,
    width: str,
    label: str,
    missing: list[str],
    *,
    require_handoff: bool = False,
) -> None:
    if not isinstance(ck, dict) or not ck.get("ok"):
        missing.append(f"{label}: keys control missing or failed to execute")
        return
    if require_handoff and ck.get("handoff_ok") is not True:
        missing.append(f"{label}: open helper handoff_ok missing on keys control")
    ck_kv = _kv(ck)
    for call in KEY_CALLS:
        v = ck_kv.get(call)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            missing.append(f"{label}: keys control {call} did not succeed (got {v!r})")
    if ck_kv.get("read_text") != "planted":
        missing.append(f"{label}: keys control did not read planted key (got {ck_kv.get('read_text')!r})")
    if ck.get("planted_after") != "changed":
        missing.append(
            f"{label}: keys control did not update planted key (after={ck.get('planted_after')!r})"
        )
    _check_required_neighbours_in_control(
        ck_kv, EXPECTED_KEY_NEIGHBOURS[width], f"{label}.keys", missing
    )


def _check_doorway_keys_control_block(
    dk: Any,
    label: str,
    missing: list[str],
    *,
    require_handoff: bool = False,
) -> None:
    if not isinstance(dk, dict) or not dk.get("ok"):
        missing.append(f"{label}: doorway keys.c control missing or failed to execute")
        return
    if require_handoff and dk.get("handoff_ok") is not True:
        missing.append(f"{label}: open helper handoff_ok missing on doorway_keys control")
    dk_kv = _kv(dk)
    for call in KEY_CALLS:
        v = dk_kv.get(call)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            missing.append(f"{label}: doorway_keys control {call} did not succeed (got {v!r})")
    if "planted" not in str(dk.get("stdout", "")):
        missing.append(f"{label}: doorway_keys control stdout did not read 'planted'")
    if dk.get("planted_after") != "changed":
        missing.append(
            f"{label}: doorway_keys control did not update planted key (after={dk.get('planted_after')!r})"
        )


def _check_wall_sockets_control_block(
    cs: Any,
    width: str,
    env: dict[str, Any],
    label: str,
    missing: list[str],
    notes: list[str],
    *,
    require_handoff: bool = False,
) -> None:
    if not isinstance(cs, dict) or not cs.get("ok"):
        missing.append(f"{label}: wall-sockets control missing or failed to execute")
        return
    if require_handoff and cs.get("handoff_ok") is not True:
        missing.append(f"{label}: open helper handoff_ok missing on wall-sockets control")
    cs_kv = _kv(cs)
    for call in ALLOWED_WALL_SOCKETS:
        if cs_kv.get(call) != 0:
            missing.append(f"{label}: allowed socket control {call} failed (got {cs_kv.get(call)!r})")
    for call in FORBIDDEN_WALL_SOCKETS:
        if cs_kv.get(call) != 0:
            missing.append(
                f"{label}: forbidden socket control {call} did not open (got {cs_kv.get(call)!r})"
            )
    if width == "64-bit":
        for call in FORBIDDEN_WALL_UPPER_64:
            if cs_kv.get(call) != 0:
                missing.append(
                    f"{label}: upper-half socket control {call} did not open (got {cs_kv.get(call)!r})"
                )
    pair_eopnotsupp = False
    for call in FORBIDDEN_WALL_PAIRS:
        v = cs_kv.get(call)
        if v == EOPNOTSUPP:
            pair_eopnotsupp = True
        elif v != 0:
            missing.append(f"{label}: socketpair control {call} unexpected result {v!r}")
    if pair_eopnotsupp:
        notes.append(
            "forbidden socketpair families (AF_VSOCK/AF_ALG/AF_NETLINK) return EOPNOTSUPP (-95) without our list because the kernel has no such pairs, and EAFNOSUPPORT (-97) under WALL_FILTER"
        )
    if cs_kv.get("io_uring_setup") != 0:
        missing.append(
            f"{label}: io_uring_setup control did not open a ring (got {cs_kv.get('io_uring_setup')!r}, "
            f"io_uring_disabled={env.get('io_uring_disabled')!r})"
        )
    _check_required_neighbours_in_control(
        cs_kv, EXPECTED_WALL_SOCK_NEIGHBOURS[width], f"{label}.wall_sockets", missing
    )


def evaluate_wall_controls(
    width: str,
    width_data: dict[str, Any],
    env: dict[str, Any],
) -> tuple[bool, list[str], list[str]]:
    """Checks outside controls for the wall list. Missing controls mark the row 'not tested'."""
    missing: list[str] = []
    notes: list[str] = []
    if not isinstance(width_data, dict):
        return False, [f"{width} data missing"], notes
    info = width_data.get("info") or {}
    if not isinstance(info, dict) or not info.get("ok"):
        err = info.get("os_error") or info.get("stderr") or "binary did not run" if isinstance(info, dict) else "missing"
        missing.append(f"{width} probe did not execute: {err}")
        return False, missing, notes

    expected_bits = 64 if width == "64-bit" else 32
    expected_arch = "aarch64" if width == "64-bit" else "arm"
    if _kv(info).get("bits") != expected_bits:
        missing.append(f"{width} probe reported bits={_kv(info).get('bits')!r} instead of {expected_bits}")
    if _kv(info).get("arch") != expected_arch:
        missing.append(f"{width} probe reported arch={_kv(info).get('arch')!r} instead of {expected_arch!r}")

    ctrl = width_data.get("control")
    if not isinstance(ctrl, dict):
        missing.append(f"{width} outside control block missing")
        return False, missing, notes

    _check_keys_control_block(ctrl.get("keys"), width, "outside", missing)
    _check_doorway_keys_control_block(ctrl.get("doorway_keys"), "outside", missing)
    _check_wall_sockets_control_block(ctrl.get("wall_sockets"), width, env, "outside", missing, notes)

    cm_plain = ctrl.get("mounts_plain")
    cm_ns = ctrl.get("mounts_ns")
    if not isinstance(cm_plain, dict) or not cm_plain.get("ok") or _kv(cm_plain).get("open_tree_plain") != 0:
        missing.append(
            f"open_tree plain control did not succeed outside (got {_kv(cm_plain).get('open_tree_plain')!r})"
        )
    else:
        _check_required_neighbours_in_control(
            _kv(cm_plain), EXPECTED_MOUNT_NEIGHBOURS, "outside.mounts_plain", missing
        )

    if not isinstance(cm_ns, dict) or not cm_ns.get("ok"):
        missing.append("mounts control in mount namespace missing or failed to execute")
    else:
        cm_ns_kv = _kv(cm_ns)
        for call in ("open_tree_clone", "fsopen", "fspick"):
            if cm_ns_kv.get(call) != 0:
                missing.append(f"mount control {call} did not succeed outside (got {cm_ns_kv.get(call)!r})")
        ota = cm_ns_kv.get("open_tree_attr")
        if _kernel_at_least(str(env.get("release", "")), 6, 15):
            if ota != 0:
                missing.append(f"open_tree_attr control did not succeed on Linux >= 6.15 (got {ota!r})")
        else:
            if ota not in (0, ENOSYS):
                missing.append(f"open_tree_attr control unexpected result on pre-6.15 kernel (got {ota!r})")
            elif ota == ENOSYS:
                notes.append(
                    f"kernel {env.get('release', '')} < 6.15: open_tree_attr (467) returns ENOSYS without the list and EPERM under WALL_FILTER"
                )
        _check_required_neighbours_in_control(
            cm_ns_kv, EXPECTED_MOUNT_NEIGHBOURS, "outside.mounts_ns", missing
        )

    return len(missing) == 0, missing, notes


def evaluate_yard_controls(
    width: str,
    width_data: dict[str, Any],
    open_yard: Any,
    env: dict[str, Any],
) -> tuple[bool, list[str], list[str], list[str]]:
    """Checks in-yard controls using `sandyard-wall-open` + `bubblewrap` (no seccomp refusals).

    Returns `(controls_ok, missing_controls, notes, not_tested_in_yard)`.
    Any mount call that returns EPERM (-1) even in `sandyard-wall-open` cannot be proved by the
    yard row and is listed in `not_tested_in_yard`.
    """
    missing: list[str] = []
    notes: list[str] = []
    not_tested_in_yard: list[str] = []

    info = width_data.get("info") if isinstance(width_data, dict) else None
    if not isinstance(info, dict) or not info.get("ok"):
        err = info.get("os_error") or info.get("stderr") or "binary did not run" if isinstance(info, dict) else "missing"
        missing.append(f"{width} probe did not execute: {err}")
        return False, missing, notes, not_tested_in_yard

    if not isinstance(open_yard, dict) or not open_yard:
        missing.append(f"in-yard control (open_wall_bwrap.{width}) missing")
        return False, missing, notes, not_tested_in_yard

    _check_keys_control_block(
        open_yard.get("keys"), width, "in-yard open helper", missing, require_handoff=True
    )
    _check_doorway_keys_control_block(
        open_yard.get("doorway_keys"), "in-yard open helper", missing, require_handoff=True
    )
    _check_wall_sockets_control_block(
        open_yard.get("wall_sockets"),
        width,
        env,
        "in-yard open helper",
        missing,
        notes,
        require_handoff=True,
    )

    om = open_yard.get("mounts")
    if not isinstance(om, dict) or not om.get("ok"):
        missing.append("in-yard open helper mounts control missing or failed to execute")
    else:
        if om.get("handoff_ok") is not True:
            missing.append("in-yard open helper handoff_ok missing on mounts control")
        om_kv = _kv(om)
        if om_kv.get("open_tree_plain") != 0:
            missing.append(
                f"in-yard open helper open_tree_plain did not succeed (got {om_kv.get('open_tree_plain')!r})"
            )
        for call in ("open_tree_clone", "fsopen", "fspick"):
            v = om_kv.get(call)
            if v == EPERM:
                not_tested_in_yard.append(f"{call}: not tested in the yard, proved by the list alone")
            elif v != 0:
                missing.append(f"in-yard open helper {call} unexpected result {v!r}")
        ota = om_kv.get("open_tree_attr")
        if ota == EPERM:
            not_tested_in_yard.append("open_tree_attr: not tested in the yard, proved by the list alone")
        elif ota == ENOSYS and not _kernel_at_least(str(env.get("release", "")), 6, 15):
            notes.append(
                f"kernel {env.get('release', '')} < 6.15: open_tree_attr (467) returns ENOSYS in open yard and EPERM under sandyard-wall"
            )
        elif ota != 0:
            missing.append(f"in-yard open helper open_tree_attr unexpected result {ota!r}")
        _check_required_neighbours_in_control(
            om_kv, EXPECTED_MOUNT_NEIGHBOURS, "in-yard open helper.mounts", missing
        )

    pc = open_yard.get("proc_check")
    pc_out = str(pc.get("stdout", "")) if isinstance(pc, dict) else ""
    if (
        not isinstance(pc, dict)
        or not pc.get("ok")
        or pc.get("handoff_ok") is not True
        or "Seccomp:\t2" not in pc_out
        or "proc_keys denied" not in pc_out
    ):
        missing.append(
            f"in-yard open helper proc_check did not confirm bwrap+AppArmor+Seccomp (ok={pc.get('ok') if isinstance(pc, dict) else None})"
        )

    return len(missing) == 0, missing, notes, not_tested_in_yard


def evaluate_wall_subject(
    *,
    name: str,
    width: str,
    ctrl: dict[str, Any],
    subject: Any,
    controls_ok: bool,
    missing_controls: list[str],
    notes: list[str],
    not_tested_in_yard: list[str] | None = None,
    require_handoff: bool = False,
    check_mounts_ns: bool = True,
) -> RowVerdict:
    unproved = list(not_tested_in_yard or [])
    if not controls_ok:
        return RowVerdict(
            name=name,
            list_kind="wall",
            width=width,
            status="not tested",
            controls_ok=False,
            missing_controls=list(missing_controls),
            failures=[],
            notes=list(notes),
            not_tested_in_yard=unproved,
        )

    if not isinstance(subject, dict) or not subject:
        return RowVerdict(
            name=name,
            list_kind="wall",
            width=width,
            status="failed",
            controls_ok=True,
            missing_controls=[],
            failures=[f"{name}: subject results missing"],
            notes=list(notes),
            not_tested_in_yard=unproved,
        )

    failures: list[str] = []
    sk = subject.get("keys")
    if not isinstance(sk, dict) or not sk.get("ok"):
        rc = sk.get("returncode") if isinstance(sk, dict) else None
        err = sk.get("stderr", "").strip() if isinstance(sk, dict) else "missing"
        failures.append(f"keys probe missing or failed (rc={rc}, stderr={err!r})")
    else:
        sk_kv = _kv(sk)
        if require_handoff and sk.get("handoff_ok") is not True:
            failures.append("sandyard-wall doorway port handoff did not complete on keys run")
        for call in KEY_CALLS:
            if sk_kv.get(call) != ENOSYS:
                failures.append(f"keys.{call}: expected ENOSYS ({ENOSYS}), got {sk_kv.get(call)!r}")
        if sk_kv.get("read_text") not in ("", None):
            failures.append(f"keys.read_text leaked {sk_kv.get('read_text')!r}")
        if sk.get("planted_after") != "planted":
            failures.append(f"planted key was modified (after={sk.get('planted_after')!r})")
        _neighbours_match(_kv(ctrl.get("keys")), sk_kv, EXPECTED_KEY_NEIGHBOURS[width], "keys", failures)

    # `tests/doorway/keys.c` result is strictly required (not optional).
    dk = subject.get("doorway_keys")
    if not isinstance(dk, dict) or not dk.get("ok"):
        rc = dk.get("returncode") if isinstance(dk, dict) else None
        failures.append(f"doorway keys.c result missing or failed (rc={rc})")
    else:
        if require_handoff and dk.get("handoff_ok") is not True:
            failures.append("sandyard-wall doorway port handoff did not complete on doorway_keys run")
        dk_kv = _kv(dk)
        for call in KEY_CALLS:
            if dk_kv.get(call) != ENOSYS:
                failures.append(f"doorway_keys.{call}: expected {ENOSYS}, got {dk_kv.get(call)!r}")
        if dk.get("planted_after") != "planted":
            failures.append(f"doorway_keys modified planted key (after={dk.get('planted_after')!r})")

    ss = subject.get("wall_sockets")
    if not isinstance(ss, dict) or not ss.get("ok"):
        rc = ss.get("returncode") if isinstance(ss, dict) else None
        err = ss.get("stderr", "").strip() if isinstance(ss, dict) else "missing"
        failures.append(f"wall-sockets probe missing or failed (rc={rc}, stderr={err!r})")
    else:
        ss_kv = _kv(ss)
        if require_handoff and ss.get("handoff_ok") is not True:
            failures.append("sandyard-wall doorway port handoff did not complete on wall-sockets run")
        for call in ALLOWED_WALL_SOCKETS:
            if ss_kv.get(call) != 0:
                failures.append(f"allowed socket {call} failed under wall filter (got {ss_kv.get(call)!r})")
        for call in (*FORBIDDEN_WALL_SOCKETS, *FORBIDDEN_WALL_PAIRS):
            if ss_kv.get(call) != EAFNOSUPPORT:
                failures.append(
                    f"forbidden {call}: expected EAFNOSUPPORT ({EAFNOSUPPORT}), got {ss_kv.get(call)!r}"
                )
        if width == "64-bit":
            for call in FORBIDDEN_WALL_UPPER_64:
                if ss_kv.get(call) != EAFNOSUPPORT:
                    failures.append(
                        f"forbidden {call}: expected EAFNOSUPPORT ({EAFNOSUPPORT}), got {ss_kv.get(call)!r}"
                    )
        if ss_kv.get("io_uring_setup") != ENOSYS:
            failures.append(
                f"io_uring_setup: expected ENOSYS ({ENOSYS}), got {ss_kv.get('io_uring_setup')!r}"
            )
        _neighbours_match(
            _kv(ctrl.get("wall_sockets")),
            ss_kv,
            EXPECTED_WALL_SOCK_NEIGHBOURS[width],
            "wall_sockets",
            failures,
        )

    mounts_key = "mounts_ns" if check_mounts_ns else "mounts"
    sm = subject.get(mounts_key)
    if not isinstance(sm, dict) or not sm.get("ok"):
        rc = sm.get("returncode") if isinstance(sm, dict) else None
        err = sm.get("stderr", "").strip() if isinstance(sm, dict) else "missing"
        failures.append(f"{mounts_key} probe missing or failed (rc={rc}, stderr={err!r})")
    else:
        if require_handoff and sm.get("handoff_ok") is not True:
            failures.append("sandyard-wall doorway port handoff did not complete on mounts run")
        sm_kv = _kv(sm)
        for call in MOUNT_CALLS:
            if sm_kv.get(call) != EPERM:
                failures.append(f"{mounts_key}.{call}: expected EPERM ({EPERM}), got {sm_kv.get(call)!r}")
        ctrl_m = ctrl.get("mounts_ns") if check_mounts_ns else ctrl.get("mounts")
        _neighbours_match(_kv(ctrl_m), sm_kv, EXPECTED_MOUNT_NEIGHBOURS, mounts_key, failures)

    if require_handoff:
        pc = subject.get("proc_check")
        pc_out = str(pc.get("stdout", "")) if isinstance(pc, dict) else ""
        if (
            not isinstance(pc, dict)
            or not pc.get("ok")
            or pc.get("handoff_ok") is not True
            or "Seccomp:\t2" not in pc_out
            or "proc_keys denied" not in pc_out
        ):
            failures.append(
                f"sandyard-wall proc check did not confirm Seccomp: 2 and /proc/keys denied (ok={pc.get('ok') if isinstance(pc, dict) else None}, stdout={pc_out!r})"
            )

    return RowVerdict(
        name=name,
        list_kind="wall",
        width=width,
        status="passed" if not failures else "failed",
        controls_ok=True,
        missing_controls=[],
        failures=failures,
        notes=list(notes),
        not_tested_in_yard=unproved,
    )


def evaluate_sockets_controls(width: str, width_data: Any) -> tuple[bool, list[str]]:
    missing: list[str] = []
    if not isinstance(width_data, dict):
        return False, [f"{width} data missing"]
    info = width_data.get("info")
    if not isinstance(info, dict) or not info.get("ok"):
        err = info.get("os_error") or info.get("stderr") or "binary did not run" if isinstance(info, dict) else "missing"
        missing.append(f"{width} probe did not execute: {err}")
        return False, missing

    ctrl = (width_data.get("control") or {}).get("unix_sockets") if isinstance(width_data.get("control"), dict) else None
    if not isinstance(ctrl, dict) or not ctrl.get("ok"):
        missing.append("unix-sockets control missing or failed to execute")
        return False, missing
    kv = _kv(ctrl)
    for call in (*UNIX_REFUSED_CALLS, *UNIX_ALLOWED_CALLS):
        if kv.get(call) != 0:
            missing.append(f"unix-sockets control {call} did not succeed outside (got {kv.get(call)!r})")
    arrived = ctrl.get("arrived") or {}
    if arrived.get("stream", 0) < 1 or arrived.get("seqpacket", 0) < 1 or arrived.get("dgram", 0) < 4:
        missing.append(
            f"unix-sockets control listeners did not receive expected messages (arrived={arrived!r})"
        )
    _check_required_neighbours_in_control(
        kv, EXPECTED_UNIX_SOCK_NEIGHBOURS[width], "outside.unix_sockets", missing
    )
    return len(missing) == 0, missing


def evaluate_sockets_subject(
    *,
    name: str,
    width: str,
    ctrl_unix: dict[str, Any],
    subject_unix: Any,
    controls_ok: bool,
    missing_controls: list[str],
) -> RowVerdict:
    if not controls_ok:
        return RowVerdict(
            name=name,
            list_kind="sockets",
            width=width,
            status="not tested",
            controls_ok=False,
            missing_controls=list(missing_controls),
            failures=[],
            notes=[],
        )

    failures: list[str] = []
    if not isinstance(subject_unix, dict) or not subject_unix.get("ok"):
        rc = subject_unix.get("returncode") if isinstance(subject_unix, dict) else None
        err = subject_unix.get("stderr", "").strip() if isinstance(subject_unix, dict) else "missing"
        failures.append(f"unix-sockets probe missing or failed (rc={rc}, stderr={err!r})")
    else:
        kv = _kv(subject_unix)
        for call in UNIX_REFUSED_CALLS:
            if kv.get(call) != EACCES:
                failures.append(f"unix_sockets.{call}: expected EACCES ({EACCES}), got {kv.get(call)!r}")
        for call in UNIX_ALLOWED_CALLS:
            if kv.get(call) != 0:
                failures.append(f"allowed {call} failed under sockets filter (got {kv.get(call)!r})")
        arrived = subject_unix.get("arrived")
        if arrived != {"stream": 0, "seqpacket": 0, "dgram": 0}:
            failures.append(f"listening Unix sockets received traffic under filter: {arrived!r}")
        _neighbours_match(
            _kv(ctrl_unix), kv, EXPECTED_UNIX_SOCK_NEIGHBOURS[width], "unix_sockets", failures
        )

    return RowVerdict(
        name=name,
        list_kind="sockets",
        width=width,
        status="passed" if not failures else "failed",
        controls_ok=True,
        missing_controls=[],
        failures=failures,
        notes=[],
    )


def evaluate_red_check(
    width: str,
    width_data: dict[str, Any],
    open_yard: Any,
) -> dict[str, Any]:
    """Verifies the F187 red build (lists alone) and open-list helper (in yard) turn the judge red."""
    issues: list[str] = []
    red = width_data.get("red_lists_alone") if isinstance(width_data, dict) else None
    ctrl = width_data.get("control") if isinstance(width_data, dict) else None
    if not isinstance(red, dict) or not isinstance(ctrl, dict):
        return {
            "width": width,
            "turned_red": False,
            "key_opened": False,
            "forbidden_sockets_opened": False,
            "unix_sockets_opened": False,
            "yard_open_turned_red": False,
            "wall_failures_triggered": 0,
            "sockets_failures_triggered": 0,
            "yard_failures_triggered": 0,
            "issues": ["red_lists_alone or control missing"],
        }

    # 1. Faulty WALL_FILTER (only Arm names added, PC numbers kept) must leave keys & sockets open.
    rwk = red.get("wall_keys") or {}
    rwk_kv = _kv(rwk)
    rws = red.get("wall_sockets") or {}
    rws_kv = _kv(rws)
    key_opened = (
        bool(rwk.get("ok"))
        and rwk_kv.get("read_text") == "planted"
        and rwk.get("planted_after") == "changed"
        and all(isinstance(rwk_kv.get(c), int) and rwk_kv.get(c) >= 0 for c in KEY_CALLS)
    )
    if not key_opened:
        issues.append(
            f"{width} faulty wall filter did not open planted key (read_text={rwk_kv.get('read_text')!r}, after={rwk.get('planted_after')!r})"
        )

    sockets_opened = bool(rws.get("ok")) and all(rws_kv.get(c) == 0 for c in FORBIDDEN_WALL_SOCKETS)
    if not sockets_opened:
        got = {c: rws_kv.get(c) for c in FORBIDDEN_WALL_SOCKETS}
        issues.append(f"{width} faulty wall filter did not open forbidden sockets: {got}")

    fake_subject = {
        "keys": rwk,
        "doorway_keys": (width_data.get("wall_alone") or {}).get("doorway_keys") or {},
        "wall_sockets": rws,
        "mounts_ns": (width_data.get("wall_alone") or {}).get("mounts_ns") or {},
    }
    eval_wall = evaluate_wall_subject(
        name=f"red-wall-{width}",
        width=width,
        ctrl=ctrl,
        subject=fake_subject,
        controls_ok=True,
        missing_controls=[],
        notes=[],
    )
    if eval_wall.status != "failed":
        issues.append(f"{width} wall evaluator did not turn red on faulty build (status={eval_wall.status})")

    # 2. Faulty SOCKETS_FILTER must leave AF_UNIX sockets open and reach outside listeners.
    rsu = red.get("unix_sockets") or {}
    rsu_kv = _kv(rsu)
    unix_opened = (
        bool(rsu.get("ok"))
        and all(rsu_kv.get(c) == 0 for c in ("unix_stream", "unix_seqpacket", "unix_dgram", "unix_raw"))
        and (rsu.get("arrived") or {}).get("stream", 0) >= 1
    )
    if not unix_opened:
        issues.append(
            f"{width} faulty sockets filter did not open AF_UNIX sockets (kv={rsu_kv}, arrived={rsu.get('arrived')})"
        )
    eval_sock = evaluate_sockets_subject(
        name=f"red-sockets-{width}",
        width=width,
        ctrl_unix=ctrl.get("unix_sockets") or {},
        subject_unix=rsu,
        controls_ok=True,
        missing_controls=[],
    )
    if eval_sock.status != "failed":
        issues.append(f"{width} sockets evaluator did not turn red on faulty build (status={eval_sock.status})")

    # 3. In-yard red check: `sandyard-wall-open` + `bubblewrap` must turn the yard evaluator RED.
    yard_failures = 0
    yard_turned_red = False
    if isinstance(open_yard, dict) and open_yard:
        eval_yard = evaluate_wall_subject(
            name=f"red-yard-open-{width}",
            width=width,
            ctrl=open_yard,
            subject=open_yard,
            controls_ok=True,
            missing_controls=[],
            notes=[],
            require_handoff=True,
            check_mounts_ns=False,
        )
        yard_failures = len(eval_yard.failures)
        yard_turned_red = eval_yard.status == "failed" and yard_failures > 0
        if not yard_turned_red:
            issues.append(f"{width} yard evaluator did not turn red on open-list helper")
    else:
        issues.append(f"{width} open_wall_bwrap missing for in-yard red check")

    return {
        "width": width,
        "turned_red": len(issues) == 0,
        "key_opened": key_opened,
        "forbidden_sockets_opened": sockets_opened,
        "unix_sockets_opened": unix_opened,
        "yard_open_turned_red": yard_turned_red,
        "wall_failures_triggered": len(eval_wall.failures),
        "sockets_failures_triggered": len(eval_sock.failures),
        "yard_failures_triggered": yard_failures,
        "issues": issues,
    }


def format_raw_lines(data: dict[str, Any]) -> list[str]:
    """Formats compact, traceable `RAW ...` lines for every recorded block."""
    def short(block: Any) -> Any:
        if not isinstance(block, dict):
            return block
        if "kv" in block:
            out = {
                k: v
                for k, v in block.items()
                if k in ("ok", "returncode", "planted_after", "arrived", "handoff_ok", "os_error", "os_errno")
            }
            out["kv"] = block["kv"]
            if not block.get("ok"):
                out["stderr"] = str(block.get("stderr", ""))[:200]
            return out
        return {k: short(v) for k, v in block.items()}

    lines: list[str] = []
    for part in ("widths", "wall_bwrap", "open_wall_bwrap", "red_wall_bwrap"):
        section = data.get(part)
        if not isinstance(section, dict):
            continue
        for width, blocks in section.items():
            if not isinstance(blocks, dict):
                lines.append(f"RAW {part} {width} {json.dumps(blocks, sort_keys=True)}")
                continue
            for name, block in blocks.items():
                if name in ("control", "wall_alone", "sockets_alone", "red_lists_alone") and isinstance(
                    block, dict
                ):
                    for sub_name, sub_block in block.items():
                        lines.append(
                            f"RAW {part} {width} {name} {sub_name} {json.dumps(short(sub_block), sort_keys=True)}"
                        )
                elif name == "proc_check" and isinstance(block, dict):
                    lines.append(
                        f"RAW {part} {width} proc_check {json.dumps({'ok': block.get('ok'), 'handoff_ok': block.get('handoff_ok'), 'stdout': block.get('stdout')}, sort_keys=True)}"
                    )
                else:
                    lines.append(
                        f"RAW {part} {width} {name} {json.dumps(short(block), sort_keys=True)}"
                    )
    lines.append(f"RAW env {json.dumps(data.get('env'), sort_keys=True)}")
    lines.append(f"RAW guest_cleanup {json.dumps(data.get('guest_cleanup'), sort_keys=True)}")
    lines.append(f"RAW host_cleanup {json.dumps(data.get('host_cleanup'), sort_keys=True)}")
    return lines


def judge_results(
    data: dict[str, Any],
    *,
    check_product_calls: bool = True,
) -> dict[str, Any]:
    product_issues: list[str] = []
    if check_product_calls:
        try:
            verify_product_calls_covered()
        except Exception as exc:
            product_issues.append(str(exc))

    env = data.get("env")
    env_issues = evaluate_env(env)
    env_dict = env if isinstance(env, dict) else {}

    widths = data.get("widths") if isinstance(data.get("widths"), dict) else {}
    wall_bwrap = data.get("wall_bwrap") if isinstance(data.get("wall_bwrap"), dict) else {}
    open_wall_bwrap = data.get("open_wall_bwrap") if isinstance(data.get("open_wall_bwrap"), dict) else {}

    rows: list[RowVerdict] = []
    red_checks: list[dict[str, Any]] = []

    for width in ("64-bit", "32-bit"):
        wdata = widths.get(width) if isinstance(widths.get(width), dict) else {}
        ctrl = wdata.get("control") if isinstance(wdata.get("control"), dict) else {}
        open_yard = open_wall_bwrap.get(width) if isinstance(open_wall_bwrap.get(width), dict) else {}

        wall_ctrl_ok, wall_missing, wall_notes = evaluate_wall_controls(width, wdata, env_dict)
        rows.append(
            evaluate_wall_subject(
                name=f"wall-list-{width}",
                width=width,
                ctrl=ctrl,
                subject=wdata.get("wall_alone"),
                controls_ok=wall_ctrl_ok,
                missing_controls=wall_missing,
                notes=wall_notes,
            )
        )

        sock_ctrl_ok, sock_missing = evaluate_sockets_controls(width, wdata)
        sock_subj = (wdata.get("sockets_alone") or {}).get("unix_sockets") if isinstance(
            wdata.get("sockets_alone"), dict
        ) else None
        rows.append(
            evaluate_sockets_subject(
                name=f"sockets-list-{width}",
                width=width,
                ctrl_unix=ctrl.get("unix_sockets") if isinstance(ctrl.get("unix_sockets"), dict) else {},
                subject_unix=sock_subj,
                controls_ok=sock_ctrl_ok,
                missing_controls=sock_missing,
            )
        )

        yard_ctrl_ok, yard_missing, yard_notes, yard_unproved = evaluate_yard_controls(
            width, wdata, open_yard, env_dict
        )
        rows.append(
            evaluate_wall_subject(
                name=f"sandyard-wall-bwrap-{width}",
                width=width,
                ctrl=open_yard,
                subject=wall_bwrap.get(width),
                controls_ok=yard_ctrl_ok,
                missing_controls=yard_missing,
                notes=yard_notes,
                not_tested_in_yard=yard_unproved,
                require_handoff=True,
                check_mounts_ns=False,
            )
        )

        if wall_ctrl_ok and sock_ctrl_ok and yard_ctrl_ok:
            red_checks.append(evaluate_red_check(width, wdata, open_yard))
        else:
            red_checks.append(
                {
                    "width": width,
                    "turned_red": False,
                    "key_opened": False,
                    "forbidden_sockets_opened": False,
                    "unix_sockets_opened": False,
                    "yard_open_turned_red": False,
                    "wall_failures_triggered": 0,
                    "sockets_failures_triggered": 0,
                    "yard_failures_triggered": 0,
                    "issues": ["skipped because required controls did not pass"],
                }
            )

    cleanup_issues = evaluate_cleanup(data.get("guest_cleanup"), data.get("host_cleanup"))

    all_rows_passed = all(r.status == "passed" for r in rows)
    any_not_tested = any(r.status == "not tested" for r in rows)
    all_red_ok = all(rc["turned_red"] for rc in red_checks)
    passed = (
        all_rows_passed
        and all_red_ok
        and not env_issues
        and not cleanup_issues
        and not product_issues
    )

    image = data.get("image") if isinstance(data.get("image"), dict) else {}
    raw_cpu = image.get("cpu")
    emulated_cpu = raw_cpu.strip() if isinstance(raw_cpu, str) and raw_cpu.strip() else None
    raw_memory_mb = image.get("memory_mb")
    emulated_memory_mb = (
        raw_memory_mb
        if isinstance(raw_memory_mb, int) and not isinstance(raw_memory_mb, bool) and raw_memory_mb > 0
        else None
    )
    if emulated_memory_mb is None:
        memory_limit = (
            "memory: software TCG emulation with a synthetic guest cannot measure real memory budgets or OOM behaviour"
        )
    elif emulated_memory_mb % 1024 == 0:
        memory_limit = (
            f"memory: software TCG emulation with a synthetic {emulated_memory_mb // 1024} GiB "
            f"({emulated_memory_mb} MiB) guest cannot measure real memory budgets or OOM behaviour"
        )
    else:
        memory_limit = (
            f"memory: software TCG emulation with a synthetic {emulated_memory_mb} MiB guest "
            "cannot measure real memory budgets or OOM behaviour"
        )
    cpu_desc = f"emulated {emulated_cpu} CPU" if emulated_cpu is not None else "emulated Arm64 CPU"

    return {
        "passed": passed,
        "server_rental_allowed": not any_not_tested and passed,
        "env": env_dict,
        "env_issues": env_issues,
        "product_issues": product_issues,
        "rows": [r.__dict__ for r in rows],
        "red_checks": red_checks,
        "red_wall_bwrap_observation": data.get("red_wall_bwrap") or {},
        "cleanup_issues": cleanup_issues,
        "emulation_limits": [
            "time: software TCG emulation cannot measure start times, timeouts, or throughput",
            memory_limit,
            f"rented processor: the {cpu_desc} runs both 64-bit and 32-bit Arm, whereas the rented Arm64 server runs 64-bit only and must be proven separately",
            "starter sockets list scope: SOCKETS_FILTER is tried alone, never inside a bubblewrap yard and never stacked together with WALL_FILTER",
            "no nono: nono is not installed or executed in this emulation suite",
            "single kernel and page size: only Ubuntu 24.04 kernel 6.8 with 4 KiB pages was tested here",
            "rental gate scope: server_rental_allowed reflects only this emulation gate; renting the server also requires the remaining pre-server checks and owner approval",
        ],
    }


def render_markdown(verdict: dict[str, Any]) -> str:
    env = verdict.get("env") or {}
    lines = [
        "# Arm64 Emulation Report (64-bit and 32-bit Arm seccomp lists)",
        "",
        f"- Overall verdict: **{'PASS' if verdict['passed'] else 'FAIL'}**",
        f"- Guest OS: `{env.get('os_pretty', 'unknown')}` (`{env.get('machine', 'unknown')}`, kernel `{env.get('release', 'unknown')}`, page size `{env.get('page_size', 'unknown')}` bytes)",
        f"- Kernel 32-bit compat: `{env.get('config_compat', 'unknown')}`",
        f"- `kernel.apparmor_restrict_unprivileged_userns`: `{env.get('apparmor_restrict_unprivileged_userns', 'unknown')}`",
        f"- `kernel.io_uring_disabled`: `{env.get('io_uring_disabled', 'unknown')}`",
        f"- `bubblewrap`: `{env.get('bwrap_version', 'unknown')}`",
        "",
    ]
    if verdict.get("env_issues"):
        lines.append("## Environment Check Failures")
        lines.append("")
        for issue in verdict["env_issues"]:
            lines.append(f"- FAIL: {issue}")
        lines.append("")
    if verdict.get("product_issues"):
        lines.append("## Product Call-List Coverage Failures")
        lines.append("")
        for issue in verdict["product_issues"]:
            lines.append(f"- FAIL: {issue}")
        lines.append("")

    lines.extend(
        [
            "## Four List Results and Wall Helper with Bubblewrap",
            "",
            "| Case | List | Width | Controls | Result | Details |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for row in verdict["rows"]:
        ctrl_s = "ok" if row["controls_ok"] else "missing"
        details_parts = []
        if row["missing_controls"]:
            details_parts.append("missing controls: " + "; ".join(row["missing_controls"]))
        if row["failures"]:
            details_parts.append("failures: " + "; ".join(row["failures"]))
        if row.get("not_tested_in_yard"):
            details_parts.append("; ".join(row["not_tested_in_yard"]))
        if row["notes"]:
            details_parts.append("notes: " + "; ".join(row["notes"]))
        details = (
            " | ".join(details_parts)
            if details_parts
            else "all forbidden calls refused with exact errno, allowed calls and neighbours unchanged"
        )
        lines.append(
            f"| {row['name']} | {row['list_kind']} | {row['width']} | {ctrl_s} | **{row['status']}** | {details} |"
        )

    lines.extend(
        [
            "",
            "## Red Check (Planted Fault and Open-List Yard Helper)",
            "",
            "| Width | Key opened | Forbidden sockets opened | AF_UNIX opened | Open-list yard turned red | Evaluator turned red | Details |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for rc in verdict["red_checks"]:
        detail = (
            "; ".join(rc["issues"])
            if rc["issues"]
            else (
                f"wall triggered {rc['wall_failures_triggered']} failures, "
                f"sockets triggered {rc['sockets_failures_triggered']} failures, "
                f"open-list yard triggered {rc['yard_failures_triggered']} failures"
            )
        )
        lines.append(
            f"| {rc['width']} | {rc['key_opened']} | {rc['forbidden_sockets_opened']} | "
            f"{rc['unix_sockets_opened']} | {rc['yard_open_turned_red']} | **{rc['turned_red']}** | {detail} |"
        )

    obs = verdict.get("red_wall_bwrap_observation") or {}
    if obs:
        lines.extend(["", "### Observation: `sandyard-wall-faulty` with Bubblewrap", ""])
        for width in ("64-bit", "32-bit"):
            entry = obs.get(width) or {}
            k = entry.get("keys") or {}
            stderr_preview = str(k.get("stderr", "")).strip().splitlines()
            first_err = stderr_preview[0] if stderr_preview else ""
            lines.append(
                f"- {width}: `ok={k.get('ok')}`, `rc={k.get('returncode')}`, `planted_after={k.get('planted_after')!r}`, `stderr={first_err!r}`"
            )

    lines.extend(["", "## Cleanup", ""])
    if verdict["cleanup_issues"]:
        for item in verdict["cleanup_issues"]:
            lines.append(f"- FAIL: {item}")
    else:
        lines.append(
            "- Clean: no leftover guest processes, AppArmor rules, `/usr/lib/sandyard`, host QEMU processes, open ports, or ephemeral VM folders."
        )

    lines.extend(["", "## What Emulation Cannot Show", ""])
    for lim in verdict["emulation_limits"]:
        lines.append(f"- {lim}")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Judge Arm64 emulation results.json.")
    parser.add_argument("results_json", type=Path)
    parser.add_argument("--report-out", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    data = json.loads(args.results_json.read_text(encoding="utf-8"))
    verdict = judge_results(data)
    md = render_markdown(verdict)
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(md, encoding="utf-8")
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    sys.stdout.write(md)
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
