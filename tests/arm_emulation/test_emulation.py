#!/usr/bin/env python3
"""Fast unit tests for the Arm64 emulation runner, image checksum verifier, product-list coverage,
and strict verdict judge.

Runs in under one second without QEMU, cross-compilers, or network access.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import guest_suite
import judge
import machine
import run as arm_run


class GuestCleanup(unittest.TestCase):
    def test_a_failed_pgrep_is_not_nothing_left(self) -> None:
        for code, out, err, said in [(1, "", "", ""), (0, "7 bwrap\n", "", "7 bwrap"), (0, "", "", "pgrep ended with 0: "),
                                     (2, "", "bad pattern", "pgrep ended with 2: bad pattern"), (-9, "", "", "pgrep ended with -9: ")]:
            done = subprocess.CompletedProcess([], code, out, err)
            with mock.patch.object(guest_suite.subprocess, "run", return_value=done):
                self.assertEqual(guest_suite.leftover_processes(), said)


def make_passing_results() -> dict:
    def ok_keys_ctrl(*, handoff: bool = False) -> dict:
        d = {
            "ok": True,
            "returncode": 0,
            "planted_after": "changed",
            "stdout": "join 100\nlink 0\nfind 200\nrequest 200\nread 7\nplanted\nupdate 0\nadd 200\n",
            "kv": {
                "join": 100,
                "link": 0,
                "find": 200,
                "request": 200,
                "read": 7,
                "read_text": "planted",
                "update": 0,
                "add": 200,
                "n_key_lo": -22,
                "n_key_hi": -22,
            },
        }
        if handoff:
            d["handoff_ok"] = True
        return d

    def ok_keys_blocked() -> dict:
        return {
            "ok": True,
            "returncode": 0,
            "handoff_ok": True,
            "planted_after": "planted",
            "stdout": "join -38\nlink -38\nfind -38\nrequest -38\nread -38\n\nupdate -38\nadd -38\n",
            "kv": {
                "join": -38,
                "link": -38,
                "find": -38,
                "request": -38,
                "read": -38,
                "read_text": "",
                "update": -38,
                "add": -38,
                "n_key_lo": -22,
                "n_key_hi": -22,
            },
        }

    def ok_wall_sock_ctrl(is_64: bool, *, handoff: bool = False) -> dict:
        kv = {
            "sock_unix_stream": 0,
            "sock_inet_stream": 0,
            "sock_inet6_stream": 0,
            "pair_unix_stream": 0,
            "pair_unix_seqpacket": 0,
            "pair_unix_dgram": 0,
            "pair_unix_raw": 0,
            "sock_vsock": 0,
            "sock_alg": 0,
            "sock_netlink": 0,
            "pair_vsock": -95,
            "pair_alg": -95,
            "pair_netlink": -95,
            "io_uring_setup": 0,
            "n_424": -9,
            "n_426": -9,
            "n_427": -9,
            "n_sock_lo": -22,
            "n_sock_hi": -9,
        }
        if is_64:
            kv["sock_vsock_upper"] = 0
            kv["sock_alg_upper"] = 0
            kv["sock_netlink_upper"] = 0
        else:
            kv["n_pair_lo"] = -9
            kv["n_pair_hi"] = -9
            kv["n_arm_cacheflush"] = 0
        d: dict = {"ok": True, "returncode": 0, "kv": kv}
        if handoff:
            d["handoff_ok"] = True
        return d

    def ok_wall_sock_blocked(is_64: bool) -> dict:
        kv = {
            "sock_unix_stream": 0,
            "sock_inet_stream": 0,
            "sock_inet6_stream": 0,
            "pair_unix_stream": 0,
            "pair_unix_seqpacket": 0,
            "pair_unix_dgram": 0,
            "pair_unix_raw": 0,
            "sock_vsock": -97,
            "sock_alg": -97,
            "sock_netlink": -97,
            "pair_vsock": -97,
            "pair_alg": -97,
            "pair_netlink": -97,
            "io_uring_setup": -38,
            "n_424": -9,
            "n_426": -9,
            "n_427": -9,
            "n_sock_lo": -22,
            "n_sock_hi": -9,
        }
        if is_64:
            kv["sock_vsock_upper"] = -97
            kv["sock_alg_upper"] = -97
            kv["sock_netlink_upper"] = -97
        else:
            kv["n_pair_lo"] = -9
            kv["n_pair_hi"] = -9
            kv["n_arm_cacheflush"] = 0
        return {"ok": True, "returncode": 0, "handoff_ok": True, "kv": kv}

    def ok_mounts_ctrl(in_ns: bool, *, handoff: bool = False) -> dict:
        d: dict = {
            "ok": True,
            "returncode": 0,
            "kv": {
                "open_tree_plain": 0,
                "open_tree_clone": 0 if in_ns else -1,
                "fsopen": 0 if in_ns else -1,
                "fspick": 0 if in_ns else -1,
                "open_tree_attr": -38,
                "n_429": -22,
                "n_431": -9,
                "n_432": -9,
                "n_434": -22,
            },
        }
        if handoff:
            d["handoff_ok"] = True
        return d

    def ok_mounts_blocked() -> dict:
        return {
            "ok": True,
            "returncode": 0,
            "handoff_ok": True,
            "kv": {
                "open_tree_plain": -1,
                "open_tree_clone": -1,
                "fsopen": -1,
                "fspick": -1,
                "open_tree_attr": -1,
                "n_429": -22,
                "n_431": -9,
                "n_432": -9,
                "n_434": -22,
            },
        }

    def ok_unix_ctrl(is_64: bool) -> dict:
        kv = {
            "unix_stream": 0,
            "unix_seqpacket": 0,
            "unix_dgram": 0,
            "unix_raw": 0,
            "pair_unix_stream": 0,
            "pair_unix_seqpacket": 0,
            "pair_unix_dgram": 0,
            "pair_unix_raw": 0,
            "sock_inet_stream": 0,
            "sock_inet6_stream": 0,
            "n_sock_lo": -22,
            "n_sock_hi": -9,
        }
        if not is_64:
            kv["n_pair_lo"] = -9
            kv["n_pair_hi"] = -9
            kv["n_arm_cacheflush"] = 0
        return {
            "ok": True,
            "returncode": 0,
            "arrived": {"stream": 1, "seqpacket": 1, "dgram": 4},
            "kv": kv,
        }

    def ok_unix_blocked(is_64: bool) -> dict:
        kv = {
            "unix_stream": -13,
            "unix_seqpacket": -13,
            "unix_dgram": -13,
            "unix_raw": -13,
            "pair_unix_stream": 0,
            "pair_unix_seqpacket": 0,
            "pair_unix_dgram": -13,
            "pair_unix_raw": -13,
            "sock_inet_stream": 0,
            "sock_inet6_stream": 0,
            "n_sock_lo": -22,
            "n_sock_hi": -9,
        }
        if not is_64:
            kv["n_pair_lo"] = -9
            kv["n_pair_hi"] = -9
            kv["n_arm_cacheflush"] = 0
        return {
            "ok": True,
            "returncode": 0,
            "arrived": {"stream": 0, "seqpacket": 0, "dgram": 0},
            "kv": kv,
        }

    def width_block(is_64: bool) -> dict:
        return {
            "width": "64-bit" if is_64 else "32-bit",
            "info": {
                "ok": True,
                "returncode": 0,
                "kv": {"arch": "aarch64" if is_64 else "arm", "bits": 64 if is_64 else 32},
            },
            "control": {
                "keys": ok_keys_ctrl(),
                "doorway_keys": ok_keys_ctrl(),
                "wall_sockets": ok_wall_sock_ctrl(is_64),
                "mounts_plain": ok_mounts_ctrl(False),
                "mounts_ns": ok_mounts_ctrl(True),
                "unix_sockets": ok_unix_ctrl(is_64),
            },
            "wall_alone": {
                "keys": ok_keys_blocked(),
                "doorway_keys": ok_keys_blocked(),
                "wall_sockets": ok_wall_sock_blocked(is_64),
                "mounts_plain": ok_mounts_blocked(),
                "mounts_ns": ok_mounts_blocked(),
            },
            "sockets_alone": {
                "unix_sockets": ok_unix_blocked(is_64),
            },
            "red_lists_alone": {
                "wall_keys": ok_keys_ctrl(),
                "wall_sockets": ok_wall_sock_ctrl(is_64),
                "unix_sockets": ok_unix_ctrl(is_64),
            },
        }

    def bwrap_block(is_64: bool) -> dict:
        return {
            "keys": ok_keys_blocked(),
            "doorway_keys": ok_keys_blocked(),
            "wall_sockets": ok_wall_sock_blocked(is_64),
            "mounts": ok_mounts_blocked(),
            "proc_check": {
                "ok": True,
                "handoff_ok": True,
                "returncode": 0,
                "stdout": "Seccomp:\t2\nSeccomp_filters:\t1\nproc_keys denied\n",
            },
        }

    def open_bwrap_block(is_64: bool) -> dict:
        return {
            "keys": ok_keys_ctrl(handoff=True),
            "doorway_keys": ok_keys_ctrl(handoff=True),
            "wall_sockets": ok_wall_sock_ctrl(is_64, handoff=True),
            "mounts": ok_mounts_ctrl(False, handoff=True),
            "proc_check": {
                "ok": True,
                "handoff_ok": True,
                "returncode": 0,
                "stdout": "Seccomp:\t2\nSeccomp_filters:\t1\nproc_keys denied\n",
            },
        }

    return {
        "env": {
            "os_id": "ubuntu",
            "os_version_id": "24.04",
            "os_pretty": "Ubuntu 24.04.5 LTS",
            "machine": "aarch64",
            "release": "6.8.0-155-generic",
            "page_size": 4096,
            "config_compat": "CONFIG_COMPAT=y",
            "io_uring_disabled": "0",
            "apparmor_restrict_unprivileged_userns": "1",
            "bwrap_version": "bubblewrap 0.9.0",
            "runner_info": {
                "target_arch": "aarch64",
                "native_arch": "0xc00000b7",
                "compat_arch": "0x40000028",
                "wall_len": 27,
                "sockets_len": 21,
            },
        },
        "widths": {
            "64-bit": width_block(True),
            "32-bit": width_block(False),
        },
        "wall_bwrap": {
            "64-bit": bwrap_block(True),
            "32-bit": bwrap_block(False),
        },
        "open_wall_bwrap": {
            "64-bit": open_bwrap_block(True),
            "32-bit": open_bwrap_block(False),
        },
        "guest_cleanup": {
            "sandyard_dir_gone": True,
            "apparmor_file_gone": True,
            "work_dir_gone": True,
            "apparmor_restrict_after": "1",
            "leftover_processes": "",
        },
        "host_cleanup": {
            "qemu_pid": 99999,
            "pid_gone": True,
            "ssh_port": 22222,
            "port_closed": True,
            "ephemeral_dir_removed": True,
        },
    }


def _delete_path(obj: dict, path: tuple[str, ...]) -> None:
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    del cur[path[-1]]


class JudgeTests(unittest.TestCase):
    def test_complete_passing_run_and_report_limits(self) -> None:
        data = make_passing_results()
        verdict = judge.judge_results(data)
        self.assertTrue(verdict["passed"], verdict)
        self.assertTrue(verdict["server_rental_allowed"])
        self.assertEqual([r["status"] for r in verdict["rows"]], ["passed"] * 6)
        self.assertTrue(all(rc["turned_red"] for rc in verdict["red_checks"]))
        self.assertTrue(all(rc["yard_open_turned_red"] for rc in verdict["red_checks"]))

        report = judge.render_markdown(verdict)
        self.assertIn("What Emulation Cannot Show", report)
        for phrase in (
            "time",
            "memory",
            "rented processor",
            "no nono",
            "starter sockets list",
            "4 kib",
            "not tested in the yard, proved by the list alone",
            "eopnotsupp",
        ):
            self.assertIn(phrase, report.lower())

        raw_lines = judge.format_raw_lines(data)
        self.assertTrue(any("open_wall_bwrap" in ln for ln in raw_lines))
        self.assertFalse(any(ln.startswith(("EV", "EVIDENCE")) for ln in raw_lines))

    def test_yard_row_marks_unproved_mounts_and_requires_open_helper_controls(self) -> None:
        verdict = judge.judge_results(make_passing_results())
        by_name = {r["name"]: r for r in verdict["rows"]}
        for width in ("64-bit", "32-bit"):
            row = by_name[f"sandyard-wall-bwrap-{width}"]
            self.assertEqual(row["status"], "passed")
            for call in ("open_tree_clone", "fsopen", "fspick"):
                self.assertIn(
                    f"{call}: not tested in the yard, proved by the list alone",
                    row["not_tested_in_yard"],
                )

        # If open_wall_bwrap cannot open a key, ring, socket, or plain open_tree, the yard row
        # must say "not tested" and fail the run.
        for block, key, bad_val in (
            ("keys", "add", -38),
            ("wall_sockets", "io_uring_setup", -1),
            ("wall_sockets", "sock_vsock", -97),
            ("mounts", "open_tree_plain", -1),
        ):
            data = make_passing_results()
            data["open_wall_bwrap"]["32-bit"][block]["kv"][key] = bad_val
            v = judge.judge_results(data)
            self.assertFalse(v["passed"], (block, key))
            self.assertFalse(v["server_rental_allowed"], (block, key))
            by_n = {r["name"]: r for r in v["rows"]}
            self.assertEqual(by_n["sandyard-wall-bwrap-32-bit"]["status"], "not tested")

    def test_removing_any_required_part_never_says_good(self) -> None:
        """Canonical completeness test: removing ANY required part makes passed=False."""
        required_paths: list[tuple[str, ...]] = [
            # Top-level sections
            ("env",),
            ("widths",),
            ("wall_bwrap",),
            ("open_wall_bwrap",),
            ("guest_cleanup",),
            ("host_cleanup",),
            # Env fields
            ("env", "machine"),
            ("env", "os_id"),
            ("env", "os_version_id"),
            ("env", "release"),
            ("env", "page_size"),
            ("env", "config_compat"),
            ("env", "apparmor_restrict_unprivileged_userns"),
            ("env", "io_uring_disabled"),
            ("env", "bwrap_version"),
            ("env", "runner_info"),
            ("env", "runner_info", "target_arch"),
            ("env", "runner_info", "wall_len"),
            ("env", "runner_info", "sockets_len"),
            # Guest and host cleanup keys
            ("guest_cleanup", "sandyard_dir_gone"),
            ("guest_cleanup", "apparmor_file_gone"),
            ("guest_cleanup", "work_dir_gone"),
            ("guest_cleanup", "apparmor_restrict_after"),
            ("guest_cleanup", "leftover_processes"),
            ("host_cleanup", "qemu_pid"),
            ("host_cleanup", "pid_gone"),
            ("host_cleanup", "ssh_port"),
            ("host_cleanup", "port_closed"),
            ("host_cleanup", "ephemeral_dir_removed"),
        ]

        for width in ("64-bit", "32-bit"):
            required_paths.extend(
                [
                    ("widths", width),
                    ("widths", width, "info"),
                    ("widths", width, "control"),
                    ("widths", width, "control", "keys"),
                    ("widths", width, "control", "doorway_keys"),
                    ("widths", width, "control", "wall_sockets"),
                    ("widths", width, "control", "mounts_plain"),
                    ("widths", width, "control", "mounts_ns"),
                    ("widths", width, "control", "unix_sockets"),
                    ("widths", width, "wall_alone"),
                    ("widths", width, "wall_alone", "keys"),
                    ("widths", width, "wall_alone", "doorway_keys"),
                    ("widths", width, "wall_alone", "wall_sockets"),
                    ("widths", width, "wall_alone", "mounts_ns"),
                    ("widths", width, "sockets_alone"),
                    ("widths", width, "sockets_alone", "unix_sockets"),
                    ("widths", width, "red_lists_alone"),
                    ("widths", width, "red_lists_alone", "wall_keys"),
                    ("widths", width, "red_lists_alone", "wall_sockets"),
                    ("widths", width, "red_lists_alone", "unix_sockets"),
                    ("wall_bwrap", width),
                    ("wall_bwrap", width, "keys"),
                    ("wall_bwrap", width, "doorway_keys"),
                    ("wall_bwrap", width, "wall_sockets"),
                    ("wall_bwrap", width, "mounts"),
                    ("wall_bwrap", width, "proc_check"),
                    ("open_wall_bwrap", width),
                    ("open_wall_bwrap", width, "keys"),
                    ("open_wall_bwrap", width, "doorway_keys"),
                    ("open_wall_bwrap", width, "wall_sockets"),
                    ("open_wall_bwrap", width, "mounts"),
                    ("open_wall_bwrap", width, "proc_check"),
                ]
            )
            # Removing ANY single neighbour from controls or subjects must also fail!
            for n in judge.EXPECTED_KEY_NEIGHBOURS[width]:
                required_paths.append(("widths", width, "control", "keys", "kv", n))
                required_paths.append(("widths", width, "wall_alone", "keys", "kv", n))
                required_paths.append(("open_wall_bwrap", width, "keys", "kv", n))
            for n in judge.EXPECTED_WALL_SOCK_NEIGHBOURS[width]:
                required_paths.append(("widths", width, "control", "wall_sockets", "kv", n))
                required_paths.append(("widths", width, "wall_alone", "wall_sockets", "kv", n))
                required_paths.append(("open_wall_bwrap", width, "wall_sockets", "kv", n))
            for n in judge.EXPECTED_MOUNT_NEIGHBOURS:
                required_paths.append(("widths", width, "control", "mounts_ns", "kv", n))
                required_paths.append(("widths", width, "wall_alone", "mounts_ns", "kv", n))
                required_paths.append(("open_wall_bwrap", width, "mounts", "kv", n))
            for n in judge.EXPECTED_UNIX_SOCK_NEIGHBOURS[width]:
                required_paths.append(("widths", width, "control", "unix_sockets", "kv", n))
                required_paths.append(("widths", width, "sockets_alone", "unix_sockets", "kv", n))

        base = make_passing_results()
        for path in required_paths:
            mutated = copy.deepcopy(base)
            _delete_path(mutated, path)
            verdict = judge.judge_results(mutated)
            self.assertFalse(verdict["passed"], f"judge stayed good after removing {path}")
            self.assertFalse(
                verdict["server_rental_allowed"],
                f"server_rental_allowed stayed true after removing {path}",
            )

        # Wrong architecture (`x86_64`) must also never pass.
        wrong_arch = make_passing_results()
        wrong_arch["env"]["machine"] = "x86_64"
        v_arch = judge.judge_results(wrong_arch)
        self.assertFalse(v_arch["passed"])
        self.assertFalse(v_arch["server_rental_allowed"])

    def test_missing_ring_control_marks_not_tested_and_blocks_rental(self) -> None:
        data = make_passing_results()
        data["widths"]["32-bit"]["control"]["wall_sockets"]["kv"]["io_uring_setup"] = -1
        verdict = judge.judge_results(data)
        self.assertFalse(verdict["passed"])
        self.assertFalse(verdict["server_rental_allowed"])
        by_name = {r["name"]: r for r in verdict["rows"]}
        self.assertEqual(by_name["wall-list-32-bit"]["status"], "not tested")
        self.assertEqual(by_name["wall-list-64-bit"]["status"], "passed")

    def test_failed_key_or_socket_control_marks_not_tested(self) -> None:
        for mutate in (
            lambda d: d["widths"]["32-bit"]["control"]["keys"]["kv"].__setitem__("read_text", ""),
            lambda d: d["widths"]["32-bit"]["control"]["keys"]["kv"].__setitem__("add", -38),
            lambda d: d["widths"]["32-bit"]["control"]["wall_sockets"]["kv"].__setitem__("sock_vsock", -97),
        ):
            data = make_passing_results()
            mutate(data)
            verdict = judge.judge_results(data)
            by_name = {r["name"]: r for r in verdict["rows"]}
            self.assertEqual(by_name["wall-list-32-bit"]["status"], "not tested")
            self.assertFalse(verdict["passed"])
            self.assertFalse(verdict["server_rental_allowed"])

    def test_zero_listener_hits_in_unix_control_marks_not_tested(self) -> None:
        data = make_passing_results()
        data["widths"]["32-bit"]["control"]["unix_sockets"]["arrived"]["stream"] = 0
        verdict = judge.judge_results(data)
        by_name = {r["name"]: r for r in verdict["rows"]}
        self.assertEqual(by_name["sockets-list-32-bit"]["status"], "not tested")
        self.assertFalse(verdict["passed"])
        self.assertFalse(verdict["server_rental_allowed"])

    def test_failed_host_cleanup_pid_gone_false_fails_verdict(self) -> None:
        data = make_passing_results()
        data["host_cleanup"]["pid_gone"] = False
        verdict = judge.judge_results(data)
        self.assertFalse(verdict["passed"])
        self.assertFalse(verdict["server_rental_allowed"])
        self.assertTrue(verdict["cleanup_issues"])

    def test_enoexec_on_32bit_marks_all_32bit_rows_not_tested(self) -> None:
        data = make_passing_results()
        data["widths"]["32-bit"]["info"] = {"ok": False, "os_errno": 8, "os_error": "Exec format error"}
        verdict = judge.judge_results(data)
        self.assertFalse(verdict["passed"])
        self.assertFalse(verdict["server_rental_allowed"])
        by_name = {r["name"]: r for r in verdict["rows"]}
        for name in ("wall-list-32-bit", "sockets-list-32-bit", "sandyard-wall-bwrap-32-bit"):
            self.assertEqual(by_name[name]["status"], "not tested")

    def test_wrong_errno_or_altered_neighbour_turns_row_failed(self) -> None:
        data = make_passing_results()
        data["widths"]["32-bit"]["wall_alone"]["keys"]["kv"]["read"] = -1  # EPERM instead of ENOSYS
        verdict = judge.judge_results(data)
        by_name = {r["name"]: r for r in verdict["rows"]}
        self.assertEqual(by_name["wall-list-32-bit"]["status"], "failed")
        self.assertFalse(verdict["passed"])

        data2 = make_passing_results()
        data2["widths"]["32-bit"]["wall_alone"]["wall_sockets"]["kv"]["n_arm_cacheflush"] = -38
        verdict2 = judge.judge_results(data2)
        by_name2 = {r["name"]: r for r in verdict2["rows"]}
        self.assertEqual(by_name2["wall-list-32-bit"]["status"], "failed")

    def test_report_records_and_describes_non_default_cpu_and_memory(self) -> None:
        # 1. Judge verdict and Markdown use the recorded CPU and memory for both passing and failing runs.
        for fail_run in (False, True):
            data = make_passing_results()
            data["image"] = {
                "url": machine.DEFAULT_IMAGE_URL,
                "sha256": "a" * 64,
                "gpg_verified": True,
                "cpu": "cortex-a72",
                "memory_mb": 4096,
            }
            if fail_run:
                data["host_cleanup"]["pid_gone"] = False
            verdict = judge.judge_results(data)
            self.assertEqual(verdict["passed"], not fail_run)
            report = judge.render_markdown(verdict)
            for text in ("\n".join(verdict["emulation_limits"]), report):
                self.assertIn("cortex-a72", text)
                self.assertIn("4 GiB (4096 MiB)", text)
                self.assertNotIn("cortex-a53", text)
                self.assertNotIn("2 GiB", text)

        # Non-GiB-aligned memory and missing image metadata never invent defaults.
        odd_mem = make_passing_results()
        odd_mem["image"] = {"cpu": "cortex-a57", "memory_mb": 1536}
        odd_report = judge.render_markdown(judge.judge_results(odd_mem))
        self.assertIn("cortex-a57", odd_report)
        self.assertIn("1536 MiB", odd_report)
        self.assertNotIn("cortex-a53", odd_report)
        self.assertNotIn("2 GiB", odd_report)

        no_img_report = judge.render_markdown(judge.judge_results(make_passing_results()))
        self.assertNotIn("cortex-a53", no_img_report)
        self.assertNotIn("2 GiB", no_img_report)

        # 2. run.main passes --cpu and --memory-mb to Arm64Machine and records both in results/verdict/report.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work_dir = root / "work"
            out_dir = root / "out"
            img = root / "base.img"
            img.write_bytes(b"fake")
            seen_vm: dict[str, object] = {}

            class FakeVM:
                def __init__(self, image_path: Path, wd: Path, *, cpu: str, memory_mb: int, cpus, boot_timeout_s: int) -> None:
                    seen_vm["cpu"] = cpu
                    seen_vm["memory_mb"] = memory_mb

                def start(self) -> None:
                    pass

                def run(self, command: str, *, timeout: int = 900, check: bool = True) -> None:
                    pass

                def copy_in(self, local_path: Path, remote_path: str, *, timeout: int = 300) -> None:
                    pass

                def copy_out(self, remote_path: str, local_path: Path, *, timeout: int = 300) -> None:
                    local_path.parent.mkdir(parents=True, exist_ok=True)
                    guest_only = make_passing_results()
                    guest_only.pop("host_cleanup", None)
                    local_path.write_text(json.dumps(guest_only), encoding="utf-8")

                def close(self) -> dict[str, object]:
                    return make_passing_results()["host_cleanup"]

            with (
                mock.patch.object(arm_run, "cross_compile"),
                mock.patch.object(machine, "ensure_image", return_value=(img, "b" * 64, True)),
                mock.patch.object(machine, "Arm64Machine", FakeVM),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = arm_run.main(
                    [
                        "--throwaway-machine",
                        "--work-dir",
                        str(work_dir),
                        "--out-dir",
                        str(out_dir),
                        "--cpu",
                        "cortex-a72",
                        "--memory-mb",
                        "4096",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(seen_vm, {"cpu": "cortex-a72", "memory_mb": 4096})
            results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
            self.assertEqual(results["image"]["cpu"], "cortex-a72")
            self.assertEqual(results["image"]["memory_mb"], 4096)
            verdict_text = (out_dir / "verdict.json").read_text(encoding="utf-8")
            report_text = (out_dir / "report.md").read_text(encoding="utf-8")
            for text in (verdict_text, report_text):
                self.assertIn("cortex-a72", text)
                self.assertIn("4 GiB (4096 MiB)", text)
                self.assertNotIn("cortex-a53", text)
                self.assertNotIn("2 GiB", text)

    def test_red_check_fails_if_faulty_build_did_not_open_key_or_socket(self) -> None:
        data = make_passing_results()
        data["widths"]["32-bit"]["red_lists_alone"]["wall_keys"]["planted_after"] = "planted"
        verdict = judge.judge_results(data)
        self.assertFalse(verdict["passed"])
        rc32 = [r for r in verdict["red_checks"] if r["width"] == "32-bit"][0]
        self.assertFalse(rc32["turned_red"])


class ProductListCoverageTests(unittest.TestCase):
    def test_real_src_calls_rs_is_fully_covered(self) -> None:
        spec = judge.verify_product_calls_covered()
        self.assertEqual(
            set(spec["new_mounts"]),
            {"open_tree", "fsopen", "fspick", "open_tree_attr"},
        )
        self.assertEqual(spec["new_ring"], "io_uring_setup")
        self.assertEqual(spec["families"], ["AF_UNIX", "AF_INET", "AF_INET6"])

    def test_added_call_mount_ring_or_family_in_calls_rs_fails_coverage(self) -> None:
        base_calls = (ROOT / "src" / "calls.rs").read_text(encoding="utf-8")
        probe_c = (HERE / "probe.c").read_text(encoding="utf-8")

        mutations = [
            (
                "added NEW_MOUNTS call",
                base_calls.replace(
                    "pub const NEW_MOUNTS: [u32; 4] = [",
                    "pub const NEW_MOUNTS: [u32; 5] = [\n    libc::SYS_mount_setattr as u32,",
                    1,
                ),
                "mount_setattr",
            ),
            (
                "added Abi syscall field",
                base_calls.replace(
                    "    pub keyctl: u32,\n}",
                    "    pub keyctl: u32,\n    pub bpf: u32,\n}",
                    1,
                ),
                "bpf",
            ),
            (
                "added Processor field",
                base_calls.replace(
                    "    pub new_ring: u32,\n}",
                    "    pub new_ring: u32,\n    pub extra_call: u32,\n}",
                    1,
                ),
                "extra_call",
            ),
            (
                "added FAMILIES entry",
                base_calls.replace(
                    "pub const FAMILIES: [u32; 3] = [",
                    "pub const FAMILIES: [u32; 4] = [\n    libc::AF_PACKET as u32,",
                    1,
                ),
                "AF_PACKET",
            ),
            (
                "changed ARM_ABI number",
                base_calls.replace("socket: 281,", "socket: 282,", 1),
                "__NR_socket == 282",
            ),
        ]
        for label, mutated, expected_word in mutations:
            with self.assertRaises(ValueError, msg=label) as ctx:
                judge.verify_product_calls_covered(mutated, probe_c)
            self.assertIn(expected_word, str(ctx.exception), label)


class MachineAndSourceConsistencyTests(unittest.TestCase):
    def test_sha256sums_parsing_and_verification(self) -> None:
        digest = "a" * 64
        manifest = f"# comment\n{digest} *ubuntu-24.04-server-cloudimg-arm64.img\n"
        self.assertEqual(
            machine.parse_sha256sums(manifest, "ubuntu-24.04-server-cloudimg-arm64.img"),
            digest,
        )
        with self.assertRaises(ValueError):
            machine.parse_sha256sums(manifest, "missing.img")

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "img"
            f.write_bytes(b"hello arm64")
            expected = hashlib.sha256(b"hello arm64").hexdigest()
            self.assertEqual(machine.verify_sha256(f, expected), expected)
            with self.assertRaises(ValueError):
                machine.verify_sha256(f, "0" * 64)

    def test_qemu_command_uses_aarch32_cpu_and_localhost_ssh(self) -> None:
        cmd = machine.build_qemu_cmd(
            overlay=Path("/tmp/disk.qcow2"),
            seed=Path("/tmp/seed.img"),
            uefi=Path("/usr/share/AAVMF/AAVMF_CODE.fd"),
            serial_log=Path("/tmp/serial.log"),
            ssh_port=22222,
        )
        self.assertEqual(cmd[0], "qemu-system-aarch64")
        cpu_idx = cmd.index("-cpu")
        self.assertIn(cmd[cpu_idx + 1], machine.AARCH32_CPUS)
        self.assertIn("-display", cmd)
        self.assertEqual(cmd[cmd.index("-display") + 1], "none")
        self.assertIn("user,id=net0,hostfwd=tcp:127.0.0.1:22222-:22", cmd)
        self.assertIn("virtio-net-pci,netdev=net0,romfile=", cmd)
        self.assertIn("virtio-rng-pci", cmd)

    def test_machine_start_cleans_up_ephemeral_dir_on_early_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            img = root / "base.img"
            img.write_bytes(b"fake")
            uefi = root / "uefi.fd"
            uefi.write_bytes(b"fake")
            workdir = root / "work"
            vm = machine.Arm64Machine(img, workdir, uefi=uefi)
            with mock.patch.object(
                subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["qemu-img"])
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    vm.start()
            self.assertEqual(list(workdir.glob("arm64-vm-*")), [])

    def test_machine_start_cleans_up_child_and_dir_on_keyboard_interrupt(self) -> None:
        real_popen = subprocess.Popen
        for use_context_manager in (False, True):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                img = root / "base.img"
                img.write_bytes(b"fake")
                uefi = root / "uefi.fd"
                uefi.write_bytes(b"fake")
                workdir = root / "work"
                vm = machine.Arm64Machine(img, workdir, uefi=uefi)
                launched: list[subprocess.Popen[bytes]] = []

                def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                    if cmd and cmd[0] == "ssh-keygen":
                        key_path = Path(cmd[cmd.index("-f") + 1])
                        key_path.with_suffix(".pub").write_text("ssh-ed25519 AAAA test\n", encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                def fake_popen(_cmd: list[str], **_kwargs: object) -> subprocess.Popen[bytes]:
                    proc = real_popen(
                        [sys.executable, "-c", "import time; time.sleep(60)"],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                    )
                    launched.append(proc)
                    return proc

                try:
                    with (
                        mock.patch.object(subprocess, "run", side_effect=fake_run),
                        mock.patch.object(machine, "create_seed_image"),
                        mock.patch.object(subprocess, "Popen", side_effect=fake_popen),
                        mock.patch.object(vm, "_wait_for_ssh", side_effect=KeyboardInterrupt),
                    ):
                        with self.assertRaises(KeyboardInterrupt):
                            if use_context_manager:
                                with vm:
                                    self.fail("context manager body must not run after KeyboardInterrupt")
                            else:
                                vm.start()

                    self.assertEqual(len(launched), 1)
                    child = launched[0]
                    self.assertIsNotNone(child.poll(), "child process was not reaped after KeyboardInterrupt")
                    with self.assertRaises(ProcessLookupError):
                        os.kill(child.pid, 0)
                    self.assertEqual(list(workdir.glob("arm64-vm-*")), [])
                    self.assertIsNone(vm.proc)
                    self.assertIsNone(vm._ephemeral_dir)
                finally:
                    for proc in launched:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait(timeout=5)
                        if proc.stderr is not None:
                            proc.stderr.close()

    def test_runner_rs_safety_and_open_faulty_patch_anchors(self) -> None:
        calls_rs = (ROOT / "src" / "calls.rs").read_text(encoding="utf-8")
        runner_rs = (HERE / "runner.rs").read_text(encoding="utf-8")

        self.assertEqual(calls_rs.count(arm_run.FAULTY_CURRENT_OLD), 1)
        # Every `unsafe` block in runner.rs must carry a `// SAFETY:` comment.
        lines = runner_rs.splitlines()
        for idx, line in enumerate(lines):
            if re.search(r"\bunsafe\s*\{", line):
                window = "\n".join(lines[max(0, idx - 3) : idx + 1])
                self.assertIn("// SAFETY:", window, f"missing SAFETY comment near line {idx + 1}")


if __name__ == "__main__":
    unittest.main()
