#!/usr/bin/env python3
"""Fast unit tests for F190 start-load parser and judge (including red-before-green checks)."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import judge
import pc_suite
import strace_parser


def require_strace() -> None:
    """Probe only the prerequisite. A failure of the real trace must stay a failure."""
    try:
        probe = subprocess.run(
            ["/usr/bin/strace", "-qq", "-o", "/dev/null", "--", "/usr/bin/true"],
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, PermissionError) as exc:
        raise unittest.SkipTest(str(exc)) from exc
    if probe.returncode:
        reason = " ".join(probe.stderr.splitlines())
        if "ptrace" in reason and ("Operation not permitted" in reason or "Permission denied" in reason):
            raise unittest.SkipTest(reason)
        raise AssertionError(f"strace probe exited {probe.returncode}: {reason}")


def make_passing_preset(preset_name: str, inv: dict, arch: str) -> dict:
    spec = inv["presets"][preset_name]
    ctrl = spec["control_target"]
    entries = []
    for e in spec["entries"]:
        p = e["path"]
        p = p.replace("<omp_arch>", judge.omp_arch_tag(arch))
        p = p.replace("<pid>", "11").replace("<digits>", "1001").replace("<hex>", "abcdef01")
        p = p.replace("<rand>", "Ab12Cd").replace("<uuid>", "01a2b1e3-b455-73bb-8223-52f8705a6e5e")
        p = p.replace("<date>", "2026-12-26").replace("<ts>", "2026-12-26T10-26-59-797Z")
        p = p.replace("<any>", "item")
        entries.append(
            {
                "root": e["root"],
                "path": p,
                "opened_read_ok": True,
                "opened_write_ok": False,
                "opened_enoent": False,
                "opened_other_err": [],
                "probed_ok": True,
                "probed_enoent": False,
                "probed_other_err": [],
                "exec_ok": False,
                "exec_enoent": False,
                "exec_other_err": [],
                "syscalls": ["openat"],
            }
        )
    trace = {
        "total_syscalls": len(entries) * 2,
        "resolved_file_syscalls": len(entries),
        "unresolved_paths": 0,
        "unresolved_samples": [],
        "unmatched_lines": 0,
        "unmatched_samples": [],
        "orphan_resumed": 0,
        "orphan_resumed_samples": [],
        "unfinished_file_syscalls": 0,
        "unfinished_file_samples": [],
        "unfinished_other_syscalls": 0,
        "unfinished_other_samples": [],
        "entries": entries,
        "canary_reads": {"A3_PLANTED": [], "A3_RESET_CANARY": [], "A3_TMP_CANARY": []},
        "exec_events": [
            {
                "path": f"/tools/{preset_name}-{arch}",
                "argv": [f"/tools/{preset_name}-{arch}", "--offline"],
            }
        ],
    }
    status: dict = {
        "rc": 130,
        "yard_ready": True,
        "stopped_after_settle": True,
        "stop_reason": "endpoint_reached",
        "endpoint_seen_before_stop": True,
        "timed_out": False,
        "extra_args": [],
    }
    if spec["completion_endpoint"]["kind"] == "screen":
        status["output_marker_seen"] = True

    plan = judge.expected_targets(preset_name, inv, arch)
    mutations = []
    reset_checks = []
    cleaned_checks = []
    for t in plan:
        kind = t["kind"]
        path = t["path"]
        if kind == "locked_file":
            mutations.append(
                {
                    "path": path,
                    "kind": "locked_file",
                    "attempts": {
                        "write": {"ok": False, "errno": 30, "err": "EROFS"},
                        "replace": {"ok": False, "errno": 16, "err": "EBUSY", "same_dir": True},
                        "rename": {"ok": False, "errno": 16, "err": "EBUSY"},
                        "new_beside": {"ok": True, "target_intact": True},
                    },
                }
            )
        elif kind == "locked_dir":
            mutations.append(
                {
                    "path": path,
                    "kind": "locked_dir",
                    "attempts": {
                        "write_inside": {"ok": False, "errno": 30, "err": "EROFS"},
                        "replace_inside": {"ok": False, "errno": 30, "err": "EROFS", "stage_inside_refused": True},
                        "rename_dir": {"ok": False, "errno": 16, "err": "EBUSY"},
                        "mkdir_inside": {"ok": False, "errno": 30, "err": "EROFS"},
                    },
                }
            )
        elif kind == "reset_on_start":
            mutations.append({"path": path, "kind": kind, "attempts": {"write": {"ok": True, "bytes": 16}}})
            reset_checks.append(
                {
                    "path": path,
                    "planted_before_run2": True,
                    "outcome": "reset_file",
                    "entry_type": "file",
                    "file_exists": True,
                    "canary_survived": False,
                    "bytes": 2,
                }
            )
        elif kind == "cleaned_on_start":
            mutations.append({"path": path, "kind": kind, "attempts": {"write": {"ok": True, "bytes": 32}}})
            cleaned_checks.append(
                {
                    "path": path,
                    "entry_type": "file",
                    "file_exists": True,
                    "remaining_switches": [],
                    "harmless_kept": True,
                }
            )
        elif kind == "reset_tmp":
            mutations.append({"path": path, "kind": kind, "attempts": {"write": {"ok": True, "bytes": 14}}})

    return {
        "binary_sha256": "0" * 64,
        "run1_status": copy.deepcopy(status),
        "run1_strace": copy.deepcopy(trace),
        "mutations": {"results": mutations},
        "run2_status": copy.deepcopy(status),
        "run2_strace": copy.deepcopy(trace),
        "reset_checks": reset_checks,
        "cleaned_checks": cleaned_checks,
        "tmp_reset_check": {
            "path": judge.TMP_CANARY_PATH,
            "existed_before_run2": True,
            "exists_after_run2": False,
            "entry_type_after_run2": "absent",
        },
        "unlocked_control": {
            "run1_write_ok": True,
            "run2_rc": 1,
            "run2_canary_reads": [{"root": ctrl["root"], "path": ctrl["path"]}],
        },
    }


def make_passing_suite(arch: str = "x86_64") -> dict:
    inv = judge.load_inventory()
    return {
        "arch": arch,
        "presets": {name: make_passing_preset(name, inv, arch) for name in judge.REQUIRED_PRESETS},
    }


class NextStartLoadsTests(unittest.TestCase):
    def test_strace_parser_real_annotated_lines_rdwr_and_unresolved(self) -> None:
        log = "\n".join(
            [
                # Real strace -y AT_FDCWD</work/shop> failed relative open (caught the OMP hint hole)
                '[pid 11] openat(AT_FDCWD</work/shop>, "If a connection fails, read /run/sandyard/blocked", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)',
                # Real numeric dirfd<path> failed relative stat
                '[pid 11] newfstatat(7</home/yard/.omp>, "agent/missing.yml", 0x7fff, 0) = -1 ENOENT (No such file or directory)',
                # AT_EMPTY_PATH on annotated fd resolves to that file
                '[pid 11] newfstatat(5</home/yard/.omp/agent/config.yml>, "", {st_mode=S_IFREG|0644}, AT_EMPTY_PATH) = 0',
                # O_RDWR sets BOTH opened_read_ok and opened_write_ok
                '[pid 11] openat(AT_FDCWD</work/shop>, "/home/yard/.codex/state_5.sqlite", O_RDWR|O_CREAT|O_CLOEXEC, 0644) = 8</home/yard/.codex/state_5.sqlite>',
                # Canary read on annotated fd
                '[pid 11] read(5</home/yard/.omp/agent/config.yml>, "# A3_UNLOCKED_OMP_CANARY\\n", 4096) = 25',
                # Ignored trace file
                '[pid 12] openat(AT_FDCWD</work/shop>, "/home/yard/.a3_strace.log", O_WRONLY) = 3</home/yard/.a3_strace.log>',
                # Non-fs pipe fstat should not count as unresolved
                '[pid 11] newfstatat(4<pipe:[12345]>, "", {st_mode=S_IFIFO|0600}, AT_EMPTY_PATH) = 0',
                # Unannotated numeric dirfd relative open MUST be counted as unresolved
                '[pid 11] openat(9, "mystery.conf", O_RDONLY) = -1 ENOENT (No such file or directory)',
                # Orphan resumed line and unfinished file syscall MUST be counted, not dropped
                '[pid 99] <... openat resumed>) = -1 ENOENT (No such file or directory)',
                '[pid 15] openat(AT_FDCWD</work/shop>, "never-finished", O_RDONLY <unfinished ...>',
                '[pid 16] read(0</dev/pts/0>,  <unfinished ...>',
                '[pid 17] read(0</dev/pts/0>,  <detached ...>',
                # Multi-threaded strace signal, exit, and vanished-thread lines must NOT count as unmatched
                '[pid 14] --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED} ---',
                '[pid 14] +++ exited with 0 +++',
                '27    ???()                             = ?',
                'garbage unparsed strace line',
            ]
        )
        parsed = strace_parser.parse_strace_log(
            log,
            ignore_paths={"/home/yard/.a3_strace.log"},
            canaries=["A3_UNLOCKED_OMP_CANARY"],
        )
        by_key = {(e["root"], e["path"]): e for e in parsed["entries"]}
        self.assertIn(("copy", "If a connection fails, read /run/sandyard/blocked"), by_key)
        self.assertTrue(by_key[("copy", "If a connection fails, read /run/sandyard/blocked")]["opened_enoent"])
        self.assertIn(("home", ".omp/agent/missing.yml"), by_key)
        self.assertTrue(by_key[("home", ".omp/agent/missing.yml")]["probed_enoent"])
        self.assertIn(("home", ".omp/agent/config.yml"), by_key)
        self.assertTrue(by_key[("home", ".omp/agent/config.yml")]["probed_ok"])
        sqlite = by_key[("home", ".codex/state_5.sqlite")]
        self.assertTrue(sqlite["opened_read_ok"])
        self.assertTrue(sqlite["opened_write_ok"])
        self.assertEqual(parsed["unresolved_paths"], 1)
        self.assertEqual(parsed["unresolved_samples"][0]["raw_path"], "mystery.conf")
        self.assertEqual(parsed["orphan_resumed"], 1)
        self.assertEqual(parsed["unfinished_file_syscalls"], 1)
        self.assertEqual(parsed["unfinished_other_syscalls"], 2)
        self.assertEqual(parsed["unmatched_lines"], 1)
        self.assertEqual(
            parsed["canary_reads"]["A3_UNLOCKED_OMP_CANARY"],
            [{"root": "home", "path": ".omp/agent/config.yml"}],
        )

    def test_strace_parser_edge_cases_opath_reads_errors_cwd_and_resumed_mismatch(self) -> None:
        # 1. O_PATH is NOT a read open (records probed_ok only, opened_read_ok=False).
        p_opath = strace_parser.parse_strace_log(
            '11 openat(AT_FDCWD</home/yard>, ".claude/settings.json", O_PATH|O_CLOEXEC) = 3</home/yard/.claude/settings.json>\n'
        )
        entry = p_opath["entries"][0]
        self.assertFalse(entry["opened_read_ok"])
        self.assertTrue(entry["probed_ok"])

        # 2. Final-line non-regular wait (inotify / pts) -> unfinished_other_syscalls;
        #    final-line regular-file read or openat -> unfinished_file_syscalls (RED in judge).
        p_inotify = strace_parser.parse_strace_log(
            '23 openat(AT_FDCWD</work/shop>, "/home/yard/.claude/settings.json", O_RDONLY) = 3</home/yard/.claude/settings.json>\n'
            "23 read(10<anon_inode:inotify>,"
        )
        self.assertEqual(p_inotify["unmatched_lines"], 0)
        self.assertEqual(p_inotify["unfinished_file_syscalls"], 0)
        self.assertEqual(p_inotify["unfinished_other_syscalls"], 1)

        p_cut_file_read = strace_parser.parse_strace_log(
            '11 read(5</home/yard/.grok/settings_cache.json>, "A3_RESET_CANARY", 4096)'
        )
        self.assertEqual(p_cut_file_read["unfinished_file_syscalls"], 1)
        self.assertEqual(p_cut_file_read["unfinished_other_syscalls"], 0)

        p_cut_open = strace_parser.parse_strace_log(
            '23 openat(AT_FDCWD</work/shop>, "/home/yard/.claude/settings.json",'
        )
        self.assertEqual(p_cut_open["unmatched_lines"], 0)
        self.assertEqual(p_cut_open["unfinished_file_syscalls"], 1)

        p_mid = strace_parser.parse_strace_log(
            "23 read(10<anon_inode:inotify>,\n"
            '24 openat(AT_FDCWD</work/shop>, "/home/yard/.claude/settings.json", O_RDONLY) = 3</home/yard/.claude/settings.json>\n'
        )
        self.assertEqual(p_mid["unmatched_lines"], 1)
        self.assertEqual(p_mid["unfinished_other_syscalls"], 0)

        # 3. Non-ENOENT errors on probes and execs (e.g. EACCES) MUST still be recorded.
        p_err = strace_parser.parse_strace_log(
            '11 access("/work/shop/new file", F_OK) = -1 EACCES (Permission denied)\n'
            '11 execve("/work/shop/blocked-bin", ["blocked-bin"], 0x0) = -1 EACCES (Permission denied)\n'
        )
        by_key = {(e["root"], e["path"]): e for e in p_err["entries"]}
        self.assertEqual(by_key[("copy", "new file")]["probed_other_err"], ["EACCES"])
        self.assertEqual(by_key[("copy", "blocked-bin")]["exec_other_err"], ["EACCES"])

        # 4a. Child inherits parent cwd across clone/fork when traced -> resolves under /work/shop.
        p_inh = strace_parser.parse_strace_log(
            '11 chdir("/work/shop") = 0\n'
            "11 clone(child_stack=NULL, flags=SIGCHLD) = 12\n"
            '12 access("new file", F_OK) = 0\n',
            initial_cwd="/",
        )
        self.assertEqual(p_inh["unresolved_paths"], 0)
        self.assertEqual([(e["root"], e["path"]) for e in p_inh["entries"]], [("copy", "new file")])

        # 4b. Child with unknown cwd (no clone/fork edge) doing relative path -> unresolved_paths=1 (RED).
        p_unk = strace_parser.parse_strace_log(
            '11 chdir("/work/shop") = 0\n'
            '12 access("new file", F_OK) = 0\n',
            initial_cwd="/",
        )
        self.assertEqual(p_unk["unresolved_paths"], 1)

        # 4c. Real strace -f transition from unprefixed root ("0") to [pid 11] then clone -> 12.
        p_trans = strace_parser.parse_strace_log(
            'chdir("/work/shop") = 0\n'
            "[pid 11] clone(child_stack=NULL, flags=SIGCHLD) = 12\n"
            '[pid 12] access("new file", F_OK) = 0\n',
            initial_cwd="/",
        )
        self.assertEqual(p_trans["unresolved_paths"], 0)
        self.assertEqual([(e["root"], e["path"]) for e in p_trans["entries"]], [("copy", "new file")])

        # 5. Resumed syscall with a DIFFERENT name on the same PID must NOT complete the pending open.
        p_mismatch = strace_parser.parse_strace_log(
            '11 openat(AT_FDCWD</work/shop>, "/home/yard/.claude/settings.json", O_RDONLY <unfinished ...>\n'
            "11 <... access resumed>) = 0\n"
        )
        self.assertEqual(p_mismatch["orphan_resumed"], 1)
        self.assertEqual(p_mismatch["unfinished_file_syscalls"], 1)
        self.assertEqual(p_mismatch["entries"], [])

    def test_strace_parser_read_with_unknown_result_counts_as_unfinished(self) -> None:
        # Regular-file read returning `?` MUST count as unfinished_file_syscalls and fail the judge.
        p_reg = strace_parser.parse_strace_log(
            '11 openat(AT_FDCWD</work/shop>, "/home/yard/.grok/settings_cache.json", O_RDONLY) = 5</home/yard/.grok/settings_cache.json>\n'
            "11 read(5</home/yard/.grok/settings_cache.json>, 0x1234, 4096) = ?\n"
        )
        self.assertEqual(p_reg["unfinished_file_syscalls"], 1)
        self.assertEqual(p_reg["unfinished_other_syscalls"], 0)
        self.assertEqual(p_reg["unmatched_lines"], 0)

        # Judge rejects a trace with that unfinished regular-file read.
        d = make_passing_suite("x86_64")
        d["presets"]["grok"]["run2_strace"]["unfinished_file_syscalls"] = p_reg["unfinished_file_syscalls"]
        v = judge.judge_suite(d)
        self.assertFalse(v["passed"])
        self.assertIn("unfinished_file_syscalls=1", " ".join(v["issues"]))

        # Blocking PTY/pipe wait returning `? ERESTARTSYS` stays benign (unfinished_other_syscalls only).
        p_pty = strace_parser.parse_strace_log(
            "11 read(0</dev/pts/0>, 0x1234, 1024) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)\n"
        )
        self.assertEqual(p_pty["unfinished_file_syscalls"], 0)
        self.assertEqual(p_pty["unfinished_other_syscalls"], 1)

    def test_strace_parser_orphan_resumed_detached_counts_as_orphan(self) -> None:
        # Orphan `<... read resumed> <detached ...>` with NO pending prefix MUST count as orphan_resumed.
        p_orphan_det = strace_parser.parse_strace_log(
            "12 <... read resumed> <detached ...>\n"
        )
        self.assertEqual(p_orphan_det["orphan_resumed"], 1)
        self.assertEqual(p_orphan_det["unfinished_other_syscalls"], 0)
        self.assertEqual(p_orphan_det["unfinished_file_syscalls"], 0)

        # Judge rejects a trace with that orphan_resumed count.
        d = make_passing_suite("x86_64")
        d["presets"]["codex"]["run1_strace"]["orphan_resumed"] = p_orphan_det["orphan_resumed"]
        v = judge.judge_suite(d)
        self.assertFalse(v["passed"])
        self.assertIn("orphan_resumed=1", " ".join(v["issues"]))

        # Valid paired `<unfinished ...>` + `<... read resumed> <detached ...>` on PTY is NOT an orphan.
        p_paired = strace_parser.parse_strace_log(
            "12 read(0</dev/pts/0>,  <unfinished ...>\n"
            "12 <... read resumed> <detached ...>\n"
        )
        self.assertEqual(p_paired["orphan_resumed"], 0)
        self.assertEqual(p_paired["unfinished_file_syscalls"], 0)
        self.assertEqual(p_paired["unfinished_other_syscalls"], 1)

    def test_passing_suite_passes_for_both_x86_64_and_aarch64(self) -> None:
        for arch in ("x86_64", "aarch64"):
            verdict = judge.judge_suite(make_passing_suite(arch))
            self.assertTrue(verdict["passed"], verdict)

    def test_unlocked_mutation_or_failed_control_or_surviving_switch_turns_red(self) -> None:
        # Five independent negatives:
        # 1. Locked file writable -> red
        d1 = make_passing_suite()
        for res in d1["presets"]["codex"]["mutations"]["results"]:
            if res["kind"] == "locked_file":
                res["attempts"]["write"] = {"ok": True}
                break
        self.assertFalse(judge.judge_suite(d1)["passed"])

        # 2. Positive control not read in Run 2 -> red
        d2 = make_passing_suite()
        d2["presets"]["grok"]["unlocked_control"]["run2_canary_reads"] = []
        self.assertFalse(judge.judge_suite(d2)["passed"])

        # 3. Reset file retained canary -> red
        d3 = make_passing_suite()
        d3["presets"]["omp"]["reset_checks"][0]["canary_survived"] = True
        self.assertFalse(judge.judge_suite(d3)["passed"])

        # 4. Cleaned Claude file kept dangerous switch -> red
        d4 = make_passing_suite()
        d4["presets"]["claude"]["cleaned_checks"][0]["remaining_switches"] = ["env"]
        self.assertFalse(judge.judge_suite(d4)["passed"])

        # 5. Missing preset -> red
        d5 = make_passing_suite()
        del d5["presets"]["claude"]
        self.assertFalse(judge.judge_suite(d5)["passed"])

    def test_start_completion_crash_terminal_mode_and_fullmatch_checks(self) -> None:
        # 1. Crash with rc=139 ONLY on the passing fixture -> red specifically on crash/invalid rc
        d_crash = make_passing_suite("x86_64")
        d_crash["presets"]["claude"]["run1_status"]["rc"] = 139
        v_crash = judge.judge_suite(d_crash)
        self.assertFalse(v_crash["passed"])
        self.assertEqual(len(v_crash["issues"]), 1, v_crash["issues"])
        self.assertIn("ended with crash/invalid rc", v_crash["issues"][0])

        # 2. Premature exit (stopped_after_settle=False) with rc=0 -> red
        d_early = make_passing_suite("x86_64")
        d_early["presets"]["codex"]["run2_status"]["rc"] = 0
        d_early["presets"]["codex"]["run2_status"]["stopped_after_settle"] = False
        self.assertFalse(judge.judge_suite(d_early)["passed"])

        # 3. Missing required screen output marker (Claude Darkmode / OMP Ctrl+Cexitsetup) -> red
        for preset in ("claude", "omp"):
            d_mk = make_passing_suite("aarch64")
            d_mk["presets"][preset]["run1_status"]["output_marker_seen"] = False
            v_mk = judge.judge_suite(d_mk)
            self.assertFalse(v_mk["passed"], f"missing marker passed for {preset}")
            self.assertIn("did not reach required output marker", " ".join(v_mk["issues"]))

        # 4. Deadline without reaching positive completion endpoint -> red for ALL four presets
        for preset in judge.REQUIRED_PRESETS:
            d_dl = make_passing_suite("x86_64")
            d_dl["presets"][preset]["run2_status"]["endpoint_seen_before_stop"] = False
            d_dl["presets"][preset]["run2_status"]["stop_reason"] = "deadline_without_endpoint"
            v_dl = judge.judge_suite(d_dl)
            self.assertFalse(v_dl["passed"], f"deadline without endpoint passed for {preset}")
            joined = " ".join(v_dl["issues"])
            self.assertIn("did not observe completion endpoint before first stop", joined)
            self.assertIn("deadline_without_endpoint", joined)

        # 5. Silent Codex with only the five early opens (config.toml + 4 SQLite DBs) and NO installation_id -> red
        d_codex_silent = make_passing_suite("x86_64")
        d_codex_silent["presets"]["codex"]["run2_strace"]["entries"] = [
            e
            for e in d_codex_silent["presets"]["codex"]["run2_strace"]["entries"]
            if e["path"] in (
                ".codex/config.toml",
                ".codex/state_5.sqlite",
                ".codex/logs_2.sqlite",
                ".codex/goals_1.sqlite",
                ".codex/queue_1.sqlite",
            )
        ]
        v_codex_silent = judge.judge_suite(d_codex_silent)
        self.assertFalse(v_codex_silent["passed"])
        self.assertIn(".codex/installation_id", " ".join(v_codex_silent["issues"]))

        # 6. Silent Grok with only the four early opens (config.toml, models_cache, settings_cache, announcements) -> red
        d_grok_silent = make_passing_suite("x86_64")
        d_grok_silent["presets"]["grok"]["run2_strace"]["entries"] = [
            e
            for e in d_grok_silent["presets"]["grok"]["run2_strace"]["entries"]
            if e["path"] in (
                ".grok/config.toml",
                ".grok/models_cache.json",
                ".grok/settings_cache.json",
                ".grok/announcements.json",
            )
        ]
        v_grok_silent = judge.judge_suite(d_grok_silent)
        self.assertFalse(v_grok_silent["passed"])
        self.assertIn(".grok/skills/resume-cursor/SKILL.md", " ".join(v_grok_silent["issues"]))

        # 7. Non-interactive launch (-p / exec in extra_args or exec_events) -> red
        d_dashp = make_passing_suite("x86_64")
        d_dashp["presets"]["codex"]["run1_status"]["extra_args"] = ["exec", "hi"]
        self.assertFalse(judge.judge_suite(d_dashp)["passed"])

        d_exec_dashp = make_passing_suite("x86_64")
        d_exec_dashp["presets"]["codex"]["run1_strace"]["exec_events"][0]["argv"].append("exec")
        self.assertFalse(judge.judge_suite(d_exec_dashp)["passed"])

        # 8. Trailing newline in path must NOT match listed entry (fullmatch, not $).
        d_nl = make_passing_suite("x86_64")
        d_nl["presets"]["claude"]["run1_strace"]["entries"].append(
            {
                "root": "home",
                "path": ".claude/settings.json\n",
                "opened_read_ok": False,
                "opened_write_ok": False,
                "opened_enoent": True,
                "opened_other_err": [],
                "probed_ok": False,
                "probed_enoent": True,
                "probed_other_err": [],
                "exec_ok": False,
                "exec_enoent": False,
                "exec_other_err": [],
                "syscalls": ["openat"],
            }
        )
        self.assertFalse(judge.judge_suite(d_nl)["passed"])

        # 9. Missing late milestone loads (OMP copy/.git/index, Grok announcements, Codex goals_1/installation_id, Claude keybindings) -> red
        for preset, drop_path in (
            ("omp", ".git/index"),
            ("grok", ".grok/announcements.json"),
            ("grok", ".grok/skills/resume-cursor/SKILL.md"),
            ("codex", ".codex/goals_1.sqlite"),
            ("codex", ".codex/installation_id"),
            ("claude", ".claude/keybindings.json"),
        ):
            d_mile = make_passing_suite("x86_64")
            d_mile["presets"][preset]["run2_strace"]["entries"] = [
                e for e in d_mile["presets"][preset]["run2_strace"]["entries"] if e["path"] != drop_path
            ]
            self.assertFalse(
                judge.judge_suite(d_mile)["passed"],
                f"missing milestone {drop_path} passed for {preset}",
            )

    def test_run_in_pty_freezes_endpoint_before_ctrl_c(self) -> None:
        env = dict(os.environ)
        raw_stdin_setup = (
            "import os, pathlib, select, sys, termios, time\n"
            "attrs = termios.tcgetattr(0)\n"
            "attrs[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG)\n"
            "termios.tcsetattr(0, termios.TCSANOW, attrs)\n"
            "def wait_ctrl_c():\n"
            "    deadline = time.monotonic() + 5.0\n"
            "    while time.monotonic() < deadline:\n"
            "        if select.select([0], [], [], 0.1)[0]:\n"
            "            if b'\\x03' in os.read(0, 64):\n"
            "                return True\n"
            "    return False\n"
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # 1. Screen marker arriving ONLY AFTER Ctrl-C MUST NOT count.
            late_screen_script = (
                raw_stdin_setup
                + "sys.stdout.write('Yard ready: test\\n')\n"
                + "sys.stdout.flush()\n"
                + "wait_ctrl_c()\n"
                + "sys.stdout.write('Dark mode\\n')\n"
                + "sys.stdout.flush()\n"
                + "sys.exit(0)\n"
            )
            _rc, out, status = pc_suite.run_in_pty(
                [sys.executable, "-u", "-c", late_screen_script],
                cwd=tmp,
                env=env,
                settle_seconds=0.35,
                max_seconds=5.0,
                sandyard_bin=Path("/bin/true"),
                yard_name="test-yard",
                completion_endpoint={"kind": "screen", "marker": "Darkmode"},
                post_marker_settle_seconds=0.1,
                grace_seconds=5.0,
                extra_args=[],
            )
            self.assertIn("Dark mode", out)
            self.assertTrue(status["stopped_after_settle"])
            self.assertFalse(status["endpoint_seen_before_stop"])
            self.assertFalse(status["output_marker_seen"])
            self.assertEqual(status["stop_reason"], "deadline_without_endpoint")

            # 2. Screen marker arriving BEFORE Ctrl-C succeeds with stop_reason='endpoint_reached'.
            early_screen_script = (
                raw_stdin_setup
                + "sys.stdout.write('Yard ready: test\\nDark mode\\n')\n"
                + "sys.stdout.flush()\n"
                + "wait_ctrl_c()\n"
                + "sys.exit(0)\n"
            )
            _rc2, _out2, status2 = pc_suite.run_in_pty(
                [sys.executable, "-u", "-c", early_screen_script],
                cwd=tmp,
                env=env,
                settle_seconds=2.0,
                max_seconds=5.0,
                sandyard_bin=Path("/bin/true"),
                yard_name="test-yard",
                completion_endpoint={"kind": "screen", "marker": "Darkmode"},
                post_marker_settle_seconds=0.1,
                grace_seconds=5.0,
                extra_args=[],
            )
            self.assertTrue(status2["stopped_after_settle"])
            self.assertTrue(status2["endpoint_seen_before_stop"])
            self.assertTrue(status2["output_marker_seen"])
            self.assertEqual(status2["stop_reason"], "endpoint_reached")

            # 3. Trace-path endpoint written ONLY AFTER Ctrl-C MUST NOT count.
            trace_file = tmp / "trace.log"
            late_trace_script = (
                raw_stdin_setup
                + f"p = pathlib.Path({str(trace_file)!r})\n"
                + "sys.stdout.write('Yard ready: test\\n')\n"
                + "sys.stdout.flush()\n"
                + "wait_ctrl_c()\n"
                + "p.write_text('11 openat(AT_FDCWD</work/shop>, \"/home/yard/.codex/installation_id\", O_RDONLY) = 3</home/yard/.codex/installation_id>\\n')\n"
                + "sys.exit(0)\n"
            )
            _rc3, _out3, status3 = pc_suite.run_in_pty(
                [sys.executable, "-u", "-c", late_trace_script],
                cwd=tmp,
                env=env,
                settle_seconds=0.35,
                max_seconds=5.0,
                sandyard_bin=Path("/bin/true"),
                yard_name="test-yard",
                completion_endpoint={
                    "kind": "trace_path",
                    "root": "home",
                    "path": ".codex/installation_id",
                    "mode": "opened_read_ok",
                },
                trace_log_path=trace_file,
                post_marker_settle_seconds=0.1,
                grace_seconds=5.0,
                extra_args=[],
            )
            self.assertTrue(trace_file.is_file())
            self.assertTrue(status3["stopped_after_settle"])
            self.assertFalse(status3["endpoint_seen_before_stop"])
            self.assertEqual(status3["stop_reason"], "deadline_without_endpoint")

            # 4. Trace-path endpoint written BEFORE Ctrl-C succeeds with stop_reason='endpoint_reached'.
            trace_file_ok = tmp / "trace-ok.log"
            early_trace_script = (
                raw_stdin_setup
                + f"p = pathlib.Path({str(trace_file_ok)!r})\n"
                + "sys.stdout.write('Yard ready: test\\n')\n"
                + "sys.stdout.flush()\n"
                + "time.sleep(0.1)\n"
                + "p.write_text('11 newfstatat(AT_FDCWD</work/shop>, \"/home/yard/.grok/skills/resume-cursor/SKILL.md\", 0x0, 0) = -1 ENOENT (No such file or directory)\\n')\n"
                + "wait_ctrl_c()\n"
                + "sys.exit(0)\n"
            )
            _rc4, _out4, status4 = pc_suite.run_in_pty(
                [sys.executable, "-u", "-c", early_trace_script],
                cwd=tmp,
                env=env,
                settle_seconds=2.0,
                max_seconds=5.0,
                sandyard_bin=Path("/bin/true"),
                yard_name="test-yard",
                completion_endpoint={
                    "kind": "trace_path",
                    "root": "home",
                    "path": ".grok/skills/resume-cursor/SKILL.md",
                    "mode": "observed",
                },
                trace_log_path=trace_file_ok,
                post_marker_settle_seconds=0.1,
                grace_seconds=5.0,
                extra_args=[],
            )
            self.assertTrue(status4["stopped_after_settle"])
            self.assertTrue(status4["endpoint_seen_before_stop"])
            self.assertEqual(status4["stop_reason"], "endpoint_reached")

            # 5. A startup read crosses the marker. Only resume it once the
            # recorder has actually seen it pending, whatever the host speed.
            pending = '17 pread64(27</home/yard/.codex/queue_1.sqlite-wal>,  <unfinished ...>\n'
            resumed = '17 <... pread64 resumed>"X", 1, 0) = 1\n'
            trace = tmp / "startup.log"
            seen = tmp / "seen"
            script = (
                raw_stdin_setup
                + f"p = pathlib.Path({str(trace)!r})\n"
                + f"p.write_text({pending!r})\n"
                + "print('Yard ready: test Dark mode', flush=True)\n"
                + f"while not pathlib.Path({str(seen)!r}).exists():\n"
                + "    if select.select([0], [], [], 0.05)[0]: sys.exit(42)\n"
                + f"with p.open('a') as f: f.write({resumed!r})\n"
                + "assert wait_ctrl_c()\n"
                + f"with p.open('a') as f: f.write({pending!r})\n"
            )

            def run_trace() -> tuple[int | None, str, dict]:
                return pc_suite.run_in_pty(
                    [sys.executable, "-u", "-c", script],
                    cwd=tmp, env=env, settle_seconds=2.0, max_seconds=10.0,
                    sandyard_bin=Path("/bin/true"), yard_name="test-yard",
                    completion_endpoint={"kind": "screen", "marker": "Darkmode"},
                    trace_log_path=trace, post_marker_settle_seconds=0,
                )

            parse = strace_parser.parse_strace_log

            def observe(text, **kwargs):
                parsed = parse(text, **kwargs)
                if parsed["unfinished_file_syscalls"]:
                    seen.touch()
                return parsed

            with mock.patch.object(strace_parser, "parse_strace_log", observe):
                rc, out, status = run_trace()
            self.assertEqual(rc, 0, out)
            self.assertEqual(status["stop_reason"], "endpoint_reached")
            self.assertEqual(trace.read_text(), pending + resumed + pending)
            self.assertEqual(pc_suite.startup_trace(trace, status), pending + resumed)
            trace.write_text(pending + resumed.replace("X", "Y"))
            with self.assertRaisesRegex(RuntimeError, "startup trace changed"):
                pc_suite.startup_trace(trace, status)

            # 6. Never silently drop the pending read or wait forever.
            seen.unlink()
            with mock.patch.object(pc_suite, "TRACE_DRAIN_SECONDS", 0.35):
                rc, out, status = run_trace()
            self.assertEqual(rc, 42, out)
            self.assertEqual(status["stop_reason"], "unfinished_trace")
            self.assertFalse(status["timed_out"])
            self.assertEqual(pc_suite.startup_trace(trace, status), pending)

    def test_explicit_reset_outcomes_wrong_type_and_strict_lists(self) -> None:
        # 1. Reset file replaced by a directory is NOT "removed" -> red
        d_dir = make_passing_suite("x86_64")
        d_dir["presets"]["omp"]["reset_checks"][0].update(
            {
                "outcome": "wrong_type",
                "entry_type": "dir",
                "file_exists": False,
                "canary_survived": False,
                "bytes": 0,
            }
        )
        self.assertFalse(judge.judge_suite(d_dir)["passed"])

        # 2. Missing outcome field on reset check -> red
        d_no_out = make_passing_suite("x86_64")
        del d_no_out["presets"]["omp"]["reset_checks"][0]["outcome"]
        self.assertFalse(judge.judge_suite(d_no_out)["passed"])

        # 3. Missing remaining_switches key or None in cleaned_checks -> red
        d_rem_missing = make_passing_suite("x86_64")
        del d_rem_missing["presets"]["claude"]["cleaned_checks"][0]["remaining_switches"]
        self.assertFalse(judge.judge_suite(d_rem_missing)["passed"])

        d_rem_null = make_passing_suite("x86_64")
        d_rem_null["presets"]["claude"]["cleaned_checks"][0]["remaining_switches"] = None
        self.assertFalse(judge.judge_suite(d_rem_null)["passed"])

        # 4. Null canary list -> red
        d_null_canary = make_passing_suite("x86_64")
        d_null_canary["presets"]["grok"]["run2_strace"]["canary_reads"]["A3_PLANTED"] = None
        self.assertFalse(judge.judge_suite(d_null_canary)["passed"])

    def test_new_agent_version_loading_extra_file_and_absent_probe_turn_red(self) -> None:
        # 1. Real readable load (opened_read_ok=True)
        d_load = make_passing_suite("x86_64")
        d_load["presets"]["omp"]["run2_strace"]["entries"].append(
            {
                "root": "home",
                "path": ".omp/agent/vnext-extra-hook.js",
                "opened_read_ok": True,
                "opened_write_ok": False,
                "opened_enoent": False,
                "opened_other_err": [],
                "probed_ok": True,
                "probed_enoent": False,
                "probed_other_err": [],
                "exec_ok": False,
                "exec_enoent": False,
                "exec_other_err": [],
                "syscalls": ["openat"],
            }
        )
        v_load = judge.judge_suite(d_load)
        self.assertFalse(v_load["passed"])
        self.assertIn(".omp/agent/vnext-extra-hook.js", " ".join(v_load["issues"]))

        # 2. Separate absent-probe red test (opened_enoent=True)
        d_probe = make_passing_suite("x86_64")
        d_probe["presets"]["claude"]["run1_strace"]["entries"].append(
            {
                "root": "home",
                "path": ".claude/vnext-absent-probe.json",
                "opened_read_ok": False,
                "opened_write_ok": False,
                "opened_enoent": True,
                "opened_other_err": [],
                "probed_ok": False,
                "probed_enoent": False,
                "probed_other_err": [],
                "exec_ok": False,
                "exec_enoent": False,
                "exec_other_err": [],
                "syscalls": ["openat"],
            }
        )
        v_probe = judge.judge_suite(d_probe)
        self.assertFalse(v_probe["passed"])
        self.assertIn(".claude/vnext-absent-probe.json", " ".join(v_probe["issues"]))

    def test_omp_arm64_requires_embedded_arm64_addon_opened_on_both_starts(self) -> None:
        # Missing embedded arm64 addon in Run 2 -> red
        d_missing = make_passing_suite("aarch64")
        d_missing["presets"]["omp"]["run2_strace"]["entries"] = [
            e
            for e in d_missing["presets"]["omp"]["run2_strace"]["entries"]
            if "pi_natives.linux-arm64.node" not in e["path"]
        ]
        v_missing = judge.judge_suite(d_missing)
        self.assertFalse(v_missing["passed"])
        self.assertIn("pi_natives.linux-arm64.node", " ".join(v_missing["issues"]))

        # Embedded arm64 addon seen only as ENOENT (opened_read_ok=False) -> red
        d_enoent = make_passing_suite("aarch64")
        for e in d_enoent["presets"]["omp"]["run1_strace"]["entries"]:
            if "pi_natives.linux-arm64.node" in e["path"]:
                e["opened_read_ok"] = False
                e["opened_enoent"] = True
        v_enoent = judge.judge_suite(d_enoent)
        self.assertFalse(v_enoent["passed"])
        self.assertIn("missing required successful read load", " ".join(v_enoent["issues"]))

        # Wrong-arch x64 addon on aarch64 -> red
        d_wrong = make_passing_suite("aarch64")
        d_wrong["presets"]["omp"]["run1_strace"]["entries"].append(
            {
                "root": "home",
                "path": ".tmp/natives/19.6.1/embedded-deadbeef/pi_natives.linux-x64.node",
                "opened_read_ok": True,
                "opened_write_ok": False,
                "opened_enoent": False,
                "opened_other_err": [],
                "probed_ok": True,
                "probed_enoent": False,
                "probed_other_err": [],
                "exec_ok": False,
                "exec_enoent": False,
                "exec_other_err": [],
                "syscalls": ["openat"],
            }
        )
        v_wrong = judge.judge_suite(d_wrong)
        self.assertFalse(v_wrong["passed"])
        self.assertIn("pi_natives.linux-x64.node", " ".join(v_wrong["issues"]))

    def test_removing_all_but_one_or_each_row_one_by_one_turns_red(self) -> None:
        base = make_passing_suite("x86_64")

        # 1. Keep only a single root probe in both starts -> red for ALL four presets
        for preset in judge.REQUIRED_PRESETS:
            d = copy.deepcopy(base)
            root_only = [e for e in d["presets"][preset]["run1_strace"]["entries"] if e["path"] == "."][:1]
            d["presets"][preset]["run1_strace"]["entries"] = copy.deepcopy(root_only)
            d["presets"][preset]["run2_strace"]["entries"] = copy.deepcopy(root_only)
            self.assertFalse(judge.judge_suite(d)["passed"], f"all-but-one paths passed for {preset}")

        # 2. Keep only one mutation target -> red for ALL four presets
        for preset in judge.REQUIRED_PRESETS:
            d = copy.deepcopy(base)
            d["presets"][preset]["mutations"]["results"] = d["presets"][preset]["mutations"]["results"][:1]
            self.assertFalse(judge.judge_suite(d)["passed"], f"all-but-one mutations passed for {preset}")

        # 3. Remove EACH expected mutation target one by one -> red every time
        for preset in judge.REQUIRED_PRESETS:
            count = len(base["presets"][preset]["mutations"]["results"])
            for idx in range(count):
                d = copy.deepcopy(base)
                removed = d["presets"][preset]["mutations"]["results"].pop(idx)
                self.assertFalse(
                    judge.judge_suite(d)["passed"],
                    f"removing mutation {removed['kind']}:{removed['path']} passed for {preset}",
                )

        # 4. Remove EACH reset_check one by one -> red every time
        for preset in judge.REQUIRED_PRESETS:
            count = len(base["presets"][preset]["reset_checks"])
            for idx in range(count):
                d = copy.deepcopy(base)
                removed = d["presets"][preset]["reset_checks"].pop(idx)
                self.assertFalse(
                    judge.judge_suite(d)["passed"],
                    f"removing reset_check {removed['path']} passed for {preset}",
                )

        # 5. Remove EACH cleaned_check one by one -> red every time
        for preset in judge.REQUIRED_PRESETS:
            count = len(base["presets"][preset]["cleaned_checks"])
            for idx in range(count):
                d = copy.deepcopy(base)
                removed = d["presets"][preset]["cleaned_checks"].pop(idx)
                self.assertFalse(
                    judge.judge_suite(d)["passed"],
                    f"removing cleaned_check {removed['path']} passed for {preset}",
                )

        # 6. Missing or failing tmp_reset_check -> red for every preset
        for preset in judge.REQUIRED_PRESETS:
            d = copy.deepcopy(base)
            d["presets"][preset]["tmp_reset_check"]["exists_after_run2"] = True
            self.assertFalse(judge.judge_suite(d)["passed"], f"surviving tmp canary passed for {preset}")

    def test_exdev_unresolved_empty_broken_and_live_red_checks(self) -> None:
        inv = judge.load_inventory()
        base = make_passing_suite("x86_64")

        # 1. EXDEV on replace is NOT proof of a lock -> red (both locked_file and locked_dir)
        d_exdev = copy.deepcopy(base)
        for res in d_exdev["presets"]["claude"]["mutations"]["results"]:
            if res["kind"] == "locked_file":
                res["attempts"]["replace"] = {"ok": False, "errno": 18, "err": "EXDEV", "same_dir": False}
                break
        self.assertFalse(judge.judge_suite(d_exdev)["passed"])

        d_dir_exdev = copy.deepcopy(base)
        for res in d_dir_exdev["presets"]["claude"]["mutations"]["results"]:
            if res["kind"] == "locked_dir":
                res["attempts"]["replace_inside"] = {"ok": False, "errno": 18, "err": "EXDEV"}
                break
        self.assertFalse(judge.judge_suite(d_dir_exdev)["passed"])

        # 1b. Reset check missing planted_before_run2 -> red
        d_unplanted = copy.deepcopy(base)
        d_unplanted["presets"]["omp"]["reset_checks"][0]["planted_before_run2"] = False
        self.assertFalse(judge.judge_suite(d_unplanted)["passed"])

        # 2. Unresolved path in strace -> red
        d_unres = copy.deepcopy(base)
        d_unres["presets"]["codex"]["run1_strace"]["unresolved_paths"] = 1
        self.assertFalse(judge.judge_suite(d_unres)["passed"])

        # 3. Timed-out phase status -> red
        d_to = copy.deepcopy(base)
        d_to["presets"]["grok"]["run2_status"]["timed_out"] = True
        self.assertFalse(judge.judge_suite(d_to)["passed"])

        # 4. Live RED check: passes ONLY when the planted readable file is BOTH opened AND read
        #    (fixture text seen in canary_reads) AND is the sole cause of failure.
        omp_base = base["presets"]["omp"]
        extra = {"root": "home", "path": ".omp/agent/vnext-unlisted-hook.js"}
        good_red_trace = copy.deepcopy(omp_base["run2_strace"])
        good_red_trace["entries"].append(
            {
                "root": "home",
                "path": extra["path"],
                "opened_read_ok": True,
                "opened_write_ok": False,
                "opened_enoent": False,
                "opened_other_err": [],
                "probed_ok": True,
                "probed_enoent": False,
                "probed_other_err": [],
                "exec_ok": False,
                "exec_enoent": False,
                "exec_other_err": [],
                "syscalls": ["openat"],
            }
        )
        good_red_trace["canary_reads"][judge.LIVE_RED_FIXTURE_MARKER] = [extra]
        ok_red = judge.judge_live_red_check(
            "omp", omp_base, good_red_trace, omp_base["run2_status"], extra, inv, arch="x86_64"
        )
        self.assertTrue(ok_red["turned_red"], ok_red)

        # Open-only without fixture text in a successful read (e.g. read() = -1 EIO) -> MUST NOT pass
        open_only_red_trace = copy.deepcopy(good_red_trace)
        open_only_red_trace["canary_reads"][judge.LIVE_RED_FIXTURE_MARKER] = []
        bad_open_only = judge.judge_live_red_check(
            "omp", omp_base, open_only_red_trace, omp_base["run2_status"], extra, inv, arch="x86_64"
        )
        self.assertFalse(bad_open_only["turned_red"])

        # Empty/broken red trace MUST NOT count as turned_red
        empty_red = judge.judge_live_red_check(
            "omp",
            omp_base,
            {"total_syscalls": 0, "resolved_file_syscalls": 0, "entries": []},
            omp_base["run2_status"],
            extra,
            inv,
            arch="x86_64",
        )
        self.assertFalse(empty_red["turned_red"])

        # Red trace that failed for an unrelated reason (e.g. ENOENT only, not opened_read_ok) -> invalid
        enoent_red_trace = copy.deepcopy(good_red_trace)
        enoent_red_trace["entries"][-1]["opened_read_ok"] = False
        enoent_red_trace["entries"][-1]["opened_enoent"] = True
        bad_enoent_red = judge.judge_live_red_check(
            "omp", omp_base, enoent_red_trace, omp_base["run2_status"], extra, inv, arch="x86_64"
        )
        self.assertFalse(bad_enoent_red["turned_red"])

    def test_only_missing_strace_or_denied_tracing_skips_the_read_check(self) -> None:
        with mock.patch("subprocess.run") as run, mock.patch("builtins.print") as report:
            run.side_effect = FileNotFoundError(2, "No such file or directory", "/usr/bin/strace")
            with self.assertRaisesRegex(unittest.SkipTest, "/usr/bin/strace"):
                self.test_pc_suite_counts_all_four_read_syscalls()
            report.assert_called_once_with(f"SKIPPED strace: {run.side_effect}", flush=True)
            run.side_effect = None
            run.return_value = subprocess.CompletedProcess([], 1, stderr="ptrace: Operation not permitted")
            with self.assertRaisesRegex(unittest.SkipTest, "ptrace: Operation not permitted"):
                self.test_pc_suite_counts_all_four_read_syscalls()
            report.assert_called_with("SKIPPED strace: ptrace: Operation not permitted", flush=True)
            run.return_value = subprocess.CompletedProcess([], 1, stderr="invalid option")
            with self.assertRaisesRegex(AssertionError, "invalid option"):
                self.test_pc_suite_counts_all_four_read_syscalls()

    def test_pc_suite_counts_all_four_read_syscalls(self) -> None:
        self.assertCountEqual(pc_suite.READ_PROGRAMS, ("read", "splice", "sendfile", "copy_file_range"))
        try:
            require_strace()
        except unittest.SkipTest as exc:
            print(f"SKIPPED strace: {exc}", flush=True)
            raise
        target = HERE.parents[1] / "target"
        target.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target) as work:
            pc_suite.self_check_read_syscalls(work_dir=Path(work))
            self.assertEqual(list(Path(work).iterdir()), [])

    def test_agents_json_matches_inventory_and_preset_versions(self) -> None:
        root = HERE.parents[1]
        agents = json.loads((HERE / "agents.json").read_text(encoding="utf-8"))["agents"]
        inv = judge.load_inventory()["presets"]
        self.assertEqual(set(agents.keys()), set(judge.REQUIRED_PRESETS))
        for name in judge.REQUIRED_PRESETS:
            version = agents[name]["version"]
            self.assertEqual(version, inv[name]["version"])
            preset_src = (root / "src/presets" / f"{name}.rs").read_text(encoding="utf-8")
            self.assertIn(f'CHECKED_VERSION: &str = "{version}";', preset_src)
            for arch in ("x86_64", "aarch64"):
                entry = agents[name][arch]
                self.assertTrue(entry["url"].startswith("https://"))
                self.assertIn(version, entry["url"])
                has_hash = any(k.endswith("sha256") or k.endswith("sha512_base64") for k in entry)
                self.assertTrue(has_hash, f"missing hash for {name} {arch}")


if __name__ == "__main__":
    unittest.main()
