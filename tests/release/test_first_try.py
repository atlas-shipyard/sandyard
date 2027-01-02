#!/usr/bin/env python3
"""Unit and planted-fault tests for first_try.py, first_try_judge.py, and release.py --first-try."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = sys.modules[name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


judge = _load("sandyard_first_try_judge_tested", ROOT / "packaging" / "first_try_judge.py")
runner = _load("sandyard_first_try_tested", ROOT / "packaging" / "first_try.py")
release = _load("sandyard_release_for_first_try", ROOT / "packaging" / "release.py")
gate_ci = _load("sandyard_gate_ci_tested", ROOT / "packaging" / "gate_ci.py")

# Automatic maintenance stays off in every test that starts Git.
GIT = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0"]
WITH_NAME_RE = re.compile(r"""with_name\(\s*["']([A-Za-z0-9_.-]+\.(?:py|tsv|json))["']\s*\)""")
LOAD_SIBLING_RE = re.compile(r"""_load_sibling\(\s*["'][^"']+["']\s*,\s*["']([^"']+)["']\s*\)""")
PARENTS_PACKAGING_RE = re.compile(
    r"""parents\[2\]\s*/\s*["']packaging["']\s*/\s*["']([^"']+)["']"""
)
ROOT_AGENTS_RE = re.compile(
    r"""ROOT\s*/\s*["']tests["']\s*/\s*["']next_start_loads["']\s*/\s*["']([^"']+)["']"""
)
DOC_PAGE_RE = re.compile(r"docs/[A-Za-z0-9_.-]+\.md")


def files_a_tool_loads(path: Path, seen: set[Path] | None = None) -> set[str]:
    """Repo files this tool loads or names, and the same for each Python file it loads."""
    seen = set() if seen is None else seen
    path = path.resolve()
    if path in seen or not path.is_file():
        return set()
    seen.add(path)
    text = path.read_text(encoding="utf-8")
    found: set[str] = set()
    here = path.parent
    for name in WITH_NAME_RE.findall(text):
        found.add(str((here / name).relative_to(ROOT)))
    for name in LOAD_SIBLING_RE.findall(text):
        found.add(str((here / name).relative_to(ROOT)))
    for name in PARENTS_PACKAGING_RE.findall(text):
        found.add(f"packaging/{name}")
    for name in ROOT_AGENTS_RE.findall(text):
        found.add(f"tests/next_start_loads/{name}")
    if path.parent == ROOT / "packaging":
        found.update(DOC_PAGE_RE.findall(text))
        if "packaging/install.sh" in text:
            found.add("packaging/install.sh")
    if re.search(r"^import evidence\b", text, re.M):
        found.add("packaging/evidence.py")
    for rel in list(found):
        if rel.endswith(".py"):
            found.update(files_a_tool_loads(ROOT / rel, seen))
    return found


def real_part_run_steps() -> dict[str, list[str]]:
    """The run steps of each part of the real ci.yml, without uses and without if."""
    parts_mod = _load("sandyard_ci_parts_for_public_log", ROOT / "tests" / "ci" / "parts.py")
    _env, yaml_steps = parts_mod.the_job((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    planned = parts_mod.plan(yaml_steps)
    return {
        part: [step["name"] for step in planned[part] if "uses" not in step and not step.get("if")]
        for part in parts_mod.PARTS
    }


def real_whole_steps() -> list[str]:
    parts_mod = _load("sandyard_ci_parts_for_whole_steps", ROOT / "tests" / "ci" / "parts.py")
    _env, yaml_steps = parts_mod.the_job((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    return [step["name"] for step in yaml_steps if not step.get("if")]


def write_public_log(
    path: Path,
    commit: str,
    *,
    system: str = "ubuntu-24.04",
    green: bool = True,
    parts: tuple[str, ...] | None = None,
    drop_step: tuple[str, str] | None = None,
) -> Path:
    """A six-part GitHub log that gate_ci can read. It asks no server."""
    ident, _, version = system.partition("-")
    wanted = parts or ("checks", "walls", "prove", "memory", "tasks", "yards")
    steps_of = real_part_run_steps()
    lines = [
        f'check ({system})\tEvery part has passed\t2026-12-30T08:00:00.0000000Z All parts together: '
        + ("success." if green else "failure.")
    ]
    for part in wanted:
        lines.append(f"Part {part} ({system})\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z Part {part} of ci.yml begins.")
        lines.append(f"Part {part} ({system})\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z === commit {commit}")
        lines.append(f"Part {part} ({system})\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z === system {ident} {version}")
        names = list(steps_of[part])
        if drop_step is not None and drop_step[0] == part:
            names = [name for name in names if name != drop_step[1]]
        for name in names:
            lines.append(
                f"Part {part} ({system})\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z ok, exit code 0, 1 s: {name}"
            )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


COMMIT = "a" * 40
TOOL_COMMIT = "c" * 64
OTHER_COMMIT = "b" * 40
SOURCE_DIGEST = "d" * 40
ARCHIVE_SHA = "1" * 64
OTHER_ARCHIVE_SHA = "9" * 64
SANDYARD_SHA = "2" * 64
WALL_SHA = "3" * 64
INSTALL_SHA = "7" * 64
PREV_VERSION = "0.5.0"
PREV_ARCHIVE_SHA = "4" * 64
IMG_SHA256 = "5" * 64
IMG_SHA512 = "6" * 128

FAKE_ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\x3e\x00" + b"\x00" * 44
FIXED_NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)


def fmt_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_step(name: str, system: str, *, checks: dict | None = None, now: datetime = FIXED_NOW) -> dict:
    spec = judge.SYSTEM_SPECS[system]
    default_checks: dict[str, dict] = {
        "desktop_packages": {"display_active": True, "graphical_target": True},
        "system_packages": {
            "packages_installed": [f"{pkg}=1.0-1" for pkg in spec.expected_packages],
        },
        "install": {
            "install_script_sha256_verified": True,
            "archive_sha256_verified": True,
            "version_commit_verified": True,
            "installed_sandyard_sha256": SANDYARD_SHA,
            "installed_wall_sha256": WALL_SHA,
        },
        "setup_and_check": (
            {"setup_ran": True, "userns_restricted": True, "check_passed": True}
            if spec.needs_setup
            else {"setup_skipped_cleanly": True, "check_passed": True}
        ),
        "first_yard": {"terminal_attached": True, "yard_created": True, "host_repo_unchanged": True},
        "diff_and_land": {"terminal_attached": True, "diff_showed_change": True, "host_repo_updated": True},
        "update_and_back": {
            "clean_before_old": True,
            "old_version_ran": True,
            "updated_to_new": True,
            "kept_yard_opened": True,
            "checkpoint_saved": True,
            "undo_restored": True,
            "downgrade_opened_kept_yard": True,
        },
        "remove": {
            "binary_gone": True,
            "lib_dir_gone": True,
            "setup_files_gone": True,
            "settings_kept_after_remove": True,
            "logs_kept_after_remove": True,
            "yards_kept_after_remove": True,
            "systemctl_checked": True,
            "pgrep_checked": True,
            "remove_everything_clean": True,
            "unexpected_leftovers": [],
            "leftover_units": [],
            "leftover_processes": [],
        },
    }
    return {
        "name": name,
        "result": "passed",
        "returncode": 0,
        "started": fmt_utc(now - timedelta(minutes=2)),
        "ended": fmt_utc(now - timedelta(minutes=1)),
        "seconds": 10.0,
        "output": f"step {name} completed cleanly\n",
        "checks": copy.deepcopy(default_checks[name] if checks is None else checks),
    }


def make_record(
    system: str,
    *,
    commit: str = COMMIT,
    first_try_commit: str = TOOL_COMMIT,
    source_digest: str = SOURCE_DIGEST,
    archive_sha: str = ARCHIVE_SHA,
    sandyard_sha: str = SANDYARD_SHA,
    wall_sha: str = WALL_SHA,
    install_sha: str = INSTALL_SHA,
    previous_version: str = PREV_VERSION,
    previous_sha: str = PREV_ARCHIVE_SHA,
    now: datetime = FIXED_NOW,
) -> dict:
    spec = judge.SYSTEM_SPECS[system]
    if system == "ubuntu-24.04":
        img = {
            "name": spec.expected_image_name,
            "url": spec.expected_image_url,
            "checksum_algorithm": "sha256",
            "checksum": IMG_SHA256,
            "sha256": IMG_SHA256,
            "verification": "gpg-signed SHA256SUMS",
            "origin": spec.image_origin,
            "note": "Untouched official ubuntu-24.04 cloud image.",
        }
        kernel = "6.8.0-100-generic"
    elif system == "ubuntu-26.04":
        img = {
            "name": spec.expected_image_name,
            "url": spec.expected_image_url,
            "checksum_algorithm": "sha256",
            "checksum": IMG_SHA256,
            "sha256": IMG_SHA256,
            "verification": "gpg-signed SHA256SUMS",
            "origin": spec.image_origin,
            "note": "Untouched official ubuntu-26.04 cloud image.",
        }
        kernel = "7.0.0-48-generic"
    elif system == "debian-13":
        img = {
            "name": spec.expected_image_name,
            "url": spec.expected_image_url,
            "checksum_algorithm": "sha512",
            "checksum": IMG_SHA512,
            "sha256": IMG_SHA256,
            "verification": "official HTTPS SHA512SUMS",
            "origin": spec.image_origin,
            "note": "Untouched official debian-13 cloud image.",
        }
        kernel = "6.12.122+deb13-amd64"
    elif system == "debian-13-desktop":
        img = {
            "name": spec.expected_image_name,
            "url": spec.expected_image_url,
            "checksum_algorithm": "sha512",
            "checksum": IMG_SHA512,
            "sha256": IMG_SHA256,
            "verification": "official HTTPS SHA512SUMS",
            "origin": spec.image_origin,
            "note": (
                "Started from the untouched official Debian 13 generic cloud image "
                "and installed task-gnome-desktop inside the machine before Sandyard."
            ),
        }
        kernel = "6.12.122+deb13-amd64"
    elif system == "arch":
        img = {
            "name": spec.expected_image_name,
            "url": spec.expected_image_url,
            "checksum_algorithm": "sha256",
            "checksum": IMG_SHA256,
            "sha256": IMG_SHA256,
            "verification": "SHA256 + gpg .sig",
            "origin": spec.image_origin,
            "note": "Untouched official arch cloud image.",
        }
        kernel = "7.3.8-arch1-1"
    else:
        raise AssertionError(system)

    steps = [make_step(step_name, system, now=now) for step_name in spec.steps]
    for st in steps:
        if st["name"] == "install":
            st["checks"]["installed_sandyard_sha256"] = sandyard_sha
            st["checks"]["installed_wall_sha256"] = wall_sha

    installed_ver = (
        f"sandyard 0.7.0 (source {source_digest[:12]})"
        if source_digest
        else f"sandyard 0.6.0 ({commit[:12]})"
    )
    return {
        "format_version": judge.FORMAT_VERSION,
        "script": judge.SCRIPT_PATH,
        "system": system,
        "os_id": spec.os_id,
        "os_version_id": spec.os_version_id or "",
        "arch": "x86_64",
        "kernel": kernel,
        "commit": commit,
        "first_try_commit": first_try_commit,
        "source_digest": source_digest,
        "archive_name": judge.ARCHIVE_NAME,
        "archive_sha256": archive_sha,
        "sandyard_sha256": sandyard_sha,
        "sandyard_wall_sha256": wall_sha,
        "install_script_sha256": install_sha,
        "offline_tools_used": False,
        "installed_version": installed_ver,
        "previous_version": previous_version,
        "previous_archive_sha256": previous_sha,
        "image": img,
        "omarchy_note": runner.OMARCHY_NOTE if spec.needs_omarchy_note else "",
        "started": fmt_utc(now - timedelta(minutes=5)),
        "ended": fmt_utc(now - timedelta(minutes=1)),
        "seconds": 120.0,
        "queue_wait_seconds": 0.0,
        "result": "passed",
        "steps": steps,
    }


def make_fake_archive(
    base: Path,
    *,
    sandyard: bytes = FAKE_ELF + b"s",
    wall: bytes = FAKE_ELF + b"w",
) -> tuple[Path, dict[str, str]]:
    archive = base / judge.ARCHIVE_NAME
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in (("sandyard", sandyard), ("sandyard-wall", wall)):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    digests = {
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "sandyard_sha256": hashlib.sha256(sandyard).hexdigest(),
        "sandyard_wall_sha256": hashlib.sha256(wall).hexdigest(),
    }
    (base / (judge.ARCHIVE_NAME + ".sha256")).write_text(
        f"{digests['archive_sha256']}  {judge.ARCHIVE_NAME}\n",
        encoding="utf-8",
    )
    return archive, digests


def git_run(repo: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    cmd = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args]
    return subprocess.run(
        cmd,
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


class FirstTryJudgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-first-try-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def write_set(self, records: dict[str, dict]) -> Path:
        folder = self.base / f"set-{len(list(self.base.iterdir()))}"
        folder.mkdir()
        for name, rec in records.items():
            (folder / f"{name}.json").write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        return folder

    def fresh_records(self, **kwargs) -> dict[str, dict]:
        return {s: make_record(s, **kwargs) for s in judge.REQUIRED_SYSTEMS}

    def judge_ok(self, folder: Path, **overrides):
        kwargs = dict(
            expected_commit=COMMIT,
            expected_archive_sha256=ARCHIVE_SHA,
            expected_install_sha256=INSTALL_SHA,
            expected_previous_version=PREV_VERSION,
            expected_previous_sha256=PREV_ARCHIVE_SHA,
            expected_source_digest=SOURCE_DIGEST,
            max_age_days=3,
            now=FIXED_NOW,
        )
        kwargs.update(overrides)
        return judge.judge_files([folder], **kwargs)

    def test_green_when_all_five_pass_and_match_archive_and_installer(self) -> None:
        archive, digests = make_fake_archive(self.base)
        inst = self.base / "install.sh"
        inst.write_text("#!/bin/sh\nrelease=https://github.com/atlas-shipyard/sandyard/releases/latest/download/sandyard-x86_64-linux.tar.gz\n", encoding="utf-8")
        inst_sha = hashlib.sha256(inst.read_bytes()).hexdigest()
        records = self.fresh_records(
            archive_sha=digests["archive_sha256"],
            sandyard_sha=digests["sandyard_sha256"],
            wall_sha=digests["sandyard_wall_sha256"],
            install_sha=inst_sha,
            now=datetime.now(timezone.utc),
        )
        folder = self.write_set(records)

        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = judge.main([
                "--commit", COMMIT,
                "--archive", str(archive),
                "--install-script", str(inst),
                "--previous-version", PREV_VERSION,
                "--previous-sha256", PREV_ARCHIVE_SHA,
                "--source-digest", SOURCE_DIGEST,
                str(folder),
            ])
        self.assertEqual(code, 0, err.getvalue())
        text = out.getvalue()
        self.assertIn("GREEN:", text)
        self.assertIn(inst_sha, text)
        self.assertIn(f"{PREV_VERSION} ({PREV_ARCHIVE_SHA})", text)
        self.assertIn("Omarchy itself was not tried", text)
        self.assertIn("task-gnome-desktop", text)

    def test_cli_demands_commit_archive_install_and_previous(self) -> None:
        folder = self.write_set(self.fresh_records())
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                judge.main([str(folder)])
        self.assertEqual(ctx.exception.code, 2)

    def test_planted_missing_system_and_extra_dir_entries_are_red(self) -> None:
        for missing in judge.REQUIRED_SYSTEMS:
            with self.subTest(missing=missing):
                records = self.fresh_records()
                del records[missing]
                folder = self.write_set(records)
                ok, errors, _ = self.judge_ok(folder)
                self.assertFalse(ok)
                self.assertTrue(any("missing required systems" in e and missing in e for e in errors), errors)

        # Extra file (.old) and subdirectory inside result dir must both be RED.
        folder = self.write_set(self.fresh_records())
        (folder / "arch.json.old").write_text("{}", encoding="utf-8")
        ok, errors, _ = self.judge_ok(folder)
        self.assertFalse(ok)
        self.assertTrue(any("unexpected extra file" in e for e in errors), errors)

        folder2 = self.write_set(self.fresh_records())
        (folder2 / "sub").mkdir()
        ok2, errors2, _ = self.judge_ok(folder2)
        self.assertFalse(ok2)
        self.assertTrue(any("unexpected non-file entry" in e for e in errors2), errors2)

    def test_planted_each_step_fault_turns_judge_red(self) -> None:
        """One planted fault per step proves every step is genuinely checked."""
        step_faults = [
            ("debian-13-desktop", "desktop_packages", lambda s: s["checks"].__setitem__("display_active", False)),
            ("ubuntu-24.04", "system_packages", lambda s: s["checks"].__setitem__("packages_installed", ["cowsay=3.0"])),
            ("ubuntu-24.04", "install", lambda s: s["checks"].__setitem__("installed_sandyard_sha256", "0" * 64)),
            ("ubuntu-26.04", "setup_and_check", lambda s: s["checks"].__setitem__("userns_restricted", False)),
            ("debian-13", "first_yard", lambda s: s["checks"].__setitem__("terminal_attached", False)),
            ("debian-13", "diff_and_land", lambda s: s["checks"].__setitem__("host_repo_updated", False)),
            ("arch", "update_and_back", lambda s: s["checks"].__setitem__("clean_before_old", False)),
            ("ubuntu-24.04", "remove", lambda s: s["checks"].__setitem__("yards_kept_after_remove", False)),
            ("arch", "remove", lambda s: s["checks"].__setitem__("systemctl_checked", False)),
            ("arch", "remove", lambda s: s["checks"].__setitem__("pgrep_checked", False)),
            ("arch", "remove", lambda s: s["checks"].__setitem__("unexpected_leftovers", ["$HOME/.cache/sandyard/left"])),
        ]
        covered = {step_name for _, step_name, _ in step_faults}
        self.assertEqual(covered, set(judge.DESKTOP_STEPS))

        for system, step_name, mutate in step_faults:
            with self.subTest(system=system, step=step_name):
                records = self.fresh_records()
                step = next(s for s in records[system]["steps"] if s["name"] == step_name)
                mutate(step)
                folder = self.write_set(records)
                ok, errors, _ = self.judge_ok(folder)
                self.assertFalse(ok)
                self.assertTrue(any(step_name in e for e in errors), errors)

    def test_planted_stale_inverted_version_install_previous_and_offline_faults(self) -> None:
        # 1. Older than 3 days -> RED.
        old_time = FIXED_NOW - timedelta(days=4)
        folder = self.write_set(self.fresh_records(now=old_time))
        ok, errors, _ = self.judge_ok(folder)
        self.assertFalse(ok)
        self.assertTrue(any("too old" in e for e in errors), errors)

        # 2. Ended before started -> RED.
        recs = self.fresh_records()
        recs["arch"]["started"] = fmt_utc(FIXED_NOW)
        recs["arch"]["ended"] = fmt_utc(FIXED_NOW - timedelta(minutes=2))
        ok, errors, _ = self.judge_ok(self.write_set(recs))
        self.assertFalse(ok)
        self.assertTrue(any("earlier than started" in e for e in errors), errors)

        # 3. Wrong installed_version (commit unknown or mismatched hash) -> RED.
        for bad_ver in ("sandyard 0.7.0 (commit unknown)", "sandyard 9.9.9 (ffffffffffff)", "sandyard 0.7.0 (source ffffffffffff)"):
            recs = self.fresh_records()
            for r in recs.values():
                r["installed_version"] = bad_ver
            ok, errors, _ = self.judge_ok(self.write_set(recs))
            self.assertFalse(ok, bad_ver)

        # 4. Wrong install_script_sha256 -> RED.
        recs = self.fresh_records(install_sha="8" * 64)
        ok, errors, _ = self.judge_ok(self.write_set(recs))
        self.assertFalse(ok)
        self.assertTrue(any("install_script_sha256" in e for e in errors), errors)

        # 5. Wrong previous_version / previous_archive_sha256 -> RED.
        recs = self.fresh_records(previous_version="0.1.0")
        ok, errors, _ = self.judge_ok(self.write_set(recs))
        self.assertFalse(ok)
        self.assertTrue(any("previous_version" in e for e in errors), errors)

        # 6. Offline tools used -> RED.
        recs = self.fresh_records()
        recs["debian-13"]["offline_tools_used"] = True
        ok, errors, _ = self.judge_ok(self.write_set(recs))
        self.assertFalse(ok)
        self.assertTrue(any("offline_tools_used" in e for e in errors), errors)

        # 7. Wrong official image name/URL -> RED.
        recs = self.fresh_records()
        recs["ubuntu-24.04"]["image"]["name"] = "resolute-server-cloudimg-amd64.img"
        recs["ubuntu-24.04"]["image"]["url"] = "https://cloud-images.ubuntu.com/minimal/x.img"
        ok, errors, _ = self.judge_ok(self.write_set(recs))
        self.assertFalse(ok)
        self.assertTrue(any("image.name" in e for e in errors) and any("image.url" in e for e in errors), errors)

        # 8. Skipped, empty output, returncode 127 -> RED.
        recs = self.fresh_records()
        next(s for s in recs["arch"]["steps"] if s["name"] == "first_yard")["result"] = "skipped"
        self.assertFalse(self.judge_ok(self.write_set(recs))[0])

        recs = self.fresh_records()
        next(s for s in recs["debian-13"]["steps"] if s["name"] == "diff_and_land")["output"] = " \n"
        self.assertFalse(self.judge_ok(self.write_set(recs))[0])

        recs = self.fresh_records()
        next(s for s in recs["ubuntu-24.04"]["steps"] if s["name"] == "install")["returncode"] = 127
        self.assertFalse(self.judge_ok(self.write_set(recs))[0])

    def test_a_forty_character_first_try_commit_is_refused(self) -> None:
        rec = make_record("ubuntu-24.04", first_try_commit="a" * 40)
        _system, errors = judge.validate_record(
            rec,
            expected_commit=COMMIT,
            expected_archive_sha256=ARCHIVE_SHA,
            expected_install_sha256=INSTALL_SHA,
            expected_previous_version=PREV_VERSION,
            expected_previous_sha256=PREV_ARCHIVE_SHA,
            expected_source_digest=SOURCE_DIGEST,
            max_age_days=3,
            now=FIXED_NOW,
        )
        self.assertTrue(any("first_try_commit must be the 64-char digest" in error for error in errors), errors)


class FirstTryRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        (ROOT / "target").mkdir(exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="test-first-try-runner-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def test_refuses_non_empty_out_dir_and_requires_previous_args(self) -> None:
        archive, _ = make_fake_archive(self.base)
        out_dir = self.base / "out"
        out_dir.mkdir()
        (out_dir / "ubuntu-24.04.json").write_text("{}", encoding="utf-8")
        work_dir = self.base / "work"

        # Missing --previous-version / --previous-sha256 -> exit 2.
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                runner.main(["--archive", str(archive), "--out", str(out_dir), "--work-dir", str(work_dir)])
        self.assertEqual(ctx.exception.code, 2)

        # Non-empty --out -> refused immediately with exit 1.
        err = io.StringIO()
        with redirect_stderr(err):
            code = runner.main([
                "--archive", str(archive),
                "--commit", COMMIT,
                "--previous-version", PREV_VERSION,
                "--previous-sha256", PREV_ARCHIVE_SHA,
                "--out", str(out_dir),
                "--work-dir", str(work_dir),
            ])
        self.assertEqual(code, 1)
        self.assertIn("not empty", err.getvalue())

    def test_the_tool_revision_is_the_digest_of_its_files(self) -> None:
        digest = runner.running_tool_digest()
        self.assertEqual(
            digest,
            judge.tool_digest_of({
                judge.SCRIPT_PATH: (ROOT / "packaging" / "first_try.py").read_bytes(),
                judge.JUDGE_PATH: (ROOT / "packaging" / "first_try_judge.py").read_bytes(),
            }),
        )
        self.assertEqual(len(digest), 64)
        other = self.base / "other-repo"
        other.mkdir()
        subprocess.run([*GIT, "init", "-q", "-b", "main"], cwd=other, check=True)
        (other / "README.md").write_text("other\n", encoding="utf-8")
        subprocess.run([*GIT, "add", "README.md"], cwd=other, check=True)
        subprocess.run(
            [*GIT, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "other"],
            cwd=other,
            check=True,
        )
        head = subprocess.check_output([*GIT, "rev-parse", "HEAD"], cwd=other, text=True).strip()
        self.assertNotEqual(digest, head)
        self.assertEqual(runner.running_tool_digest(), digest)

    def test_a_tool_commit_that_is_not_the_running_digest_is_refused(self) -> None:
        archive, _ = make_fake_archive(self.base)
        out_dir = self.base / "out-tool-commit"
        work_dir = self.base / "work-tool-commit"
        err = io.StringIO()
        with mock.patch.object(runner, "check_host_tools"), redirect_stderr(err):
            code = runner.main([
                "--archive", str(archive),
                "--commit", COMMIT,
                "--tool-commit", "0" * 64,
                "--previous-version", PREV_VERSION,
                "--previous-sha256", PREV_ARCHIVE_SHA,
                "--out", str(out_dir),
                "--work-dir", str(work_dir),
            ])
        self.assertEqual(code, 1)
        self.assertIn("--tool-commit must be the digest of the running first_try.py and first_try_judge.py files", err.getvalue())

    def test_gpg_never_touches_user_gnupg(self) -> None:
        calls: list[tuple[tuple, dict]] = []

        def fake_run_host(*cmd, **kwargs):
            calls.append((cmd, kwargs))
            if "--show-keys" in cmd:
                return f"fpr:::::::::{runner.UBUNTU_CLOUD_KEY}:\n"
            if cmd[0] == "gpgv":
                return f"[GNUPG:] VALIDSIG {runner.UBUNTU_CLOUD_KEY} 2026-01-01 0 0 4 0 1 8 00 {runner.UBUNTU_CLOUD_KEY}\n"
            return ""

        key_file = self.base / "key.asc"
        key_file.write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n", encoding="utf-8")
        with mock.patch.object(runner, "fetch_gpg_key", return_value=key_file), mock.patch.object(
            runner, "run_host", side_effect=fake_run_host
        ):
            runner.verify_gpg_signature(self.base, runner.UBUNTU_CLOUD_KEY, self.base / "sig", self.base / "msg")

        self.assertEqual(len(calls), 3)
        for cmd, kwargs in calls:
            self.assertIn("--homedir", cmd)
            self.assertIn("GNUPGHOME", kwargs.get("extra_env", {}))
            self.assertTrue(str(kwargs["extra_env"]["GNUPGHOME"]).startswith(str(self.base)))

    def test_fetch_https_passes_curl_limits_and_aborts_on_stalled_server(self) -> None:
        # 1. Verify curl flags match install.sh safety limits.
        seen_cmd: list[str] = []

        def fake_run_host(*cmd, **kwargs):
            seen_cmd.extend(str(c) for c in cmd)
            out_idx = seen_cmd.index("-o") + 1
            Path(seen_cmd[out_idx]).write_bytes(b"ok")
            return ""

        with mock.patch.object(runner, "run_host", side_effect=fake_run_host):
            runner.fetch_https("https://example.invalid/file", self.base / "file", max_bytes=1024, max_time=15)
        for flag in ("--connect-timeout", "--speed-limit", "--speed-time", "--max-time", "--max-filesize"):
            self.assertIn(flag, seen_cmd)

        # 2. Real local TCP server that accepts and sends nothing: curl must abort quickly.
        srv = socket.create_server(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        accepted: list[socket.socket] = []

        def stall_accept():
            try:
                conn, _ = srv.accept()
                accepted.append(conn)
                time.sleep(10)
            except OSError:
                pass

        t = threading.Thread(target=stall_accept, daemon=True)
        t.start()
        try:
            t0 = time.monotonic()
            with self.assertRaises(runner.FirstTryError):
                runner.fetch_https(
                    f"https://127.0.0.1:{port}/stall",
                    self.base / "stalled",
                    max_bytes=1024,
                    max_time=3,
                    connect_timeout=2,
                    speed_limit=1000,
                    speed_time=2,
                    retries=0,
                )
            self.assertLess(time.monotonic() - t0, 8.0)
        finally:
            for c in accepted:
                c.close()
            srv.close()

    def test_acquire_slot_aborts_immediately_on_stop_event(self) -> None:
        slot_dir = self.base / "slots"
        slot_dir.mkdir()
        (slot_dir / "places").write_text("1\n", encoding="utf-8")
        # Hold queue.lock externally so acquire_slot must wait.
        import fcntl

        q = (slot_dir / "queue.lock").open("w", encoding="utf-8")
        fcntl.flock(q, fcntl.LOCK_EX | fcntl.LOCK_NB)
        runner.STOP_EVENT.clear()
        try:
            threading.Timer(0.3, runner.STOP_EVENT.set).start()
            t0 = time.monotonic()
            with self.assertRaises(runner.CancelledError):
                with runner.acquire_slot(slot_dir, 1, 1, 1, self.base):
                    pass
            self.assertLess(time.monotonic() - t0, 2.0)
        finally:
            runner.STOP_EVENT.clear()
            q.close()

    def test_check_host_resources_refuses_low_memory(self) -> None:
        with mock.patch.object(runner, "available_memory_bytes", return_value=2 * runner.GIB):
            with self.assertRaises(runner.FirstTryError) as ctx:
                runner.check_host_resources(self.base, 1, 4, 4)
        self.assertIn("available memory", str(ctx.exception))

    def test_check_published_url_extracts_and_verifies_sidecars(self) -> None:
        archive, digests = make_fake_archive(self.base)
        inst = self.base / "install.sh"
        inst.write_text(
            "#!/bin/sh\n"
            "release=https://github.com/atlas-shipyard/sandyard/releases/latest/download/sandyard-x86_64-linux.tar.gz\n",
            encoding="utf-8",
        )
        inst_sha = hashlib.sha256(inst.read_bytes()).hexdigest()

        def fake_fetch(url: str, target: Path, **_kw):
            name = url.rsplit("/", 1)[1]
            if name == judge.ARCHIVE_NAME:
                shutil.copyfile(archive, target)
            elif name == judge.ARCHIVE_NAME + ".sha256":
                target.write_text(f"{digests['archive_sha256']}  {judge.ARCHIVE_NAME}\n", encoding="utf-8")
            elif name == "install.sh":
                shutil.copyfile(inst, target)
            elif name == "install.sh.sha256":
                target.write_text(f"{inst_sha}  install.sh\n", encoding="utf-8")
            else:
                raise runner.FirstTryError("404")

        with mock.patch.object(runner, "fetch_https", side_effect=fake_fetch):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = runner.check_published_url(
                    install_script=inst,
                    work_dir=self.base / "pub-work",
                    expected_archive_sha256=digests["archive_sha256"],
                    expected_install_sha256=inst_sha,
                )
        self.assertEqual(rc, 0)
        self.assertIn("GREEN: published URL verified", out.getvalue())

        # Wrong archive digest fails closed.
        with mock.patch.object(runner, "fetch_https", side_effect=fake_fetch):
            with self.assertRaises(runner.FirstTryError):
                runner.check_published_url(
                    install_script=inst,
                    work_dir=self.base / "pub-work",
                    expected_archive_sha256="0" * 64,
                )

    def test_sh_c_with_devnull_prevents_stdin_draining(self) -> None:
        script = "cat >/dev/null\nprintf 'FIRST_TRY_PROOF survived=1\\n'\n"
        done = subprocess.run(
            ["/bin/sh", "-c", script],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(runner.parse_proofs(done.stdout), {"survived": "1"})

    def test_step_remove_ends_at_each_program_that_is_still_there(self) -> None:
        """A false `test` before `&&` does not end a script under `set -e`, so each of them stands alone."""
        scripts: list[str] = []

        class FakeVM:
            def run_ssh(self, _user: str, script: str, timeout: float = 0.0) -> tuple[int, str]:
                scripts.append(script)
                return 0, ""

        runner.step_remove(FakeVM(), needs_setup=False, is_desktop=False)
        [script] = scripts
        checks = script.split("--remove --yes\n", 1)[1].split("# docs/install.md promises", 1)[0]
        # The two folders of the system are looked for below the home folder too, so that nothing here is touched.
        checks = checks.replace(" /usr/lib/", ' "$HOME"/usr/lib/').replace(" /etc/", ' "$HOME"/etc/')
        self.assertEqual(checks.count('"$HOME"/'), 4)

        def run(home: Path) -> subprocess.CompletedProcess[str]:
            env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
            return subprocess.run(["bash", "-c", "set -eu\n" + checks], env=env, capture_output=True, text=True, timeout=30)

        clean = self.base / "clean"
        clean.mkdir()
        self.assertEqual(run(clean).returncode, 0)
        self.assertIn("setup_files_gone=1", run(clean).stdout)
        places = {
            ".local/bin/sandyard": "binary_gone",
            ".local/lib/sandyard": "lib_dir_gone",
            "usr/lib/sandyard": "setup_files_gone",
            "etc/apparmor.d/sandyard": "setup_files_gone",
        }
        for place, proof in places.items():
            for kind in ("file", "link"):
                home = self.base / f"{proof}-{kind}-{place.replace('/', '-')}"
                left = home / place
                left.parent.mkdir(parents=True)
                left.write_text("x") if kind == "file" else left.symlink_to("nothing")
                result = run(home)
                self.assertNotEqual(result.returncode, 0, (place, kind))
                self.assertNotIn(f"{proof}=1", result.stdout, (place, kind))

    def test_step_remove_checks_kept_yard_contents_not_just_directory(self) -> None:
        captured: list[str] = []

        class FakeVM:
            def run_ssh(self, _user: str, script: str, timeout: float = 0.0) -> tuple[int, str]:
                captured.append(script)
                return 0, ""

        runner.step_remove(FakeVM(), needs_setup=False, is_desktop=False)
        self.assertEqual(len(captured), 1)
        check_line = 'grep -rFxq --include=note.txt from-old-release "$HOME/.local/share/sandyard/yards/kept"'
        self.assertIn(f'test -d "$HOME/.local/share/sandyard/yards/kept"\n{check_line}\n', captured[0])

        # Verify the exact check passes when note.txt is preserved and fails when yards/kept is emptied.
        fake_home = self.base / "fake-home"
        kept_copy = fake_home / ".local" / "share" / "sandyard" / "yards" / "kept" / "copy"
        kept_copy.mkdir(parents=True)
        (kept_copy / "note.txt").write_text("from-old-release\n", encoding="utf-8")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(fake_home)}
        ok = subprocess.run(["/bin/sh", "-eu", "-c", check_line], env=env, capture_output=True, check=False)
        self.assertEqual(ok.returncode, 0)

        shutil.rmtree(kept_copy)
        bad = subprocess.run(["/bin/sh", "-eu", "-c", check_line], env=env, capture_output=True, check=False)
        self.assertNotEqual(bad.returncode, 0)


class ReleaseFastFirstTryTests(unittest.TestCase):
    """Tests packaging/release.py --fast base pinning, eligibility, --gate, --measure, and --first-try."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-release-first-try-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        (self.repo / "packaging").mkdir()
        (self.repo / ".github" / "workflows").mkdir(parents=True)
        (self.repo / "docs").mkdir()
        (self.repo / "src" / "prove").mkdir(parents=True)
        (self.repo / "tests" / "release").mkdir(parents=True)
        (self.repo / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
        (self.repo / "Cargo.toml").write_text('[package]\nname = "sandyard"\nversion = "0.6.0"\n', encoding="utf-8")
        (self.repo / "Cargo.lock").write_text('[[package]]\nname = "sandyard"\nversion = "0.6.0"\n', encoding="utf-8")
        (self.repo / "CHANGELOG.md").write_text("# Changelog\n\n## 0.6.0\n\n- Full release.\n", encoding="utf-8")
        (self.repo / "README.md").write_text("# Sandyard\n", encoding="utf-8")
        (self.repo / "docs/install.md").write_text("# Install\n", encoding="utf-8")
        (self.repo / "src/lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
        (self.repo / "src/prove/curves.txt").write_text("curve v1\n", encoding="utf-8")
        (self.repo / ".github/workflows/ci.yml").write_text(
            "name: CI\njobs:\n  check:\n    steps:\n"
            "      - name: Run tests\n        run: true\n"
            "      - name: Keep only the dependencies for the cache\n        run: true\n"
            "      - name: What was left\n        if: failure()\n        run: true\n",
            encoding="utf-8",
        )
        (self.repo / "tests/release/requirements.tsv").write_text(
            "requirement\ttests\tenv\n"
            "Auto req one\tfoo::test_one\t\n"
            "Person req one\tneeds a person: eight hours\t\n",
            encoding="utf-8",
        )
        (self.repo / "packaging/install.sh").write_text(
            '#!/bin/sh\nif [ "$(uname -m)" = "aarch64" ]; then echo "Arm64 Linux is not supported in this build" >&2; exit 1; fi\necho install\n',
            encoding="utf-8",
        )
        (self.repo / "packaging/archive.sh").write_text("#!/bin/sh\necho archive\n", encoding="utf-8")
        (self.repo / "packaging/first_try.py").write_text("# first_try v1\n", encoding="utf-8")
        (self.repo / "packaging/first_try_judge.py").write_text("# judge v1\n", encoding="utf-8")
        (self.repo / "packaging/program-files.txt").write_text(
            "Cargo.lock\nCargo.toml\nLICENSE\npackaging/install.sh\npackaging/program-files.txt\nsrc\n",
            encoding="utf-8",
        )
        git_run(self.repo, "init", "-q", "-b", "main")
        git_run(self.repo, "add", "-A")
        git_run(self.repo, "commit", "-qm", "full release 0.6.0")
        self.c_full = git_run(self.repo, "rev-parse", "HEAD")
        git_run(self.repo, "tag", "v0.6.0")

        # Advance to 0.7.0 with only version bumps + last-full pin. curves.txt stays, because a change of it is a program change.
        (self.repo / "Cargo.toml").write_text('[package]\nname = "sandyard"\nversion = "0.7.0"\n', encoding="utf-8")
        (self.repo / "Cargo.lock").write_text('[[package]]\nname = "sandyard"\nversion = "0.7.0"\n', encoding="utf-8")
        (self.repo / "CHANGELOG.md").write_text("# Changelog\n\n## 0.7.0\n\n- Fast release.\n", encoding="utf-8")
        (self.repo / "packaging/last-full-release.txt").write_text(
            f"# Last full release\n0.6.0 {PREV_ARCHIVE_SHA} {self.c_full}\n",
            encoding="utf-8",
        )
        git_run(self.repo, "add", "-A")
        git_run(self.repo, "commit", "-qm", "fast release 0.7.0")
        self.c1 = git_run(self.repo, "rev-parse", "HEAD")
        self.source1 = release.evidence.source_digest(self.repo, self.c1)
        self.install_sha = hashlib.sha256((self.repo / "packaging/install.sh").read_bytes()).hexdigest()
        self.built = release.BuiltArchive(
            commit=self.c1,
            archive_bytes=b"fake-archive",
            checksum_bytes=f"{ARCHIVE_SHA}  sandyard-x86_64-linux.tar.gz\n".encode("utf-8"),
            archive_sha256=ARCHIVE_SHA,
            sandyard_sha256=SANDYARD_SHA,
            sandyard_wall_sha256=WALL_SHA,
            nono_version="0.83.0",
            nono_sha256="a" * 64,
            pixi_version="0.87.0",
            pixi_sha256="b" * 64,
            source=self.source1,
        )

    def write_five(
        self,
        commit: str,
        tool_commit: str,
        *,
        source: str | None = None,
        version: str = "0.7.0",
        prev_version: str = "0.6.0",
        prev_sha: str = PREV_ARCHIVE_SHA,
        now: datetime = FIXED_NOW,
        offline: bool = False,
    ) -> Path:
        folder = self.base / f"ft-{len(list(self.base.iterdir()))}"
        folder.mkdir()
        src = self.source1 if source is None else source
        tool_digest = judge.tool_digest_of({
            name: subprocess.check_output([*GIT, "-C", str(self.repo), "show", f"{tool_commit}:{name}"])
            for name in judge.TOOL_FILES
        })
        for system in judge.REQUIRED_SYSTEMS:
            rec = make_record(
                system,
                commit=commit,
                first_try_commit=tool_digest,
                source_digest=src,
                install_sha=self.install_sha,
                previous_version=prev_version,
                previous_sha=prev_sha,
                now=now,
            )
            rec["installed_version"] = f"sandyard {version} (source {src[:12]})"
            rec["offline_tools_used"] = offline
            (folder / f"{system}.json").write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        return folder

    def write_gate(
        self,
        commit: str,
        *,
        writer_family: str = "gemini",
        readings: list[dict] | None = None,
        ci_24_failed: int = 0,
        ci_26_result: str = "passed",
        ci_26_system: str = "ubuntu-26.04",
        ci_26_output_sha: str = "2" * 64,
        ci_24_steps: list[str] | None = None,
        ci_26_steps: list[str] | None = None,
        ci_24_parts: dict[str, list[str]] | None = None,
        ci_26_parts: dict[str, list[str]] | None = None,
        ci_commit: str | None = None,
    ) -> Path:
        c = ci_commit or commit
        default_steps = ["Run tests", "Keep only the dependencies for the cache"]
        if ci_24_parts is not None and ci_24_steps is None:
            ci_24_steps = [name for steps in ci_24_parts.values() for name in steps]
        if ci_26_parts is not None and ci_26_steps is None:
            ci_26_steps = [name for steps in ci_26_parts.values() for name in steps]
        s24 = default_steps if ci_24_steps is None else ci_24_steps
        s26 = default_steps if ci_26_steps is None else ci_26_steps
        payload = {
            "writer_family": writer_family,
            "ci": {
                "ubuntu-24.04": {
                    "system": "ubuntu-24.04",
                    "commit": c,
                    "result": "passed",
                    "passed": len(s24),
                    "failed": ci_24_failed,
                    "output_sha256": "1" * 64,
                    "steps": s24,
                },
                "ubuntu-26.04": {
                    "system": ci_26_system,
                    "commit": c,
                    "result": ci_26_result,
                    "passed": len(s26),
                    "failed": 0,
                    "output_sha256": ci_26_output_sha,
                    "steps": s26,
                },
            },
            "readings": readings
            if readings is not None
            else [
                {
                    "family": "claude",
                    "commit": commit,
                    "verdict": "READY",
                    "report_sha256": "3" * 64,
                }
            ],
        }
        for system, parts in (("ubuntu-24.04", ci_24_parts), ("ubuntu-26.04", ci_26_parts)):
            if parts is not None:
                payload["ci"][system]["parts"] = parts
        path = self.base / f"gate-{len(list(self.base.iterdir()))}.json"
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def write_auto_json(
        self,
        name: str,
        os_id: str,
        os_ver: str,
        system: str,
        kernel: str,
        *,
        commit: str,
        source: str,
        version: str = "0.7.0",
        desktop_check: str = "desktop not checked",
        arch: str = "x86_64",
        run_result: str = "passed",
        in_place_sha: str = SANDYARD_SHA,
        now_utc: datetime | None = None,
    ) -> Path:
        ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        path = self.base / name
        payload = {
            "system": system,
            "os_id": os_id,
            "os_version_id": os_ver,
            "arch": arch,
            "kernel": kernel,
            "time": ts,
            "version": version,
            "source": source[:12],
            "archive_sha256": ARCHIVE_SHA,
            "sandyard_sha256": SANDYARD_SHA,
            "sandyard_wall_sha256": WALL_SHA,
            "desktop_check": desktop_check,
            "tests_tree": commit,
            "results": [
                {
                    "requirement": "Auto req one",
                    "result": "passed",
                    "tests": ["foo::test_one"],
                    "test_build": [],
                    "runs": [
                        {
                            "test": "foo::test_one",
                            "result": run_result,
                            "started": "archive",
                            "in_place_sha256": in_place_sha,
                        }
                    ],
                }
            ],
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def write_measure_json(
        self,
        system: str,
        *,
        commit: str,
        source: str,
        arch: str = "x86_64",
        archive_sha: str = ARCHIVE_SHA,
        start_verdict: str = "passed",
        memory_verdict: str = "passed",
    ) -> Path:
        tree = git_run(self.repo, "rev-parse", f"{commit}^{{tree}}")
        payload = {
            "wanted": {
                "system": system,
                "arch": arch,
                "source_tree": tree,
                "versions": {
                    "new": {
                        "commit": source,
                        "archive_sha256": archive_sha,
                        "sandyard_sha256": SANDYARD_SHA,
                        "wall_sha256": WALL_SHA,
                    }
                },
                "problems": [],
            },
            "results": {
                "start": {
                    "verdict": start_verdict,
                    "numbers": ["median 120 ms (limit 400 ms)", "p95 150 ms (limit 500 ms)"],
                    "exceeded": [],
                    "problems": [],
                    "blocks": [],
                },
                "memory": {
                    "verdict": memory_verdict,
                    "numbers": ["median 24.0 MiB (limit 45.0 MiB)"],
                    "exceeded": [],
                    "problems": [],
                    "blocks": [],
                },
            },
            "notes": [],
            "records": [],
            "watches": [],
        }
        path = self.base / f"measure-{system}-{len(list(self.base.iterdir()))}.json"
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def test_fast_requires_first_try_gate_previous_sha_and_refuses_table_and_removed_flags(self) -> None:
        # Removed base-override flags and ordinary missing --person must exit 2 via argparse.
        for bad_argv in (
            ["--commit", self.c1],  # ordinary release missing --person -> exit 2
            ["--commit", self.c1, "--fast", "--table", str(self.base / "t.tsv")],
            ["--commit", self.c1, "--fast", "--last-full-release", "0.6.0"],
            ["--commit", self.c1, "--fast", "--last-full-commit", self.c_full],
            ["--commit", self.c1, "--fast", "--previous-version", "0.6.0"],
        ):
            with self.assertRaises(SystemExit) as ex, redirect_stderr(io.StringIO()):
                release.parse_args(bad_argv)
            self.assertEqual(ex.exception.code, 2, bad_argv)

        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                auto_path=self.repo / "a.json",
                out_dir=self.base / "out",
                rehearsal=True,
                expected_commit=self.c1,
                fast=True,
            )
        self.assertIn("--fast requires --first-try DIR", str(ctx.exception))

        ft = self.write_five(self.c1, self.c1)
        with self.assertRaises(release.ReleaseError) as ctx2:
            release.run_release(
                repo=self.repo,
                auto_path=self.repo / "a.json",
                out_dir=self.base / "out",
                rehearsal=True,
                expected_commit=self.c1,
                fast=True,
                first_try_dir=ft,
            )
        self.assertIn("--fast requires --gate FILE", str(ctx2.exception))

        gate = self.write_gate(self.c1)
        with self.assertRaises(release.ReleaseError) as ctx3:
            release.run_release(
                repo=self.repo,
                auto_path=self.repo / "a.json",
                out_dir=self.base / "out",
                rehearsal=True,
                expected_commit=self.c1,
                fast=True,
                first_try_dir=ft,
                gate_path=gate,
            )
        self.assertIn("--previous-sha256", str(ctx3.exception))

        with self.assertRaises(release.ReleaseError) as ctx4:
            release.run_release(
                repo=self.repo,
                table_path=self.base / "external.tsv",
                auto_path=self.repo / "a.json",
                out_dir=self.base / "out",
                rehearsal=True,
                expected_commit=self.c1,
                fast=True,
                first_try_dir=ft,
                gate_path=gate,
                previous_sha256=PREV_ARCHIVE_SHA,
            )
        self.assertIn("refuses --table", str(ctx4.exception))

        with self.assertRaises(release.ReleaseError) as ctx5:
            release.run_release(
                repo=self.repo,
                auto_path=self.repo / "a.json",
                out_dir=self.base / "out",
                rehearsal=True,
                expected_commit=self.c1,
                fast=True,
                first_try_dir=ft,
                gate_path=gate,
                previous_sha256=PREV_ARCHIVE_SHA,
            )
        self.assertIn("--fast requires --public-run NUMBER and --public-log FILE", str(ctx5.exception))

    def test_base_pinning_from_file_and_git_tags(self) -> None:
        ver, sha, tag_commit = release.read_last_full_release(self.repo, self.c1, "0.7.0")
        self.assertEqual((ver, sha, tag_commit), ("0.6.0", PREV_ARCHIVE_SHA, self.c_full))
        prev_ver, prev_commit = release.find_previous_release(
            self.repo,
            self.c1,
            "0.7.0",
            last_full_version=ver,
            last_full_sha256=sha,
            previous_sha256=PREV_ARCHIVE_SHA,
        )
        self.assertEqual((prev_ver, prev_commit), ("0.6.0", self.c_full))

        # When previous == last_full, --previous-sha256 must match packaging/last-full-release.txt.
        with self.assertRaises(release.ReleaseError) as ctx_sha:
            release.find_previous_release(
                self.repo,
                self.c1,
                "0.7.0",
                last_full_version=ver,
                last_full_sha256=sha,
                previous_sha256="0" * 64,
            )
        self.assertIn("does not match packaging/last-full-release.txt", str(ctx_sha.exception))

        # Tagging 0.7.0 and advancing to 0.8.0 lets previous (0.7.0) diverge from last full (0.6.0).
        git_run(self.repo, "tag", "v0.7.0", self.c1)
        (self.repo / "Cargo.toml").write_text('[package]\nname = "sandyard"\nversion = "0.8.0"\n', encoding="utf-8")
        (self.repo / "Cargo.lock").write_text('[[package]]\nname = "sandyard"\nversion = "0.8.0"\n', encoding="utf-8")
        git_run(self.repo, "add", "Cargo.toml", "Cargo.lock")
        git_run(self.repo, "commit", "-qm", "bump 0.8.0")
        c8 = git_run(self.repo, "rev-parse", "HEAD")
        prev8, _ = release.find_previous_release(
            self.repo,
            c8,
            "0.8.0",
            last_full_version="0.6.0",
            last_full_sha256=PREV_ARCHIVE_SHA,
            previous_sha256="9" * 64,
        )
        self.assertEqual(prev8, "0.7.0")

        # Placeholder in committed packaging/last-full-release.txt is refused with clear instructions.
        (self.repo / "packaging/last-full-release.txt").write_text(
            "0.6.0 UNPUBLISHED_0_6_0_ARCHIVE_SHA256 UNPUBLISHED_0_6_0_PUBLIC_COMMIT\n",
            encoding="utf-8",
        )
        git_run(self.repo, "add", "packaging/last-full-release.txt")
        git_run(self.repo, "commit", "-qm", "placeholder pin")
        c_placeholder = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaises(release.ReleaseError) as ctx_ph:
            release.read_last_full_release(self.repo, c_placeholder, "0.8.0")
        self.assertIn("unpublished placeholder", str(ctx_ph.exception).lower())
        self.assertIn("64-hex-x86_64-archive-sha256", str(ctx_ph.exception))

        # Stale version (0.5.0) or wrong version (9.9.9) for 0.8.x is refused (must be 0.6.0).
        for bad_ver in ("0.5.0", "9.9.9"):
            (self.repo / "packaging/last-full-release.txt").write_text(
                f"{bad_ver} {PREV_ARCHIVE_SHA} {self.c_full}\n",
                encoding="utf-8",
            )
            git_run(self.repo, "add", "packaging/last-full-release.txt")
            git_run(self.repo, "commit", "-qm", f"wrong full version {bad_ver}")
            c_badv = git_run(self.repo, "rev-parse", "HEAD")
            with self.assertRaises(release.ReleaseError) as ctx_v:
                release.read_last_full_release(self.repo, c_badv, "0.8.0")
            self.assertIn("expected '0.6.0'", str(ctx_v.exception))

        # Misplaced local tag v0.6.0 pointing to a different commit or to the candidate itself is refused.
        (self.repo / "packaging/last-full-release.txt").write_text(
            f"0.6.0 {PREV_ARCHIVE_SHA} {self.c_full}\n",
            encoding="utf-8",
        )
        git_run(self.repo, "add", "packaging/last-full-release.txt")
        git_run(self.repo, "commit", "-qm", "restore valid pin")
        c_good = git_run(self.repo, "rev-parse", "HEAD")
        git_run(self.repo, "tag", "-f", "v0.6.0", self.c1)
        with self.assertRaises(release.ReleaseError) as ctx_mismatch:
            release.read_last_full_release(self.repo, c_good, "0.8.0")
        self.assertIn("points to", str(ctx_mismatch.exception))

        # Tag pointing to the candidate itself (even if file matched it) is explicitly refused.
        git_run(self.repo, "tag", "-f", "v0.6.0", c_good)
        with mock.patch.object(
            release, "run_git", return_value=f"0.6.0 {PREV_ARCHIVE_SHA} {c_good}\n"
        ):
            with self.assertRaises(release.ReleaseError) as ctx_self:
                release.read_last_full_release(self.repo, c_good, "0.8.0")
        self.assertIn("candidate commit", str(ctx_self.exception))
        git_run(self.repo, "tag", "-f", "v0.6.0", self.c_full)

        # The committed packaging/last-full-release.txt has a single 3-token line naming 0.6.0.
        pin_lines = [
            ln.strip()
            for ln in (ROOT / "packaging/last-full-release.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        self.assertEqual(len(pin_lines), 1)
        self.assertEqual(len(pin_lines[0].split()), 3)
        self.assertEqual(pin_lines[0].split()[0], "0.6.0")

    def test_fast_only_allowed_for_0_7_to_0_10(self) -> None:
        (self.repo / "Cargo.toml").write_text('[package]\nname = "sandyard"\nversion = "0.11.0"\n', encoding="utf-8")
        (self.repo / "Cargo.lock").write_text('[[package]]\nname = "sandyard"\nversion = "0.11.0"\n', encoding="utf-8")
        (self.repo / "CHANGELOG.md").write_text("# Changelog\n\n## 0.11.0\n\n- Milestone.\n", encoding="utf-8")
        git_run(self.repo, "add", "-A")
        git_run(self.repo, "commit", "-qm", "bump 0.11.0")
        c11 = git_run(self.repo, "rev-parse", "HEAD")
        ft = self.write_five(c11, c11)
        gate = self.write_gate(c11)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                auto_path=self.repo / "a.json",
                out_dir=self.base / "out-11",
                rehearsal=True,
                expected_commit=c11,
                fast=True,
                first_try_dir=ft,
                gate_path=gate,
                previous_sha256=PREV_ARCHIVE_SHA,
                public_run="52962906082",
                public_log=write_public_log(self.base / "public-11.log", c11),
            )
        self.assertIn("--fast is allowed only for 0.7.x, 0.8.x, 0.9.x, 0.10.x releases, not 0.11.0.", str(ctx.exception))
        # 0.10.x goes through this gate, and the last full release before it is still 0.6.0.
        self.assertEqual(release.read_last_full_release(self.repo, self.c1, "0.10.0")[0], "0.6.0")
        with self.assertRaises(release.ReleaseError):
            release.read_last_full_release(self.repo, self.c1, "0.11.0")

    def test_valid_and_page_only_carryover_vs_invalidating_changes(self) -> None:
        ft = self.write_five(self.c1, self.c1)
        recs = release.validate_first_try_results(
            self.repo,
            self.c1,
            self.built,
            self.install_sha,
            ft,
            "0.6.0",
            PREV_ARCHIVE_SHA,
            expected_version="0.7.0",
            now=FIXED_NOW,
        )
        self.assertEqual(set(recs.keys()), set(judge.REQUIRED_SYSTEMS))

        # Wrong numeric version (1.2.3) in first-try records is refused even with right source digest.
        ft_bad_ver = self.write_five(self.c1, self.c1, version="1.2.3")
        with self.assertRaises(release.ReleaseError) as ctx_ver:
            release.validate_first_try_results(
                self.repo,
                self.c1,
                self.built,
                self.install_sha,
                ft_bad_ver,
                "0.6.0",
                PREV_ARCHIVE_SHA,
                expected_version="0.7.0",
                now=FIXED_NOW,
            )
        self.assertIn("does not match expected version '0.7.0'", str(ctx_ver.exception))

        # Editing README.md alone keeps the first-try result valid via evidence.py.
        (self.repo / "README.md").write_text("# Sandyard updated\n", encoding="utf-8")
        git_run(self.repo, "add", "README.md")
        git_run(self.repo, "commit", "-qm", "readme edit")
        c_readme = git_run(self.repo, "rev-parse", "HEAD")
        recs2 = release.validate_first_try_results(
            self.repo,
            c_readme,
            self.built,
            self.install_sha,
            ft,
            "0.6.0",
            PREV_ARCHIVE_SHA,
            expected_version="0.7.0",
            now=FIXED_NOW,
        )
        self.assertEqual(set(recs2.keys()), set(judge.REQUIRED_SYSTEMS))

        # Editing docs/install.md invalidates first-try results even though archive bytes are unchanged.
        (self.repo / "docs/install.md").write_text("# Install changed\n", encoding="utf-8")
        git_run(self.repo, "add", "docs/install.md")
        git_run(self.repo, "commit", "-qm", "install doc edit")
        c_doc = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaises(release.ReleaseError) as ctx_doc:
            release.validate_first_try_results(
                self.repo,
                c_doc,
                self.built,
                self.install_sha,
                ft,
                "0.6.0",
                PREV_ARCHIVE_SHA,
                expected_version="0.7.0",
                now=FIXED_NOW,
            )
        self.assertIn("docs/install.md", str(ctx_doc.exception))

        # Editing packaging/first_try.py invalidates first-try results.
        git_run(self.repo, "reset", "-q", "--hard", c_readme)
        (self.repo / "packaging/first_try.py").write_text("# first_try v2\n", encoding="utf-8")
        git_run(self.repo, "add", "packaging/first_try.py")
        git_run(self.repo, "commit", "-qm", "first_try edit")
        c_tool = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaises(release.ReleaseError) as ctx_tool:
            release.validate_first_try_results(
                self.repo,
                c_tool,
                self.built,
                self.install_sha,
                ft,
                "0.6.0",
                PREV_ARCHIVE_SHA,
                expected_version="0.7.0",
                now=FIXED_NOW,
            )
        self.assertIn("packaging/first_try.py", str(ctx_tool.exception))

        # Stale (>3 days) and offline tools are both refused.
        ft_old = self.write_five(self.c1, self.c1, now=FIXED_NOW - timedelta(days=5))
        with self.assertRaises(release.ReleaseError) as ctx_old:
            release.validate_first_try_results(
                self.repo,
                self.c1,
                self.built,
                self.install_sha,
                ft_old,
                "0.6.0",
                PREV_ARCHIVE_SHA,
                expected_version="0.7.0",
                now=FIXED_NOW,
            )
        self.assertIn("too old", str(ctx_old.exception))

        ft_off = self.write_five(self.c1, self.c1, offline=True)
        with self.assertRaises(release.ReleaseError) as ctx_off:
            release.validate_first_try_results(
                self.repo,
                self.c1,
                self.built,
                self.install_sha,
                ft_off,
                "0.6.0",
                PREV_ARCHIVE_SHA,
                expected_version="0.7.0",
                now=FIXED_NOW,
            )
        self.assertIn("offline_tools_used", str(ctx_off.exception))

    def test_first_try_results_made_by_other_tool_files_are_refused(self) -> None:
        ft = self.write_five(self.c1, self.c1)
        for path in ft.glob("*.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            data["first_try_commit"] = "1" * 64
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx:
            release.validate_first_try_results(
                self.repo,
                self.c1,
                self.built,
                self.install_sha,
                ft,
                "0.6.0",
                PREV_ARCHIVE_SHA,
                expected_version="0.7.0",
                now=FIXED_NOW,
            )
        self.assertIn("are not the files that ran", str(ctx.exception))

    def test_gate_validation_checks_ci_and_independent_reader_families(self) -> None:
        g_ok = release.parse_gate_results(self.write_gate(self.c1))
        release.validate_gate_results(self.repo, self.c1, g_ok, protected_changed=False)

        # Protected change requires TWO reader families distinct from writer.
        with self.assertRaises(release.ReleaseError) as ctx_two:
            release.validate_gate_results(self.repo, self.c1, g_ok, protected_changed=True)
        self.assertIn("at least 2", str(ctx_two.exception))

        g_two = release.parse_gate_results(
            self.write_gate(
                self.c1,
                writer_family="gemini",
                readings=[
                    {"family": "claude", "commit": self.c1, "verdict": "READY", "report_sha256": "3" * 64},
                    {"family": "gpt", "commit": self.c1, "verdict": "READY", "report_sha256": "4" * 64},
                ],
            )
        )
        release.validate_gate_results(self.repo, self.c1, g_two, protected_changed=True)

        # Copy-pasted CI output_sha256 across 24.04 and 26.04 is refused.
        g_dup_ci = release.parse_gate_results(self.write_gate(self.c1, ci_26_output_sha="1" * 64))
        with self.assertRaises(release.ReleaseError) as ctx_dup_ci:
            release.validate_gate_results(self.repo, self.c1, g_dup_ci, protected_changed=False)
        self.assertIn("same output_sha256", str(ctx_dup_ci.exception))

        # Wrong system name inside ci.ubuntu-26.04 is refused.
        with self.assertRaises(release.ReleaseError) as ctx_sys:
            release.parse_gate_results(self.write_gate(self.c1, ci_26_system="ubuntu-24.04"))
        self.assertIn("ci.ubuntu-26.04.system", str(ctx_sys.exception))

        # Missing step is refused and listed by name.
        g_missing = release.parse_gate_results(
            self.write_gate(self.c1, ci_26_steps=["Keep only the dependencies for the cache"])
        )
        with self.assertRaises(release.ReleaseError) as ctx_missing:
            release.validate_gate_results(self.repo, self.c1, g_missing, protected_changed=False)
        self.assertIn("missing 1 step(s): Run tests", str(ctx_missing.exception))

        # Unknown step is refused and listed by name.
        g_unknown = release.parse_gate_results(
            self.write_gate(
                self.c1,
                ci_26_steps=["Run tests", "Keep only the dependencies for the cache", "Made up step"],
            )
        )
        with self.assertRaises(release.ReleaseError) as ctx_unknown:
            release.validate_gate_results(self.repo, self.c1, g_unknown, protected_changed=False)
        self.assertIn("unknown step(s): Made up step", str(ctx_unknown.exception))

        # Duplicate step in a single-run ci.yml without parts.py is refused.
        g_dup_step = release.parse_gate_results(
            self.write_gate(
                self.c1,
                ci_26_steps=["Run tests", "Run tests", "Keep only the dependencies for the cache"],
            )
        )
        with self.assertRaises(release.ReleaseError) as ctx_dup_step:
            release.validate_gate_results(self.repo, self.c1, g_dup_step, protected_changed=False)
        self.assertIn("Run tests (got 2, expected 1)", str(ctx_dup_step.exception))

        # Old last_step-only schema is refused.
        old_gate = self.base / "gate-old-schema.json"
        old_payload = json.loads(self.write_gate(self.c1).read_text(encoding="utf-8"))
        del old_payload["ci"]["ubuntu-26.04"]["steps"]
        old_payload["ci"]["ubuntu-26.04"]["last_step"] = "Keep only the dependencies for the cache"
        old_gate.write_text(json.dumps(old_payload), encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx_old:
            release.parse_gate_results(old_gate)
        self.assertIn("unknown key(s): last_step", str(ctx_old.exception))
        self.assertIn("steps must be a non-empty list", str(ctx_old.exception))

        # Reused report_sha256 across two readers is refused.
        g_dup_rep = release.parse_gate_results(
            self.write_gate(
                self.c1,
                writer_family="gemini",
                readings=[
                    {"family": "claude", "commit": self.c1, "verdict": "READY", "report_sha256": "3" * 64},
                    {"family": "gpt", "commit": self.c1, "verdict": "READY", "report_sha256": "3" * 64},
                ],
            )
        )
        with self.assertRaises(release.ReleaseError) as ctx_rep:
            release.validate_gate_results(self.repo, self.c1, g_dup_rep, protected_changed=True)
        self.assertIn("reuses report_sha256", str(ctx_rep.exception))

        # Company names and unknown family names are refused with the allowed list.
        for bad_fam in ("Anthropic", "OpenAI", "Google", "xAI", "opus"):
            with self.assertRaises(release.ReleaseError) as ctx_fam:
                release.parse_gate_results(
                    self.write_gate(
                        self.c1,
                        readings=[{"family": bad_fam, "commit": self.c1, "verdict": "READY", "report_sha256": "3" * 64}],
                    )
                )
            self.assertIn("claude, gpt, gemini, grok", str(ctx_fam.exception), bad_fam)

        # Same family as writer does not satisfy independence.
        g_same = release.parse_gate_results(
            self.write_gate(
                self.c1,
                writer_family="gemini",
                readings=[{"family": "Gemini", "commit": self.c1, "verdict": "READY", "report_sha256": "3" * 64}],
            )
        )
        with self.assertRaises(release.ReleaseError):
            release.validate_gate_results(self.repo, self.c1, g_same, protected_changed=False)

        # Non-READY reading, failed CI test, or stale CI commit are refused.
        g_not_ready = release.parse_gate_results(
            self.write_gate(
                self.c1,
                readings=[{"family": "claude", "commit": self.c1, "verdict": "NOT READY", "report_sha256": "3" * 64}],
            )
        )
        with self.assertRaises(release.ReleaseError):
            release.validate_gate_results(self.repo, self.c1, g_not_ready, protected_changed=False)

        g_failed_ci = release.parse_gate_results(self.write_gate(self.c1, ci_24_failed=1))
        with self.assertRaises(release.ReleaseError):
            release.validate_gate_results(self.repo, self.c1, g_failed_ci, protected_changed=False)

        g_stale_ci = release.parse_gate_results(self.write_gate(self.c1, ci_commit=self.c_full))
        with self.assertRaisesRegex(release.ReleaseError, "the complete check is for"):
            release.validate_gate_results(self.repo, self.c1, g_stale_ci, protected_changed=False)

    def commit_real_ci(self) -> str:
        (self.repo / "tests" / "ci").mkdir(parents=True, exist_ok=True)
        (self.repo / ".github/workflows/ci.yml").write_text(
            (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"), encoding="utf-8"
        )
        (self.repo / "tests/ci/parts.py").write_text(
            (ROOT / "tests/ci/parts.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        (self.repo / "packaging/evidence.py").write_text(
            (ROOT / "packaging/evidence.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        git_run(self.repo, "add", ".github/workflows/ci.yml", "tests/ci/parts.py", "packaging/evidence.py")
        git_run(self.repo, "commit", "-qm", "real ci.yml and parts.py")
        return git_run(self.repo, "rev-parse", "HEAD")

    def test_run_release_fast_end_to_end_rehearsal_exits_4_and_real_exits_0(self) -> None:
        now_utc = datetime.now(timezone.utc)
        released = self.commit_real_ci()
        self.c1 = released
        self.source1 = release.evidence.source_digest(self.repo, self.c1)
        self.built = release.replace(self.built, commit=self.c1, source=self.source1)
        ft = self.write_five(self.c1, self.c1, now=now_utc)
        gate = self.write_gate(self.c1, ci_24_steps=real_whole_steps(), ci_26_steps=real_whole_steps())
        a24 = self.write_auto_json(
            "auto-24.json", "ubuntu", "24.04", "Ubuntu 24.04 LTS", "6.8.0-155-generic",
            commit=self.c1, source=self.source1, now_utc=now_utc,
        )
        a26 = self.write_auto_json(
            "auto-26.json", "ubuntu", "26.04", "Ubuntu 26.04 LTS", "7.0.0-48-generic",
            commit=self.c1, source=self.source1, now_utc=now_utc,
        )

        # Rehearsal fast run writes a rehearsal-marked page and returns EXIT_REHEARSAL (4), never 0.
        out_reh = self.base / "fast-rehearsal-out"
        with mock.patch.object(release, "build_archive_twice", return_value=self.built):
            code_reh = release.main(
                [
                    "--repo", str(self.repo),
                    "--commit", self.c1,
                    "--auto", str(a24),
                    "--auto", str(a26),
                    "--fast",
                    "--first-try", str(ft),
                    "--previous-sha256", PREV_ARCHIVE_SHA,
                    "--gate", str(gate),
                    "--public-run", "52962906082",
                    "--public-log", str(write_public_log(self.base / "public-24.log", self.c1)),
                    "--rehearsal",
                    "--out", str(out_reh),
                ]
            )
        self.assertEqual(code_reh, release.EXIT_REHEARSAL)
        reh_page = (out_reh / "release-v0.7.0.md").read_text(encoding="utf-8")
        self.assertTrue(reh_page.startswith("# Sandyard 0.7.0 (rehearsal)\n"))
        self.assertIn(release.REHEARSAL_BANNER, reh_page)
        self.assertIn("## Fast release", reh_page)
        self.assertIn("Sandyard `0.6.0` was the last release with the full round of checks.", reh_page)
        self.assertIn("Complete CI runs (`ci.yml`)", reh_page)
        self.assertIn("Independent code readings (writer family: `gemini`)", reh_page)
        self.assertIn("Reader family `claude`", reh_page)

        # Non-rehearsal fast run on Ubuntu 24.04 returns EXIT_OK (0) with no rehearsal mark.
        ubuntu_os = self.base / "os-release-2404"
        ubuntu_os.write_text('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n', encoding="utf-8")
        out_real = self.base / "fast-real-out"
        with mock.patch.object(release, "build_archive_twice", return_value=self.built):
            code_real = release.run_release(
                repo=self.repo,
                auto_paths=(a24, a26),
                out_dir=out_real,
                rehearsal=False,
                expected_commit=self.c1,
                os_release=ubuntu_os,
                fast=True,
                first_try_dir=ft,
                previous_sha256=PREV_ARCHIVE_SHA,
                gate_path=gate,
                public_run="52962906082",
                public_log=write_public_log(self.base / "public-24-real.log", self.c1),
            )
        self.assertEqual(code_real, release.EXIT_OK)
        real_page = (out_real / "release-v0.7.0.md").read_text(encoding="utf-8")
        self.assertTrue(real_page.startswith("# Sandyard 0.7.0\n"))
        self.assertNotIn("Rehearsal only", real_page)
        self.assertIn(
            "not run for this fast release (last full round: Sandyard `0.6.0`)",
            real_page,
        )

        # check_page_version refuses a rehearsal page missing the rehearsal banner.
        with self.assertRaises(release.ReleaseError):
            release.check_page_version("# Sandyard 0.7.0 (rehearsal)\n\nNo banner here.\n", "0.7.0", rehearsal=True)

    def test_real_ci_and_parts_steps_reject_single_part_and_accept_full_or_six_parts(self) -> None:
        """Exact regression for a single green `checks` part standing in for a complete run of the steps without if."""
        parts_mod = _load("sandyard_ci_parts_tested", ROOT / "tests" / "ci" / "parts.py")
        real_ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        real_parts_text = (ROOT / "tests/ci/parts.py").read_text(encoding="utf-8")
        _env, yaml_steps = parts_mod.the_job(real_ci_text)
        planned_parts = parts_mod.plan(yaml_steps)

        # Commit the real ci.yml and tests/ci/parts.py into the fixture repo.
        (self.repo / "tests" / "ci").mkdir(parents=True, exist_ok=True)
        (self.repo / ".github/workflows/ci.yml").write_text(real_ci_text, encoding="utf-8")
        (self.repo / "tests/ci/parts.py").write_text(real_parts_text, encoding="utf-8")
        git_run(self.repo, "add", ".github/workflows/ci.yml", "tests/ci/parts.py")
        git_run(self.repo, "commit", "-qm", "use real ci.yml and parts.py")
        c_real = git_run(self.repo, "rev-parse", "HEAD")

        full_steps = [s["name"] for s in yaml_steps if not s.get("if")]
        with_uses = {p: [s["name"] for s in planned_parts[p] if not s.get("if")] for p in parts_mod.PARTS}
        run_only = {
            p: [s["name"] for s in planned_parts[p] if not s.get("if") and "uses" not in s] for p in parts_mod.PARTS
        }

        # Positive controls: whole ci.yml steps without if on 24.04 + whole ci.yml OR six parts (with or without uses) on 26.04.
        g_whole = release.parse_gate_results(
            self.write_gate(c_real, ci_24_steps=full_steps, ci_26_steps=full_steps)
        )
        release.validate_gate_results(self.repo, c_real, g_whole, protected_changed=False)

        g_six_all = release.parse_gate_results(
            self.write_gate(c_real, ci_24_steps=full_steps, ci_26_parts=with_uses)
        )
        release.validate_gate_results(self.repo, c_real, g_six_all, protected_changed=False)

        g_six_run = release.parse_gate_results(
            self.write_gate(c_real, ci_24_parts=run_only, ci_26_steps=full_steps)
        )
        release.validate_gate_results(self.repo, c_real, g_six_run, protected_changed=False)

        # Exact planted fault: single green `checks` part (ending with "Keep only the dependencies for the cache")
        # must be RED on ubuntu-26.04 and list the missing steps explicitly.
        for label, bad_checks in (("plan with uses", with_uses["checks"]), ("parts.py run output", run_only["checks"])):
            g_checks = release.parse_gate_results(
                self.write_gate(c_real, ci_24_steps=full_steps, ci_26_steps=bad_checks)
            )
            with self.assertRaises(release.ReleaseError) as ctx_chk:
                release.validate_gate_results(self.repo, c_real, g_checks, protected_changed=False)
            msg = str(ctx_chk.exception)
            self.assertIn("missing", msg, label)
            self.assertIn("All tests of the supervisor", msg, label)
            self.assertIn("Verify that delete finds the work in every copy", msg, label)

        def refused(parts: dict[str, list[str]], *, steps: list[str] | None = None) -> str:
            gate = release.parse_gate_results(
                self.write_gate(c_real, ci_24_steps=full_steps, ci_26_parts=parts, ci_26_steps=steps)
            )
            with self.assertRaises(release.ReleaseError) as ctx:
                release.validate_gate_results(self.repo, c_real, gate, protected_changed=False)
            return str(ctx.exception)

        # The parts `memory`, `tasks` and `yards` have the same step names, so only the name of the part tells them apart.
        self.assertEqual(run_only["memory"], run_only["tasks"])
        self.assertEqual(run_only["memory"], run_only["yards"])
        for gone in parts_mod.PARTS:
            left = {p: steps for p, steps in run_only.items() if p != gone}
            self.assertIn(f"missing part(s): {gone}", refused(left))
            # A second run of another part under a name of its own does not stand for the one that is gone.
            self.assertIn(f"missing part(s): {gone}", refused({**left, "memory again": run_only["memory"]}))
        self.assertIn("unknown part(s): memory again", refused({**run_only, "memory again": run_only["memory"]}))

        # The steps of all parts together are as many as they should be, but each part is compared with its own plan.
        moved = {**run_only, "checks": run_only["walls"], "walls": run_only["checks"]}
        self.assertIn("part checks", refused(moved))
        self.assertIn("part walls", refused(moved))
        self.assertIn("Check formatting (got 2, expected 1)", refused({**run_only, "checks": [*run_only["checks"], "Check formatting"]}))
        self.assertIn(
            "part tasks (missing 1 step(s): All tests of the supervisor",
            refused({**run_only, "tasks": [s for s in run_only["tasks"] if s != "All tests of the supervisor"]}),
        )

        # The names of the steps alone, without their parts, are not enough, also when their number is right.
        all_names = [name for steps in run_only.values() for name in steps]
        g_flat = release.parse_gate_results(self.write_gate(c_real, ci_24_steps=full_steps, ci_26_steps=all_names))
        with self.assertRaises(release.ReleaseError) as ctx_flat:
            release.validate_gate_results(self.repo, c_real, g_flat, protected_changed=False)
        self.assertIn("ci.ubuntu-26.04.steps does not match ci.yml", str(ctx_flat.exception))
        # Another number than the names, also when all names are there.
        counted = json.loads(self.write_gate(c_real, ci_24_steps=full_steps, ci_26_steps=full_steps).read_text(encoding="utf-8"))
        counted["ci"]["ubuntu-26.04"]["passed"] += 1
        counted_path = self.base / "gate-counted.json"
        counted_path.write_text(json.dumps(counted), encoding="utf-8")
        with self.assertRaisesRegex(release.ReleaseError, f"says {len(full_steps) + 1} passed and names {len(full_steps)} step"):
            release.validate_gate_results(
                self.repo, c_real, release.parse_gate_results(counted_path), protected_changed=False
            )
        # Both lists of one entry have to say the same.
        self.assertIn("does not have the steps of its parts", refused(run_only, steps=full_steps))
        for wrong in ({}, [], {"checks": []}, {"checks": "Check formatting"}, {"checks": [1]}):
            with self.assertRaises(release.ReleaseError) as ctx_shape:
                release.parse_gate_results(self.write_gate(c_real, ci_26_steps=full_steps, ci_26_parts=wrong))
            self.assertIn("ci.ubuntu-26.04.parts", str(ctx_shape.exception))

        # Unknown step added to a complete run is refused and listed.
        g_unk = release.parse_gate_results(
            self.write_gate(c_real, ci_24_steps=full_steps, ci_26_steps=[*full_steps, "Phantom step"])
        )
        with self.assertRaises(release.ReleaseError) as ctx_unk:
            release.validate_gate_results(self.repo, c_real, g_unk, protected_changed=False)
        self.assertIn("unknown step(s): Phantom step", str(ctx_unk.exception))

    def test_gate_ci_command_reads_whole_and_parts_logs(self) -> None:
        """packaging/gate_ci.py extracts valid entries from whole-CI logs and parts logs."""
        parts_mod = _load("sandyard_ci_parts_tested_cli", ROOT / "tests" / "ci" / "parts.py")
        real_ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        real_parts_text = (ROOT / "tests/ci/parts.py").read_text(encoding="utf-8")
        _env, yaml_steps = parts_mod.the_job(real_ci_text)
        planned_parts = parts_mod.plan(yaml_steps)

        (self.repo / "tests" / "ci").mkdir(parents=True, exist_ok=True)
        (self.repo / ".github/workflows/ci.yml").write_text(real_ci_text, encoding="utf-8")
        (self.repo / "tests/ci/parts.py").write_text(real_parts_text, encoding="utf-8")
        git_run(self.repo, "add", ".github/workflows/ci.yml", "tests/ci/parts.py")
        git_run(self.repo, "commit", "-qm", "real ci for gate_ci tests")
        c_real = git_run(self.repo, "rev-parse", "HEAD")

        # Expected counts come from the steps just read, so a workflow with one more
        # step still matches. Steps with "if" are skipped in the whole-job log and
        # left out of the part logs; part logs also leave out steps that only "uses".
        whole_steps = [step["name"] for step in yaml_steps if not step.get("if")]
        part_steps = [
            step["name"]
            for p in parts_mod.PARTS
            for step in planned_parts[p]
            if "uses" not in step and not step.get("if")
        ]
        checks_steps = [
            step["name"]
            for step in planned_parts["checks"]
            if "uses" not in step and not step.get("if")
        ]

        def identity(commit: str, system: str) -> list[str]:
            ident, _, version = system.partition("-")
            return [f"=== commit {commit}", f"=== system {ident} {version}"]

        # 1. Whole-CI runner log format of a test machine here (`=== step N: ...` + `=== the job passed`).
        # The identity lines come from the first run step, before the first test, as ci.yml writes them.
        whole_lines = [
            "ubuntu-run: the machine is ready after 8 s",
        ]
        for idx, step in enumerate(yaml_steps, 1):
            if step.get("if"):
                whole_lines.append(f"=== step {idx}: skipped, exit code 0, 0.0 s: {step['name']}")
            else:
                whole_lines.append(f"=== step {idx}: {step['name']}")
                if step["name"] == "Are the tests needed?":
                    whole_lines.extend(identity(c_real, "ubuntu-24.04"))
                whole_lines.append(f"=== step {idx}: success, exit code 0, 1.2 s: {step['name']}")
        whole_lines.append("=== the job passed")
        whole_log = self.base / "ci-24.log"
        whole_log.write_text("\n".join(whole_lines) + "\n", encoding="utf-8")

        out24 = self.base / "entry-24.json"
        rc = gate_ci.main(["--system", "ubuntu-24.04", "--commit", c_real, "--out", str(out24), str(whole_log)])
        self.assertEqual(rc, 0)
        entry24 = json.loads(out24.read_text(encoding="utf-8"))
        self.assertEqual(entry24["result"], "passed")
        self.assertEqual(entry24["failed"], 0)
        self.assertEqual(entry24["passed"], len(whole_steps))
        self.assertEqual(entry24["steps"], whole_steps)
        self.assertEqual(entry24["output_sha256"], hashlib.sha256(whole_log.read_bytes()).hexdigest())

        # A whole-job log with one success line missing still ends with the job passed,
        # and gate_ci then counts one step fewer than the steps without "if".
        missing_lines = []
        dropped = False
        for line in whole_lines:
            if not dropped and ": success, exit code 0," in line:
                dropped = True
                continue
            missing_lines.append(line)
        self.assertTrue(dropped)
        missing_log = self.base / "ci-missing-step.log"
        missing_log.write_text("\n".join(missing_lines) + "\n", encoding="utf-8")
        entry_missing = gate_ci.parse_ci_logs([missing_log], system="ubuntu-24.04", commit=c_real)
        self.assertEqual(entry_missing["result"], "passed")
        self.assertEqual(entry_missing["passed"], len(whole_steps) - 1)
        self.assertNotEqual(entry_missing["passed"], len(whole_steps))
        self.assertEqual(entry_missing["steps"], whole_steps[1:])

        # 2. Six split-part logs (raw `parts.py run PART` output in 6 files).
        part_logs: list[Path] = []
        for p in parts_mod.PARTS:
            plines = [f"Part {p} of ci.yml begins.", *identity(c_real, "ubuntu-26.04")]
            for step in planned_parts[p]:
                if "uses" in step or step.get("if"):
                    continue
                plines.append(f"::group::{step['name']}")
                plines.append("::endgroup::")
                plines.append(f"ok, exit code 0, 3 s: {step['name']}")
            plog = self.base / f"part-{p}.log"
            plog.write_text("\n".join(plines) + "\n", encoding="utf-8")
            part_logs.append(plog)

        out26 = self.base / "entry-26.json"
        rc26 = gate_ci.main(
            ["--system", "ubuntu-26.04", "--commit", c_real, "--out", str(out26), *(str(p) for p in part_logs)]
        )
        self.assertEqual(rc26, 0)
        entry26 = json.loads(out26.read_text(encoding="utf-8"))
        self.assertEqual(entry26["result"], "passed")
        self.assertEqual(entry26["failed"], 0)
        self.assertEqual(entry26["passed"], len(part_steps))
        self.assertEqual(entry26["steps"], part_steps)
        self.assertEqual(list(entry26["parts"]), list(parts_mod.PARTS))
        self.assertNotIn("parts", entry24)

        # Feed both generated entries directly into release.py's gate parser and validator -> GREEN.
        gate_path = self.base / "generated-gate.json"
        gate_path.write_text(
            json.dumps(
                {
                    "writer_family": "gemini",
                    "ci": {"ubuntu-24.04": entry24, "ubuntu-26.04": entry26},
                    "readings": [{"family": "claude", "commit": c_real, "verdict": "READY", "report_sha256": "8" * 64}],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        release.validate_gate_results(self.repo, c_real, release.parse_gate_results(gate_path), protected_changed=False)

        # 3. Single `checks` part log generated via gate_ci.py is REFUSED by validate_gate_results.
        entry_checks_only = gate_ci.parse_ci_logs([part_logs[0]], system="ubuntu-26.04", commit=c_real)
        self.assertEqual(entry_checks_only["result"], "passed")
        self.assertEqual(entry_checks_only["passed"], len(checks_steps))
        self.assertEqual(entry_checks_only["steps"], checks_steps)
        gate_bad = self.base / "generated-gate-checks-only.json"
        gate_bad.write_text(
            json.dumps(
                {
                    "writer_family": "gemini",
                    "ci": {"ubuntu-24.04": entry24, "ubuntu-26.04": entry_checks_only},
                    "readings": [{"family": "claude", "commit": c_real, "verdict": "READY", "report_sha256": "8" * 64}],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(release.ReleaseError) as ctx_chk_cli:
            release.validate_gate_results(
                self.repo, c_real, release.parse_gate_results(gate_bad), protected_changed=False
            )
        self.assertIn("missing part(s): walls, prove, memory, tasks, yards", str(ctx_chk_cli.exception))

        # A second, later run of `memory` in the place of `tasks`: other bytes, another file, the same step names.
        again = self.base / "part-memory-again.log"
        again.write_text(part_logs[3].read_text(encoding="utf-8").replace(", 3 s: ", ", 4 s: "), encoding="utf-8")
        self.assertNotEqual(again.read_bytes(), part_logs[3].read_bytes())
        for logs in (
            [*part_logs[:4], again, part_logs[5]],  # in the place of tasks
            [*part_logs, again],  # beside all six
        ):
            with self.assertRaisesRegex(gate_ci.GateCiError, "part memory .*twice"):
                gate_ci.parse_ci_logs(logs, system="ubuntu-26.04", commit=c_real)
        both = self.base / "part-memory-twice.log"
        both.write_bytes(part_logs[3].read_bytes() + again.read_bytes())
        with self.assertRaisesRegex(gate_ci.GateCiError, "part memory .*twice"):
            gate_ci.parse_ci_logs([both], system="ubuntu-26.04", commit=c_real)
        # A log that does not say which part it is, or says it only after the first step.
        named = part_logs[4].read_text(encoding="utf-8")
        begin = next(line for line in named.splitlines(keepends=True) if line.startswith("Part "))
        rest = named.replace(begin, "", 1)
        rebuilt, inserted = [], False
        for line in rest.splitlines(keepends=True):
            rebuilt.append(line)
            if not inserted and line.startswith("ok, exit code"):
                rebuilt.append(begin)
                inserted = True
        self.assertTrue(inserted)
        for text in (rest, "".join(rebuilt)):
            unnamed = self.base / "part-unnamed.log"
            unnamed.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(gate_ci.GateCiError, "does not say which part"):
                gate_ci.parse_ci_logs([*part_logs[:4], unnamed, part_logs[5]], system="ubuntu-26.04", commit=c_real)
        # Six logs with all names and one step too few in one of them.
        short = self.base / "part-tasks-short.log"
        short.write_text(
            "".join(
                line
                for line in part_logs[4].read_text(encoding="utf-8").splitlines(keepends=True)
                if ": All tests of the supervisor" not in line
            ),
            encoding="utf-8",
        )
        entry_short = gate_ci.parse_ci_logs([*part_logs[:4], short, part_logs[5]], system="ubuntu-26.04", commit=c_real)
        gate_bad.write_text(
            json.dumps(
                {
                    "writer_family": "gemini",
                    "ci": {"ubuntu-24.04": entry24, "ubuntu-26.04": entry_short},
                    "readings": [{"family": "claude", "commit": c_real, "verdict": "READY", "report_sha256": "8" * 64}],
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(release.ReleaseError, "part tasks .*All tests of the supervisor"):
            release.validate_gate_results(
                self.repo, c_real, release.parse_gate_results(gate_bad), protected_changed=False
            )

        # 4. Combined GitHub Actions `parts.yml` log (`<job>\t<step>\t<ts> ok, exit code 0, ...`).
        # Prefixes follow a real GitHub log: job name, step, timestamp, then the line.
        gh_lines = [
            'check (ubuntu-26.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z echo "All parts together: $RESULT. No tests needed: $UNNEEDED"',
            "check (ubuntu-26.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z All parts together: success. No tests needed: false",
        ]
        for p in parts_mod.PARTS:
            gh_lines.append(
                f"Part {p} (ubuntu-26.04)\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z "
                f"Part {p} of ci.yml begins."
            )
            for line in identity(c_real, "ubuntu-26.04"):
                gh_lines.append(
                    f"Part {p} (ubuntu-26.04)\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z {line}"
                )
            for step in planned_parts[p]:
                if "uses" in step or step.get("if"):
                    continue
                gh_lines.append(
                    f"Part {p} (ubuntu-26.04)\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z "
                    f"ok, exit code 0, 2 s: {step['name']}"
                )
        gh_log = self.base / "gh-parts-26.log"
        gh_log.write_text("\n".join(gh_lines) + "\n", encoding="utf-8")
        entry_gh = gate_ci.parse_ci_logs([gh_log], system="ubuntu-26.04", commit=c_real)
        self.assertEqual(entry_gh["result"], "passed")
        self.assertEqual(entry_gh["passed"], len(part_steps))
        self.assertEqual(entry_gh["steps"], part_steps)
        self.assertEqual(entry_gh["parts"], entry26["parts"])
        # The name of the job and the log of the part have to agree.
        gh_text = gh_log.read_text(encoding="utf-8")
        gh_wrong = self.base / "gh-parts-26-wrong.log"
        gh_wrong.write_text(gh_text.replace("Part tasks of ci.yml begins.", "Part memory of ci.yml begins."), encoding="utf-8")
        with self.assertRaisesRegex(gate_ci.GateCiError, "Part tasks .*memory"):
            gate_ci.parse_ci_logs([gh_wrong], system="ubuntu-26.04", commit=c_real)
        # Two jobs of one part, as when the log of a second run is put behind the first.
        gh_twice = self.base / "gh-parts-26-twice.log"
        gh_twice.write_text(gh_text + "".join(x for x in gh_text.splitlines(keepends=True) if x.startswith("Part memory ")), encoding="utf-8")
        with self.assertRaisesRegex(gate_ci.GateCiError, "part memory .*twice"):
            gate_ci.parse_ci_logs([gh_twice], system="ubuntu-26.04", commit=c_real)
        # Wrong system in GitHub Actions job name is refused.
        with self.assertRaises(gate_ci.GateCiError):
            gate_ci.parse_ci_logs([gh_log], system="ubuntu-24.04", commit=c_real)
        # The echoed summary command is not the result. A failed summary still is.
        gh_failed = self.base / "gh-parts-26-failed-summary.log"
        gh_failed.write_text(
            gh_text.replace("All parts together: success.", "All parts together: failure."),
            encoding="utf-8",
        )
        entry_failed_summary = gate_ci.parse_ci_logs([gh_failed], system="ubuntu-26.04", commit=c_real)
        self.assertEqual(entry_failed_summary["result"], "failed")
        # A combined log that lacks one part is still refused later by the gate.
        gh_missing = self.base / "gh-parts-26-missing.log"
        gh_missing.write_text(
            "".join(
                line
                for line in gh_log.read_text(encoding="utf-8").splitlines(keepends=True)
                if not line.startswith("Part tasks ")
            ),
            encoding="utf-8",
        )
        entry_missing_part = gate_ci.parse_ci_logs([gh_missing], system="ubuntu-26.04", commit=c_real)
        gate_missing_part = self.base / "generated-gate-missing-part.json"
        gate_missing_part.write_text(
            json.dumps(
                {
                    "writer_family": "gemini",
                    "ci": {"ubuntu-24.04": entry24, "ubuntu-26.04": entry_missing_part},
                    "readings": [{"family": "claude", "commit": c_real, "verdict": "READY", "report_sha256": "8" * 64}],
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(release.ReleaseError, "missing part"):
            release.validate_gate_results(
                self.repo, c_real, release.parse_gate_results(gate_missing_part), protected_changed=False
            )

        # 5. Truncated whole-CI log (no `=== the job passed`) and failed parts log both report `failed`.
        trunc_log = self.base / "ci-trunc.log"
        trunc_log.write_text("\n".join(whole_lines[:-1]) + "\n", encoding="utf-8")
        entry_trunc = gate_ci.parse_ci_logs([trunc_log], system="ubuntu-24.04", commit=c_real)
        self.assertEqual(entry_trunc["result"], "failed")
        self.assertGreaterEqual(entry_trunc["failed"], 1)

        red_part_log = self.base / "part-red.log"
        red_part_log.write_text(
            "Part checks of ci.yml begins.\n"
            + "\n".join(identity(c_real, "ubuntu-24.04"))
            + "\nok, exit code 0, 1 s: Check formatting\nred, exit code 1, 2 s: Run clippy\n",
            encoding="utf-8",
        )
        entry_red = gate_ci.parse_ci_logs([red_part_log], system="ubuntu-24.04", commit=c_real)
        self.assertEqual(entry_red["result"], "failed")
        self.assertEqual(entry_red["failed"], 1)

        # 6. Unrecognized empty log and mixed whole+parts logs are refused.
        empty_log = self.base / "empty.log"
        empty_log.write_text("hello world\n", encoding="utf-8")
        with self.assertRaises(gate_ci.GateCiError):
            gate_ci.parse_ci_logs([empty_log], system="ubuntu-24.04", commit=c_real)
        with self.assertRaises(gate_ci.GateCiError):
            gate_ci.parse_ci_logs([whole_log, part_logs[0]], system="ubuntu-24.04", commit=c_real)

        # A log of another commit or system, and a log that carries neither, are refused.
        foreign_commit = self.base / "ci-foreign-commit.log"
        foreign_commit.write_text(
            whole_log.read_text(encoding="utf-8").replace(c_real, "a" * 40),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "log belongs to commit"):
            gate_ci.parse_ci_logs([foreign_commit], system="ubuntu-24.04", commit=c_real)
        foreign_system = self.base / "ci-foreign-system.log"
        foreign_system.write_text(
            whole_log.read_text(encoding="utf-8").replace("=== system ubuntu 24.04", "=== system ubuntu 26.04"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "log belongs to system"):
            gate_ci.parse_ci_logs([foreign_system], system="ubuntu-24.04", commit=c_real)
        bare = self.base / "ci-bare.log"
        bare.write_text(
            "\n".join(line for line in whole_lines if not line.startswith("=== commit ") and not line.startswith("=== system "))
            + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "does not carry its commit"):
            gate_ci.parse_ci_logs([bare], system="ubuntu-24.04", commit=c_real)

        # The parts in one raw log, as when the six files are put one after the other.
        together = self.base / "parts-together-26.log"
        together.write_text("".join(path.read_text(encoding="utf-8") for path in part_logs), encoding="utf-8")
        entry_together = gate_ci.parse_ci_logs([together], system="ubuntu-26.04", commit=c_real)
        self.assertEqual(entry_together["result"], "passed")
        self.assertEqual(entry_together["parts"], entry26["parts"])

        # A later line of a test cannot replace the real commit or system of the part.
        two_commits = self.base / "part-two-commits.log"
        two_commits.write_text(
            part_logs[0].read_text(encoding="utf-8") + f"=== commit {'b' * 40}\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "more than one commit"):
            gate_ci.parse_ci_logs([two_commits], system="ubuntu-26.04", commit=c_real)
        two_systems = self.base / "part-two-systems.log"
        two_systems.write_text(
            part_logs[0].read_text(encoding="utf-8") + "=== system ubuntu 24.04\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "more than one system"):
            gate_ci.parse_ci_logs([two_systems], system="ubuntu-26.04", commit=c_real)
        dirty = self.base / "ci-dirty.log"
        dirty.write_text(
            "=== the checked-out files are changed against the commit\n" + whole_log.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "changed against the commit"):
            gate_ci.parse_ci_logs([dirty], system="ubuntu-24.04", commit=c_real)

    def test_gate_ci_reads_the_bom_on_the_first_line_of_each_github_step(self) -> None:
        commit = "c" * 40
        bom = "\ufeff"
        ts = "2026-12-30T08:00:00.0000000Z"
        honest = self.base / "gh-bom-honest.log"
        honest.write_text(
            "\n".join(
                [
                    f"Part checks (ubuntu-24.04)\tRun the steps of this part\t{bom}{ts} Part checks of ci.yml begins.",
                    f"Part checks (ubuntu-24.04)\tRun the steps of this part\t{ts} === commit {commit}",
                    f"Part checks (ubuntu-24.04)\tRun the steps of this part\t{ts} === system ubuntu 24.04",
                    f"Part checks (ubuntu-24.04)\tRun the steps of this part\t{ts} ok, exit code 0, 1 s: Check formatting",
                    f"Format, clippy, test, and deny (ubuntu-24.04)\tEvery part has passed\t{bom}{ts} All parts together: success. No tests needed: false",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        entry = gate_ci.parse_ci_logs([honest], system="ubuntu-24.04", commit=commit)
        self.assertEqual(entry["result"], "passed")
        self.assertEqual(entry["passed"], 1)

        wrong_system = self.base / "gh-bom-wrong-system.log"
        wrong_system.write_text(
            honest.read_text(encoding="utf-8").replace(
                f"Part checks (ubuntu-24.04)\tRun the steps of this part\t{bom}{ts}",
                f"Part checks (ubuntu-26.04)\tRun the steps of this part\t{bom}{ts}",
                1,
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "log belongs to system"):
            gate_ci.parse_ci_logs([wrong_system], system="ubuntu-24.04", commit=commit)

        failed_summary = self.base / "gh-bom-failed-summary.log"
        failed_summary.write_text(
            honest.read_text(encoding="utf-8").replace(
                f"{bom}{ts} All parts together: success.",
                f"{bom}{ts} All parts together: failure.",
            ),
            encoding="utf-8",
        )
        entry_failed = gate_ci.parse_ci_logs([failed_summary], system="ubuntu-24.04", commit=commit)
        self.assertEqual(entry_failed["result"], "failed")

    def test_gate_ci_takes_identity_only_at_its_own_place(self) -> None:
        commit = "c" * 40
        ident = [f"=== commit {commit}", "=== system ubuntu 24.04"]
        unknown = [
            "=== the commit is not known: Git in this folder cannot say it, and GITHUB_SHA is missing",
            "=== the system is not known: /etc/os-release has no ID and VERSION_ID",
        ]

        def write(name: str, lines: list[str]) -> Path:
            path = self.base / name
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return path

        # A test that prints the identity after the printer said it was not known.
        after_unknown = write(
            "whole-unknown-then-test.log",
            [
                "=== step 1: success, exit code 0, 1.0 s: Checkout repository",
                "=== step 2: success, exit code 0, 1.0 s: Are the tests needed?",
                *unknown,
                "=== step 3: success, exit code 0, 1.0 s: Run tests",
                *ident,
                "=== the job passed",
            ],
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "not known"):
            gate_ci.parse_ci_logs([after_unknown], system="ubuntu-24.04", commit=commit)

        # Identity only in one part, while the other parts are bare.
        mixed = []
        for part in ("checks", "walls", "prove", "memory", "tasks", "yards"):
            mixed.append(f"Part {part} of ci.yml begins.")
            if part == "checks":
                mixed.extend(ident)
            mixed.append(f"ok, exit code 0, 1 s: step of {part}")
        with self.assertRaisesRegex(gate_ci.GateCiError, "does not carry its commit"):
            gate_ci.parse_ci_logs([write("parts-only-checks.log", mixed)], system="ubuntu-24.04", commit=commit)

        # Identity only in the summary job of a combined GitHub log.
        summary_only = [
            "Format, clippy, test, and deny (ubuntu-24.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z === commit "
            + commit,
            "Format, clippy, test, and deny (ubuntu-24.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z === system ubuntu 24.04",
            "Format, clippy, test, and deny (ubuntu-24.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z All parts together: success. No tests needed: false",
        ]
        for part in ("checks", "walls", "prove", "memory", "tasks", "yards"):
            summary_only.append(
                f"Part {part} (ubuntu-24.04)\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z Part {part} of ci.yml begins."
            )
            summary_only.append(
                f"Part {part} (ubuntu-24.04)\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z ok, exit code 0, 1 s: step of {part}"
            )
        with self.assertRaisesRegex(gate_ci.GateCiError, "does not carry its commit"):
            gate_ci.parse_ci_logs([write("gh-summary-only.log", summary_only)], system="ubuntu-24.04", commit=commit)

        # Identity after the whole job has already passed.
        after_job = write(
            "whole-after-passed.log",
            [
                "=== step 1: success, exit code 0, 1.0 s: Checkout repository",
                "=== step 2: success, exit code 0, 1.0 s: Are the tests needed?",
                "=== step 3: success, exit code 0, 1.0 s: Run tests",
                "=== the job passed",
                *ident,
            ],
        )
        with self.assertRaisesRegex(gate_ci.GateCiError, "does not carry its commit"):
            gate_ci.parse_ci_logs([after_job], system="ubuntu-24.04", commit=commit)

        # Identity after the combined GitHub summary.
        after_summary = [
            "Part checks (ubuntu-24.04)\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z Part checks of ci.yml begins.",
            "Part checks (ubuntu-24.04)\tRun the steps of this part\t2026-12-30T08:00:00.0000000Z ok, exit code 0, 1 s: Check formatting",
            "Format, clippy, test, and deny (ubuntu-24.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z All parts together: success. No tests needed: false",
            "Format, clippy, test, and deny (ubuntu-24.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z === commit " + commit,
            "Format, clippy, test, and deny (ubuntu-24.04)\tEvery part has passed\t2026-12-30T08:00:00.0000000Z === system ubuntu 24.04",
        ]
        with self.assertRaisesRegex(gate_ci.GateCiError, "does not carry its commit"):
            gate_ci.parse_ci_logs([write("gh-after-summary.log", after_summary)], system="ubuntu-24.04", commit=commit)

        # The honest places still pass: first step of the whole job, and first lines after the part header.
        honest_whole = write(
            "whole-honest-place.log",
            [
                "=== step 1: success, exit code 0, 1.0 s: Checkout repository",
                *ident,
                "=== step 2: success, exit code 0, 1.0 s: Are the tests needed?",
                "=== step 3: success, exit code 0, 1.0 s: Run tests",
                "=== the job passed",
            ],
        )
        self.assertEqual(gate_ci.parse_ci_logs([honest_whole], system="ubuntu-24.04", commit=commit)["result"], "passed")
        honest_part = write(
            "part-honest-place.log",
            ["Part checks of ci.yml begins.", *ident, "ok, exit code 0, 1 s: Check formatting"],
        )
        self.assertEqual(gate_ci.parse_ci_logs([honest_part], system="ubuntu-24.04", commit=commit)["result"], "passed")

    def test_first_try_counts_when_only_a_cargo_test_changed(self) -> None:
        ft = self.write_five(self.c1, self.c1)
        (self.repo / "tests").mkdir(exist_ok=True)
        (self.repo / "tests/foo.rs").write_text("fn foo() {}\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/foo.rs")
        git_run(self.repo, "commit", "-qm", "cargo test only")
        later = git_run(self.repo, "rev-parse", "HEAD")
        recs = release.validate_first_try_results(
            self.repo, later, self.built, self.install_sha, ft, "0.6.0", PREV_ARCHIVE_SHA,
            expected_version="0.7.0", now=FIXED_NOW,
        )
        self.assertEqual(set(recs), set(judge.REQUIRED_SYSTEMS))

    def test_first_try_from_an_unrelated_commit_is_refused(self) -> None:
        (self.repo / "README.md").write_text("# child\n", encoding="utf-8")
        git_run(self.repo, "add", "README.md")
        git_run(self.repo, "commit", "-qm", "child")
        child = git_run(self.repo, "rev-parse", "HEAD")
        (self.repo / "README.md").write_text("# grandchild\n", encoding="utf-8")
        git_run(self.repo, "add", "README.md")
        git_run(self.repo, "commit", "-qm", "grandchild")
        grandchild = git_run(self.repo, "rev-parse", "HEAD")
        ft_later = self.write_five(grandchild, grandchild)
        git_run(self.repo, "branch", "later")
        git_run(self.repo, "reset", "-q", "--hard", child)
        with self.assertRaisesRegex(release.ReleaseError, "is not an ancestor"):
            release.validate_first_try_results(
                self.repo, child, self.built, self.install_sha, ft_later, "0.6.0", PREV_ARCHIVE_SHA,
                expected_version="0.7.0", now=FIXED_NOW,
            )

    def test_a_measurement_counts_when_only_a_cargo_test_changed_and_refuses_a_changed_measure_file(self) -> None:
        (self.repo / "tests").mkdir(exist_ok=True)
        (self.repo / "tests/start_time.rs").write_text("// start\n", encoding="utf-8")
        (self.repo / "tests/memory.rs").write_text("// memory\n", encoding="utf-8")
        (self.repo / "tests/release/measure.py").write_text("# measure\n", encoding="utf-8")
        git_run(self.repo, "add", "tests")
        git_run(self.repo, "commit", "-qm", "measure files")
        made = git_run(self.repo, "rev-parse", "HEAD")
        tree = git_run(self.repo, "rev-parse", "HEAD^{tree}")
        digest = release.evidence.source_digest(self.repo, made)
        built = release.replace(self.built, commit=made, source=digest)
        measure = release.replace(
            _make_measure("ubuntu-24.04", source_tree=tree, commit=digest),
            archive_sha256=built.archive_sha256,
            sandyard_sha256=built.sandyard_sha256,
            wall_sha256=built.sandyard_wall_sha256,
        )
        (self.repo / "tests/foo.rs").write_text("fn foo() {}\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/foo.rs")
        git_run(self.repo, "commit", "-qm", "other test")
        later = git_run(self.repo, "rev-parse", "HEAD")
        release.validate_measure_results(self.repo, later, release.replace(built, commit=later), [measure])
        (self.repo / "tests/start_time.rs").write_text("// start changed\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/start_time.rs")
        git_run(self.repo, "commit", "-qm", "measure test changed")
        changed = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the test files differ: tests/start_time.rs"):
            release.validate_measure_results(self.repo, changed, release.replace(built, commit=changed), [measure])

    def test_a_measurement_refuses_a_changed_runner_or_login_file(self) -> None:
        (self.repo / "tests").mkdir(exist_ok=True)
        (self.repo / "tests/start_time.rs").write_text("// start\n", encoding="utf-8")
        (self.repo / "tests/memory.rs").write_text("// memory\n", encoding="utf-8")
        (self.repo / "tests/release/measure.py").write_text("# measure\n", encoding="utf-8")
        (self.repo / "tests/release/run.py").write_text("# run\n", encoding="utf-8")
        (self.repo / "tests/release/user_login.py").write_text("# login\n", encoding="utf-8")
        git_run(self.repo, "add", "tests")
        git_run(self.repo, "commit", "-qm", "measure files")
        made = git_run(self.repo, "rev-parse", "HEAD")
        tree = git_run(self.repo, "rev-parse", "HEAD^{tree}")
        digest = release.evidence.source_digest(self.repo, made)
        built = release.replace(self.built, commit=made, source=digest)
        measure = release.replace(
            _make_measure("ubuntu-24.04", source_tree=tree, commit=digest),
            archive_sha256=built.archive_sha256,
            sandyard_sha256=built.sandyard_sha256,
            wall_sha256=built.sandyard_wall_sha256,
        )
        (self.repo / "tests/release/run.py").write_text("# run changed\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/release/run.py")
        git_run(self.repo, "commit", "-qm", "run changed")
        run_changed = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the test files differ: tests/release/run.py"):
            release.validate_measure_results(
                self.repo, run_changed, release.replace(built, commit=run_changed), [measure]
            )
        git_run(self.repo, "reset", "-q", "--hard", made)
        (self.repo / "tests/release/user_login.py").write_text("# login changed\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/release/user_login.py")
        git_run(self.repo, "commit", "-qm", "login changed")
        login_changed = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the test files differ: tests/release/user_login.py"):
            release.validate_measure_results(
                self.repo, login_changed, release.replace(built, commit=login_changed), [measure]
            )

    def test_a_first_try_refuses_a_changed_evidence_or_going_back_page(self) -> None:
        (self.repo / "packaging/evidence.py").write_text("# evidence\n", encoding="utf-8")
        (self.repo / "docs/going-back.md").write_text("# Going back\n", encoding="utf-8")
        git_run(self.repo, "add", "packaging/evidence.py", "docs/going-back.md")
        git_run(self.repo, "commit", "-qm", "first try files")
        made = git_run(self.repo, "rev-parse", "HEAD")
        digest = release.evidence.source_digest(self.repo, made)
        built = release.replace(self.built, commit=made, source=digest)
        ft = self.write_five(made, made, source=digest)
        (self.repo / "packaging/evidence.py").write_text("# evidence changed\n", encoding="utf-8")
        git_run(self.repo, "add", "packaging/evidence.py")
        git_run(self.repo, "commit", "-qm", "evidence changed")
        evidence_changed = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the test files differ: packaging/evidence.py"):
            release.validate_first_try_results(
                self.repo, evidence_changed, release.replace(built, commit=evidence_changed),
                self.install_sha, ft, "0.6.0", PREV_ARCHIVE_SHA,
                expected_version="0.7.0", now=FIXED_NOW,
            )
        git_run(self.repo, "reset", "-q", "--hard", made)
        (self.repo / "docs/going-back.md").write_text("# Going back changed\n", encoding="utf-8")
        git_run(self.repo, "add", "docs/going-back.md")
        git_run(self.repo, "commit", "-qm", "going back changed")
        page_changed = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the test files differ: docs/going-back.md"):
            release.validate_first_try_results(
                self.repo, page_changed, release.replace(built, commit=page_changed),
                self.install_sha, ft, "0.6.0", PREV_ARCHIVE_SHA,
                expected_version="0.7.0", now=FIXED_NOW,
            )
        git_run(self.repo, "reset", "-q", "--hard", made)
        (self.repo / "docs/install.md").write_text("# Install changed\n", encoding="utf-8")
        git_run(self.repo, "add", "docs/install.md")
        git_run(self.repo, "commit", "-qm", "install page changed")
        install_changed = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the test files differ: docs/install.md"):
            release.validate_first_try_results(
                self.repo, install_changed, release.replace(built, commit=install_changed),
                self.install_sha, ft, "0.6.0", PREV_ARCHIVE_SHA,
                expected_version="0.7.0", now=FIXED_NOW,
            )

    def test_the_test_file_lists_hold_what_the_tools_load_or_open(self) -> None:
        loaded = {
            "suite": files_a_tool_loads(ROOT / "tests/release/run.py"),
            "first try": files_a_tool_loads(ROOT / "packaging/first_try.py"),
            "measurement": files_a_tool_loads(ROOT / "tests/release/measure.py"),
        }
        lists = {
            "suite": set(release.SUITE_RUNNER_FILES),
            "first try": set(release.FIRST_TRY_TEST_FILES),
            "measurement": set(release.MEASURE_TEST_FILES),
        }
        for kind, names in loaded.items():
            missing = sorted(names - lists[kind])
            self.assertEqual(missing, [], f"{kind} loads files that are not on its list: {missing}")
        self.assertIn("tests/release/measure.py", loaded["suite"])
        self.assertIn("tests/next_start_loads/agents.json", loaded["suite"])
        self.assertIn("packaging/evidence.py", loaded["first try"])
        self.assertIn("docs/going-back.md", loaded["first try"])
        self.assertIn("tests/release/run.py", loaded["measurement"])
        self.assertIn("tests/release/user_login.py", loaded["measurement"])

    def test_public_six_part_log_is_the_ubuntu_2404_check_and_refusals_name_the_fault(self) -> None:
        released = self.commit_real_ci()
        log = write_public_log(self.base / "public.log", released)
        entry = gate_ci.parse_ci_logs([log], system="ubuntu-24.04", commit=released)
        self.assertEqual(entry["result"], "passed")
        self.assertEqual(set(entry["parts"]), {"checks", "walls", "prove", "memory", "tasks", "yards"})
        self.assertEqual(release.public_run_refusal(self.repo, released, "0.7.0", "52962906082", log), "")
        self.assertIn("not a run number", release.public_run_refusal(self.repo, released, "0.7.0", "no", log))
        red = write_public_log(self.base / "public-red.log", released, green=False)
        self.assertIn("not green", release.public_run_refusal(self.repo, released, "0.7.0", "52962906082", red))
        other = write_public_log(self.base / "public-other.log", self.c_full)
        self.assertIn("belongs to commit", release.public_run_refusal(self.repo, released, "0.7.0", "52962906082", other))
        five = write_public_log(
            self.base / "public-five.log",
            released,
            parts=("checks", "walls", "prove", "memory", "tasks"),
        )
        self.assertIn("not the six-part run", release.public_run_refusal(self.repo, released, "0.7.0", "52962906082", five))
        missing_name = real_part_run_steps()["checks"][0]
        short = write_public_log(self.base / "public-short.log", released, drop_step=("checks", missing_name))
        short_why = release.public_run_refusal(self.repo, released, "0.7.0", "52962906082", short)
        self.assertIn("does not match", short_why)
        self.assertIn(missing_name, short_why)
        unread = self.base / "public-unread.log"
        unread.write_text("this is not a log\n", encoding="utf-8")
        self.assertIn("public run 52962906082:", release.public_run_refusal(self.repo, released, "0.7.0", "52962906082", unread))
        git_run(self.repo, "tag", "v0.7.0")
        self.assertIn("before the tag", release.public_run_refusal(self.repo, released, "0.7.0", "52962906082", log))

    def test_complete_check_of_an_earlier_commit_needs_the_exception(self) -> None:
        gate = release.parse_gate_results(self.write_gate(self.c1, ci_commit=self.c_full))
        with self.assertRaisesRegex(release.ReleaseError, "the complete check is for"):
            release.validate_gate_results(self.repo, self.c1, gate, protected_changed=False)
        (self.repo / "src/lib.rs").write_text("pub fn y() {}\n", encoding="utf-8")
        git_run(self.repo, "add", "src/lib.rs")
        git_run(self.repo, "commit", "-qm", "program change")
        later = git_run(self.repo, "rev-parse", "HEAD")
        why = release.gate_exception_refusal(self.repo, later, self.c1, {"checks": ("step",)})
        self.assertIn("program digest differs", why)
        git_run(self.repo, "reset", "-q", "--hard", self.c1)
        (self.repo / "packaging/release.py").write_text("# tool only\n", encoding="utf-8")
        git_run(self.repo, "add", "packaging/release.py")
        git_run(self.repo, "commit", "-qm", "tool only")
        tool = git_run(self.repo, "rev-parse", "HEAD")
        self.assertIn(
            "more than tests or pages differ: packaging/release.py",
            release.gate_exception_refusal(self.repo, tool, self.c1, {"checks": ("step",)}),
        )

    def test_a_tests_only_change_can_use_the_earlier_whole_check_and_the_parts_of_this_commit(self) -> None:
        real_ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        real_parts = (ROOT / "tests/ci/parts.py").read_text(encoding="utf-8")
        (self.repo / "tests" / "ci").mkdir(parents=True, exist_ok=True)
        (self.repo / ".github/workflows/ci.yml").write_text(real_ci, encoding="utf-8")
        (self.repo / "tests/ci/parts.py").write_text(real_parts, encoding="utf-8")
        (self.repo / "packaging/evidence.py").write_text(
            (ROOT / "packaging/evidence.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        (self.repo / "tests/prove.rs").write_text("fn prove() {}\n", encoding="utf-8")
        git_run(self.repo, "add", ".github/workflows/ci.yml", "tests/ci/parts.py", "packaging/evidence.py", "tests/prove.rs")
        git_run(self.repo, "commit", "-qm", "ci parts")
        earlier = git_run(self.repo, "rev-parse", "HEAD")
        (self.repo / "tests/prove.rs").write_text("fn prove() { }\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/prove.rs")
        git_run(self.repo, "commit", "-qm", "prove test")
        later = git_run(self.repo, "rev-parse", "HEAD")
        self.assertEqual(release.gate_exception_refusal(self.repo, later, earlier, {"checks": ("a",), "prove": ("b",)}), "")
        self.assertIn("missing green part", release.gate_exception_refusal(self.repo, later, earlier, {"checks": ("a",)}))
        self.assertIn("missing green part", release.gate_exception_refusal(
            self.repo, later, earlier, {"prove": ("b",)}
        ))

    def test_a_first_try_from_an_earlier_commit_refuses_a_changed_digest_or_archive(self) -> None:
        ft = self.write_five(self.c1, self.c1)
        (self.repo / "LICENSE").write_text("other licence\n", encoding="utf-8")
        git_run(self.repo, "add", "LICENSE")
        git_run(self.repo, "commit", "-qm", "licence")
        later = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the program digest differs"):
            release.validate_first_try_results(
                self.repo, later, self.built, self.install_sha, ft, "0.6.0", PREV_ARCHIVE_SHA,
                expected_version="0.7.0", now=FIXED_NOW,
            )
        git_run(self.repo, "reset", "-q", "--hard", self.c1)
        (self.repo / "README.md").write_text("# later readme\n", encoding="utf-8")
        git_run(self.repo, "add", "README.md")
        git_run(self.repo, "commit", "-qm", "readme")
        readme = git_run(self.repo, "rev-parse", "HEAD")
        other_archive = release.replace(self.built, archive_sha256="ab" * 32)
        with self.assertRaisesRegex(release.ReleaseError, "the archive bytes differ"):
            release.validate_first_try_results(
                self.repo, readme, other_archive, self.install_sha, ft, "0.6.0", PREV_ARCHIVE_SHA,
                expected_version="0.7.0", now=FIXED_NOW,
            )

    def test_a_measurement_refuses_a_changed_program_digest(self) -> None:
        (self.repo / "tests").mkdir(exist_ok=True)
        (self.repo / "tests/start_time.rs").write_text("// start\n", encoding="utf-8")
        (self.repo / "tests/memory.rs").write_text("// memory\n", encoding="utf-8")
        (self.repo / "tests/release/measure.py").write_text("# measure\n", encoding="utf-8")
        git_run(self.repo, "add", "tests")
        git_run(self.repo, "commit", "-qm", "measure files")
        made = git_run(self.repo, "rev-parse", "HEAD")
        tree = git_run(self.repo, "rev-parse", "HEAD^{tree}")
        digest = release.evidence.source_digest(self.repo, made)
        built = release.replace(self.built, commit=made, source=digest)
        measure = release.replace(
            _make_measure("ubuntu-24.04", source_tree=tree, commit=digest),
            archive_sha256=built.archive_sha256,
            sandyard_sha256=built.sandyard_sha256,
            wall_sha256=built.sandyard_wall_sha256,
        )
        (self.repo / "LICENSE").write_text("other licence\n", encoding="utf-8")
        git_run(self.repo, "add", "LICENSE")
        git_run(self.repo, "commit", "-qm", "licence")
        later = git_run(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(release.ReleaseError, "the program digest differs"):
            release.validate_measure_results(self.repo, later, release.replace(built, commit=later), [measure])

    def test_a_changed_helper_or_page_needs_every_part_of_this_commit(self) -> None:
        real_ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        real_parts = (ROOT / "tests/ci/parts.py").read_text(encoding="utf-8")
        (self.repo / "tests" / "ci").mkdir(parents=True, exist_ok=True)
        (self.repo / "tests" / "helpers").mkdir(parents=True, exist_ok=True)
        (self.repo / ".github/workflows/ci.yml").write_text(real_ci, encoding="utf-8")
        (self.repo / "tests/ci/parts.py").write_text(real_parts, encoding="utf-8")
        (self.repo / "packaging/evidence.py").write_text(
            (ROOT / "packaging/evidence.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        (self.repo / "tests/helpers/locks.rs").write_text("// helper\n", encoding="utf-8")
        git_run(self.repo, "add", ".github/workflows/ci.yml", "tests/ci/parts.py", "packaging/evidence.py", "tests/helpers/locks.rs")
        git_run(self.repo, "commit", "-qm", "ci parts")
        earlier = git_run(self.repo, "rev-parse", "HEAD")
        (self.repo / "tests/helpers/locks.rs").write_text("// helper changed\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/helpers/locks.rs")
        git_run(self.repo, "commit", "-qm", "helper")
        helper = git_run(self.repo, "rev-parse", "HEAD")
        six = {part: ("step",) for part in ("checks", "walls", "prove", "memory", "tasks", "yards")}
        self.assertIn("missing green part", release.gate_exception_refusal(
            self.repo, helper, earlier, {"checks": ("a",), "prove": ("b",)}
        ))
        self.assertEqual(release.gate_exception_refusal(self.repo, helper, earlier, six), "")
        (self.repo / "docs").mkdir(exist_ok=True)
        (self.repo / "docs/new.md").write_text("# New\n", encoding="utf-8")
        git_run(self.repo, "add", "docs/new.md")
        git_run(self.repo, "commit", "-qm", "page")
        page = git_run(self.repo, "rev-parse", "HEAD")
        self.assertIn("missing green part", release.gate_exception_refusal(
            self.repo, page, helper, {"checks": ("a",)}
        ))
        self.assertEqual(release.gate_exception_refusal(self.repo, page, helper, six), "")

    def test_a_changed_test_needs_every_part_that_runs_it_in_ci_yml(self) -> None:
        real_ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        real_parts = (ROOT / "tests/ci/parts.py").read_text(encoding="utf-8")
        (self.repo / "tests" / "ci").mkdir(parents=True, exist_ok=True)
        (self.repo / ".github/workflows/ci.yml").write_text(real_ci, encoding="utf-8")
        (self.repo / "tests/ci/parts.py").write_text(real_parts, encoding="utf-8")
        (self.repo / "packaging/evidence.py").write_text(
            (ROOT / "packaging/evidence.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        for name in ("conda", "model_run", "read_only", "run", "unattended"):
            (self.repo / f"tests/{name}.rs").write_text(f"fn {name}() {{}}\n", encoding="utf-8")
        git_run(self.repo, "add", ".github/workflows/ci.yml", "tests/ci/parts.py", "packaging/evidence.py", "tests")
        git_run(self.repo, "commit", "-qm", "ci parts")
        earlier = git_run(self.repo, "rev-parse", "HEAD")
        wanted = {
            "conda": ("checks", "walls", "yards"),
            "model_run": ("checks", "tasks", "yards"),
            "read_only": ("checks", "walls", "yards"),
            "run": ("checks", "tasks", "yards"),
            "unattended": ("checks", "prove", "memory"),
        }
        six = {part: ("step",) for part in ("checks", "walls", "prove", "memory", "tasks", "yards")}
        for name, parts in wanted.items():
            (self.repo / f"tests/{name}.rs").write_text(f"fn {name}() {{ }}\n", encoding="utf-8")
            git_run(self.repo, "add", f"tests/{name}.rs")
            git_run(self.repo, "commit", "-qm", f"{name} changed")
            later = git_run(self.repo, "rev-parse", "HEAD")
            self.assertEqual(release._parts_for_changed_files(self.repo, later, (f"tests/{name}.rs",)), parts)
            held = {part: ("step",) for part in parts}
            self.assertEqual(release.gate_exception_refusal(self.repo, later, earlier, held), "")
            missing = {part: ("step",) for part in parts if part != parts[-1]}
            self.assertIn("missing green part", release.gate_exception_refusal(self.repo, later, earlier, missing))
            git_run(self.repo, "reset", "-q", "--hard", earlier)
        (self.repo / "tests/unknown_place.rs").write_text("fn unknown_place() {}\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/unknown_place.rs")
        git_run(self.repo, "commit", "-qm", "unplaced test")
        unplaced = git_run(self.repo, "rev-parse", "HEAD")
        self.assertIsNone(release._parts_for_changed_files(self.repo, unplaced, ("tests/unknown_place.rs",)))
        self.assertIn("missing green part", release.gate_exception_refusal(
            self.repo, unplaced, earlier, {"checks": ("a",), "yards": ("b",)}
        ))
        self.assertEqual(release.gate_exception_refusal(self.repo, unplaced, earlier, six), "")

    def test_the_page_names_the_earlier_commit_of_the_complete_check_and_of_arm64(self) -> None:
        earlier = self.c1
        tree = git_run(self.repo, "rev-parse", f"{earlier}^{{tree}}")
        (self.repo / "README.md").write_text("# later page\n", encoding="utf-8")
        git_run(self.repo, "add", "README.md")
        git_run(self.repo, "commit", "-qm", "later")
        later = git_run(self.repo, "rev-parse", "HEAD")
        run24 = release.GateCiRun(
            system="ubuntu-24.04",
            commit=later,
            result="passed",
            passed=2,
            failed=0,
            output_sha256="1" * 64,
            steps=("Run tests", "Keep only the dependencies for the cache"),
            from_commit=earlier,
        )
        run26 = release.replace(run24, system="ubuntu-26.04", output_sha256="2" * 64)
        gate = release.GateResults(
            ci={"ubuntu-24.04": run24, "ubuntu-26.04": run26},
            writer_family="gemini",
            readings=(),
        )
        auto = release.replace(
            _make_auto("ubuntu", "24.04", "Ubuntu 24.04.2 LTS", "kernel", arch="aarch64"),
            tests_tree=tree,
        )
        day = release.Arm64Day(auto=auto, install_sha256="7" * 64, numbers="", repeated=(), made_up="")
        arm64 = release.Arm64Release(self.built, day, release.PersonResults("", {}), ())
        notes = release.evidence_made_for(
            self.repo, later, [], [], [], None, gate=gate, arm64=arm64
        )
        self.assertIn(f"complete check on ubuntu-24.04 was made for commit `{earlier}`", notes)
        self.assertIn(f"complete check on ubuntu-26.04 was made for commit `{earlier}`", notes)
        self.assertIn(f"Arm64 installed suite on Ubuntu 24.04.2 LTS was made for commit `{earlier}`", notes)

    def test_from_commit_joins_the_earlier_whole_check_and_the_parts_of_this_commit(self) -> None:
        parts_mod = _load("sandyard_ci_parts_from_commit", ROOT / "tests" / "ci" / "parts.py")
        real_ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        _env, yaml_steps = parts_mod.the_job(real_ci)
        planned = parts_mod.plan(yaml_steps)
        released = self.commit_real_ci()
        (self.repo / "tests/prove.rs").write_text("fn prove() {}\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/prove.rs")
        git_run(self.repo, "commit", "-qm", "prove test")
        earlier = git_run(self.repo, "rev-parse", "HEAD")
        (self.repo / "tests/prove.rs").write_text("fn prove() { }\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/prove.rs")
        git_run(self.repo, "commit", "-qm", "prove changed")
        later = git_run(self.repo, "rev-parse", "HEAD")

        def identity(commit: str, system: str) -> list[str]:
            ident, _, version = system.partition("-")
            return [f"=== commit {commit}", f"=== system {ident} {version}"]

        def write_whole(path: Path, commit: str, system: str) -> Path:
            lines = []
            for idx, step in enumerate(yaml_steps, 1):
                if step.get("if"):
                    lines.append(f"=== step {idx}: skipped, exit code 0, 0.0 s: {step['name']}")
                else:
                    lines.append(f"=== step {idx}: {step['name']}")
                    if step["name"] == "Are the tests needed?":
                        lines.extend(identity(commit, system))
                    lines.append(f"=== step {idx}: success, exit code 0, 1.2 s: {step['name']}")
            lines.append("=== the job passed")
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return path

        def write_parts(folder: Path, commit: str, system: str, wanted: tuple[str, ...]) -> list[Path]:
            folder.mkdir()
            paths = []
            for part in wanted:
                lines = [f"Part {part} of ci.yml begins.", *identity(commit, system)]
                for step in planned[part]:
                    if "uses" in step or step.get("if"):
                        continue
                    lines.append(f"ok, exit code 0, 3 s: {step['name']}")
                path = folder / f"{part}.log"
                path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                paths.append(path)
            return paths

        whole = write_whole(self.base / "earlier-whole.log", earlier, "ubuntu-24.04")
        parts = write_parts(self.base / "later-parts", later, "ubuntu-24.04", ("checks", "prove"))
        out = self.base / "from-commit.json"
        rc = gate_ci.main([
            "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out), str(whole), *(str(path) for path in parts),
        ])
        self.assertEqual(rc, 0)
        entry = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(entry["from_commit"], earlier)
        self.assertEqual(entry["commit"], later)
        self.assertEqual(entry["result"], "passed")
        hashed = hashlib.sha256()
        for path in (whole, *parts):
            hashed.update(path.read_bytes())
        self.assertEqual(entry["output_sha256"], hashed.hexdigest())
        self.assertNotEqual(entry["output_sha256"], hashlib.sha256(b"".join(path.read_bytes() for path in parts)).hexdigest())

        six = write_public_log(self.base / "earlier-six.log", earlier)
        out_six = self.base / "from-commit-six.json"
        rc_six = gate_ci.main([
            "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out_six), str(six), *(str(path) for path in parts),
        ])
        self.assertEqual(rc_six, 0)
        entry_six = json.loads(out_six.read_text(encoding="utf-8"))
        self.assertEqual(entry_six["from_commit"], earlier)
        hashed_six = hashlib.sha256()
        for path in (six, *parts):
            hashed_six.update(path.read_bytes())
        self.assertEqual(entry_six["output_sha256"], hashed_six.hexdigest())

        one_part = write_parts(self.base / "earlier-one", earlier, "ubuntu-24.04", ("checks",))
        err = io.StringIO()
        with redirect_stderr(err):
            refused = gate_ci.main([
                "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
                str(one_part[0]), *(str(path) for path in parts),
            ])
        self.assertEqual(refused, 1)
        self.assertIn("not one whole green check", err.getvalue())

        whole26 = write_whole(self.base / "earlier-whole-26.log", earlier, "ubuntu-26.04")
        parts26 = write_parts(
            self.base / "later-parts-26", later, "ubuntu-26.04",
            ("checks", "walls", "prove", "memory", "tasks", "yards"),
        )
        out26 = self.base / "from-commit-26.json"
        self.assertEqual(gate_ci.main([
            "--system", "ubuntu-26.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out26), str(whole26), *(str(path) for path in parts26),
        ]), 0)
        entry26 = json.loads(out26.read_text(encoding="utf-8"))
        gate_path = self.base / "gate-from-commit.json"
        gate_path.write_text(
            json.dumps(
                {
                    "writer_family": "gemini",
                    "ci": {"ubuntu-24.04": entry, "ubuntu-26.04": entry26},
                    "readings": [
                        {"family": "claude", "commit": later, "verdict": "READY", "report_sha256": "3" * 64},
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        release.validate_gate_results(
            self.repo, later, release.parse_gate_results(gate_path), protected_changed=False
        )
        missing = dict(entry)
        missing["parts"] = {"checks": entry["parts"]["checks"]}
        bad = self.base / "gate-from-commit-missing.json"
        bad.write_text(
            json.dumps(
                {
                    "writer_family": "gemini",
                    "ci": {"ubuntu-24.04": missing, "ubuntu-26.04": entry26},
                    "readings": [
                        {"family": "claude", "commit": later, "verdict": "READY", "report_sha256": "4" * 64},
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(release.ReleaseError, "missing green part"):
            release.validate_gate_results(
                self.repo, later, release.parse_gate_results(bad), protected_changed=False
            )

    def test_validate_gate_results_reads_the_from_commit_file_gate_ci_wrote(self) -> None:
        parts_mod = _load("sandyard_ci_parts_from_commit_file", ROOT / "tests" / "ci" / "parts.py")
        real_ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        _env, yaml_steps = parts_mod.the_job(real_ci)
        planned = parts_mod.plan(yaml_steps)
        self.commit_real_ci()
        (self.repo / "tests/prove.rs").write_text("fn prove() {}\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/prove.rs")
        git_run(self.repo, "commit", "-qm", "prove test")
        earlier = git_run(self.repo, "rev-parse", "HEAD")
        (self.repo / "tests/prove.rs").write_text("fn prove() { }\n", encoding="utf-8")
        git_run(self.repo, "add", "tests/prove.rs")
        git_run(self.repo, "commit", "-qm", "prove changed")
        later = git_run(self.repo, "rev-parse", "HEAD")

        def identity(commit: str, system: str) -> list[str]:
            ident, _, version = system.partition("-")
            return [f"=== commit {commit}", f"=== system {ident} {version}"]

        def write_whole(path: Path, commit: str, system: str, *, drop_success: bool = False) -> Path:
            lines = []
            dropped = False
            for idx, step in enumerate(yaml_steps, 1):
                if step.get("if"):
                    lines.append(f"=== step {idx}: skipped, exit code 0, 0.0 s: {step['name']}")
                    continue
                lines.append(f"=== step {idx}: {step['name']}")
                if step["name"] == "Are the tests needed?":
                    lines.extend(identity(commit, system))
                if drop_success and not dropped:
                    dropped = True
                    continue
                lines.append(f"=== step {idx}: success, exit code 0, 1.2 s: {step['name']}")
            lines.append("=== the job passed")
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return path

        def write_parts(folder: Path, commit: str, system: str, wanted: tuple[str, ...]) -> list[Path]:
            folder.mkdir()
            paths = []
            for part in wanted:
                lines = [f"Part {part} of ci.yml begins.", *identity(commit, system)]
                for step in planned[part]:
                    if "uses" in step or step.get("if"):
                        continue
                    lines.append(f"ok, exit code 0, 3 s: {step['name']}")
                path = folder / f"{part}.log"
                path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                paths.append(path)
            return paths

        def write_gate_from_ci(path: Path, entry24: dict, entry26: dict) -> Path:
            path.write_text(
                json.dumps(
                    {
                        "writer_family": "gemini",
                        "ci": {"ubuntu-24.04": entry24, "ubuntu-26.04": entry26},
                        "readings": [
                            {"family": "claude", "commit": later, "verdict": "READY", "report_sha256": "3" * 64},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            return path

        parts24 = write_parts(self.base / "later-parts-24", later, "ubuntu-24.04", ("checks", "prove"))
        parts26 = write_parts(
            self.base / "later-parts-26", later, "ubuntu-26.04",
            ("checks", "walls", "prove", "memory", "tasks", "yards"),
        )
        whole26 = write_whole(self.base / "earlier-whole-26.log", earlier, "ubuntu-26.04")
        out26 = self.base / "from-commit-26.json"
        self.assertEqual(gate_ci.main([
            "--system", "ubuntu-26.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out26), str(whole26), *(str(path) for path in parts26),
        ]), 0)
        entry26 = json.loads(out26.read_text(encoding="utf-8"))

        whole = write_whole(self.base / "earlier-whole.log", earlier, "ubuntu-24.04")
        out_whole = self.base / "from-commit-whole.json"
        self.assertEqual(gate_ci.main([
            "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out_whole), str(whole), *(str(path) for path in parts24),
        ]), 0)
        entry_whole = json.loads(out_whole.read_text(encoding="utf-8"))
        self.assertNotIn("from_parts", entry_whole)
        gate_whole = write_gate_from_ci(self.base / "gate-whole.json", entry_whole, entry26)
        release.validate_gate_results(
            self.repo, later, release.parse_gate_results(gate_whole), protected_changed=False
        )

        whole_short = write_whole(self.base / "earlier-whole-short.log", earlier, "ubuntu-24.04", drop_success=True)
        out_whole_short = self.base / "from-commit-whole-short.json"
        self.assertEqual(gate_ci.main([
            "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out_whole_short), str(whole_short), *(str(path) for path in parts24),
        ]), 0)
        entry_whole_short = json.loads(out_whole_short.read_text(encoding="utf-8"))
        gate_whole_short = write_gate_from_ci(self.base / "gate-whole-short.json", entry_whole_short, entry26)
        with self.assertRaisesRegex(release.ReleaseError, "does not match ci.yml"):
            release.validate_gate_results(
                self.repo, later, release.parse_gate_results(gate_whole_short), protected_changed=False
            )

        six = write_public_log(self.base / "earlier-six.log", earlier)
        out_six = self.base / "from-commit-six.json"
        self.assertEqual(gate_ci.main([
            "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out_six), str(six), *(str(path) for path in parts24),
        ]), 0)
        entry_six = json.loads(out_six.read_text(encoding="utf-8"))
        self.assertEqual(set(entry_six["from_parts"]), {"checks", "walls", "prove", "memory", "tasks", "yards"})
        gate_six = write_gate_from_ci(self.base / "gate-six.json", entry_six, entry26)
        release.validate_gate_results(
            self.repo, later, release.parse_gate_results(gate_six), protected_changed=False
        )

        missing_name = real_part_run_steps()["checks"][0]
        six_short = write_public_log(self.base / "earlier-six-short.log", earlier, drop_step=("checks", missing_name))
        out_six_short = self.base / "from-commit-six-short.json"
        self.assertEqual(gate_ci.main([
            "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
            "--out", str(out_six_short), str(six_short), *(str(path) for path in parts24),
        ]), 0)
        entry_six_short = json.loads(out_six_short.read_text(encoding="utf-8"))
        gate_six_short = write_gate_from_ci(self.base / "gate-six-short.json", entry_six_short, entry26)
        with self.assertRaisesRegex(release.ReleaseError, "does not match"):
            release.validate_gate_results(
                self.repo, later, release.parse_gate_results(gate_six_short), protected_changed=False
            )

        five = write_public_log(
            self.base / "earlier-five.log",
            earlier,
            parts=("checks", "walls", "prove", "memory", "tasks"),
        )
        err = io.StringIO()
        with redirect_stderr(err):
            refused = gate_ci.main([
                "--system", "ubuntu-24.04", "--commit", later, "--from-commit", earlier,
                str(five), *(str(path) for path in parts24),
            ])
        self.assertEqual(refused, 1)
        self.assertIn("not one whole green check", err.getvalue())


def _make_auto(
    os_id: str,
    os_version_id: str,
    system: str,
    kernel: str,
    *,
    desktop_check: str = "desktop not checked",
    version: str = "0.7.0",
    arch: str = "x86_64",
    sandyard_sha: str = "b" * 64,
    wall_sha: str = "c" * 64,
    archive_sha: str = "a" * 64,
    source: str = "2" * 12,
    time_str: str = "2026-12-30T08:00:00Z",
    run_result: str = "passed",
    in_place_sha: str | None = None,
) -> release.AutoResults:
    run_entry: dict[str, object] = {"test": "foo::test_one", "result": run_result, "started": "archive"}
    if in_place_sha is not None:
        run_entry["in_place_sha256"] = in_place_sha
    return release.AutoResults(
        system=system,
        kernel=kernel,
        time=time_str,
        sandyard_sha256=sandyard_sha,
        sandyard_wall_sha256=wall_sha,
        archive_sha256=archive_sha,
        source=source,
        version=version,
        os_id=os_id,
        os_version_id=os_version_id,
        desktop_check=desktop_check,
        arch=arch,
        tests_tree="3" * 40,
        rows={
            "Auto req one": {
                "result": "passed",
                "tests": ["foo::test_one"],
                "test_build": [],
                "runs": [run_entry],
            }
        },
    )


def _make_session(kind: str, *, version: str = "0.7.0", archive_sha256: str = "") -> release.SessionResults:
    return release.SessionResults(
        script="tests/release/debian_session.py",
        result="passed",
        system="Debian GNU/Linux 13",
        os_id="debian",
        os_version_id="13",
        kind=kind,
        kernel="6.12.0-1-amd64",
        time="2026-12-30T08:10:00Z",
        version=version,
        source="2" * 40,
        sandyard_sha256="b" * 64,
        sandyard_wall_sha256="c" * 64,
        checks=("logout", "linger", "restart", "encryption"),
        tests_tree="3" * 40,
        archive_sha256=archive_sha256,
    )


def _make_measure(
    system: str,
    *,
    source_tree: str = "3" * 40,
    commit: str = "2" * 40,
    old_commit: str = "",
    old_archive_sha256: str = "",
) -> release.MeasureResults:
    return release.MeasureResults(
        system=system,
        arch="x86_64",
        source_tree=source_tree,
        commit=commit,
        archive_sha256="a" * 64,
        sandyard_sha256="b" * 64,
        wall_sha256="c" * 64,
        wanted_problems=(),
        start_verdict="passed",
        memory_verdict="passed",
        start_numbers=("median 120 ms (limit 400 ms)",),
        memory_numbers=("median 24.0 MiB (limit 45.0 MiB)",),
        start_exceeded=(),
        memory_exceeded=(),
        start_problems=(),
        memory_problems=(),
        old_commit=old_commit,
        old_archive_sha256=old_archive_sha256,
    )


class TestFastReleasePageAndProtectedParts(unittest.TestCase):
    # Exact SHA-256 digests of ordinary (non-fast) pages (updated when Supported systems began to name Omarchy always, with a line beside it for what had no automatic tests).
    ORDINARY_SINGLE_SHA256 = "268dffde2c0d9de8856c24a979d51c39a64002c10c072afceca93b26bf615079"
    ORDINARY_MULTI_SHA256 = "65c28287823c5bcb2118adc8ad2e7fba66afecc23fb07d8fdb4c4c4ce2f93b36"

    def setUp(self) -> None:
        self.built = release.BuiltArchive(
            archive_bytes=b"abc",
            checksum_bytes=b"def",
            archive_sha256="a" * 64,
            sandyard_sha256="b" * 64,
            sandyard_wall_sha256="c" * 64,
            nono_version="0.83.0",
            nono_sha256="d" * 64,
            pixi_version="0.87.0",
            pixi_sha256="e" * 64,
            commit="1" * 40,
            source="2" * 40,
        )
        self.os_info = release.OsInfo(
            os_id="ubuntu",
            version_id="24.04",
            pretty="Ubuntu 24.04 LTS",
            kernel="6.8.0-1-generic",
            arch="x86_64",
        )
        self.reqs = [
            release.Requirement("Auto req one", ("foo::test_one",), False, ""),
            release.Requirement("Person req one", (), True, "real sign-in"),
        ]
        self.u24 = _make_auto("ubuntu", "24.04", "Ubuntu 24.04 LTS", "6.8.0-1-generic", time_str="2026-12-30T08:00:00Z")
        self.u26 = _make_auto("ubuntu", "26.04", "Ubuntu 26.04 LTS", "7.0.0-1-generic", time_str="2026-12-30T08:05:00Z")
        self.arch = _make_auto("arch", "", "Arch Linux", "7.3.8-arch1-1", time_str="2026-12-30T08:06:00Z")
        self.omarchy = _make_auto("omarchy", "", "Omarchy Linux", "7.3.8-arch1-1", time_str="2026-12-30T08:06:00Z")
        self.deb_srv = _make_auto("debian", "13", "Debian GNU/Linux 13", "6.12.0-1-amd64", desktop_check="desktop not checked", time_str="2026-12-30T08:07:00Z")
        self.deb_desk = _make_auto("debian", "13", "Debian GNU/Linux 13", "6.12.0-1-amd64", desktop_check="desktop checked", time_str="2026-12-30T08:08:00Z")
        self.sess_srv = _make_session("server")
        self.sess_desk = _make_session("desktop")
        self.person = release.PersonResults(
            sign_in_renewal="not tested",
            rows={
                "Person req one": release.PersonRow(
                    "Person req one", "passed", "2026-12-30", "test-pc", "b" * 64, "c" * 64, "Checked manually."
                )
            },
        )
        self.gate = release.GateResults(
            ci={
                "ubuntu-24.04": release.GateCiRun(
                    "ubuntu-24.04",
                    "1" * 40,
                    "passed",
                    5818,
                    0,
                    "4" * 64,
                    ("Run tests", "Keep only the dependencies for the cache"),
                ),
                "ubuntu-26.04": release.GateCiRun(
                    "ubuntu-26.04",
                    "1" * 40,
                    "passed",
                    5818,
                    0,
                    "5" * 64,
                    ("Run tests", "Keep only the dependencies for the cache"),
                ),
            },
            writer_family="gemini",
            readings=(release.GateReading("claude", "1" * 40, "READY", "6" * 64),),
        )
        self.five_ft = {
            system: make_record(
                system,
                commit="1" * 40,
                first_try_commit="1" * 64,
                source_digest="2" * 40,
                install_sha="f" * 64,
            )
            for system in judge.REQUIRED_SYSTEMS
        }
        self.five_measures = [
            _make_measure(s, old_commit="7" * 40, old_archive_sha256=PREV_ARCHIVE_SHA)
            for s in release.MEASURE_SYSTEMS
        ]

    def test_ordinary_release_page_stays_byte_for_byte_identical(self) -> None:
        p_single = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=self.reqs,
            auto=self.u24,
            person=self.person,
            not_tested=[],
            install_sha256="f" * 64,
        )
        p_multi = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=self.reqs,
            auto=[self.u24, self.u26],
            person=self.person,
            not_tested=[],
            install_sha256="f" * 64,
            sessions=[self.sess_srv],
        )
        self.assertEqual(hashlib.sha256(p_single.encode("utf-8")).hexdigest(), self.ORDINARY_SINGLE_SHA256)
        self.assertEqual(hashlib.sha256(p_multi.encode("utf-8")).hexdigest(), self.ORDINARY_MULTI_SHA256)
        self.assertNotIn("## Fast release", p_single)
        self.assertNotIn("## Fast release", p_multi)

    def test_fast_page_reflects_supplied_evidence_honestly(self) -> None:
        # 1. Default fast release without person, Omarchy, or measures.
        page = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=self.reqs,
            auto=[self.u24, self.u26],
            person=None,
            not_tested=[],
            install_sha256="f" * 64,
            fast=True,
            first_try=self.five_ft,
            last_full_release="0.6.0",
            gate=self.gate,
        )
        release.check_page_version(page, "0.7.0", rehearsal=False)
        self.assertEqual(
            release.check_no_private_words(page, home="/srv/buildbox", user="buildbox", hostname="buildhost"), []
        )
        self.assertIn("## Fast release", page)
        self.assertNotIn("no ten-yard run", page.lower())
        self.assertNotIn("only the steps of the install page", page.lower())
        self.assertIn("Sandyard `0.6.0` was the last release with the full round of checks.", page)
        self.assertIn("Complete CI runs (`ci.yml`)", page)
        self.assertIn("5818 passed, 0 failed", page)

    def test_fast_page_names_the_earlier_commit_of_the_complete_check(self) -> None:
        earlier = "a" * 40
        gate = release.replace(
            self.gate,
            ci={
                name: release.replace(run, from_commit=earlier)
                for name, run in self.gate.ci.items()
            },
        )
        notes = [
            f"complete check on ubuntu-24.04 was made for commit `{earlier}`",
            f"Arm64 installed suite on Ubuntu 24.04.2 LTS was made for commit `{earlier}`",
        ]
        page = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=self.reqs,
            auto=[self.u24, self.u26],
            person=None,
            not_tested=[],
            install_sha256="f" * 64,
            fast=True,
            first_try=self.five_ft,
            last_full_release="0.6.0",
            gate=gate,
            made_for=notes,
        )
        self.assertIn(f"from commit `{earlier[:12]}`", page)
        self.assertIn(f"complete check on ubuntu-24.04 was made for commit `{earlier}`", page)
        self.assertIn(f"Arm64 installed suite on Ubuntu 24.04.2 LTS was made for commit `{earlier}`", page)
        self.assertIn("Reader family `claude`", page)
        self.assertIn("- **Omarchy:** no automatic tests ran on Omarchy for this release; ", page)
        self.assertIn("debian-13-generic-amd64.qcow2", page)
        self.assertIn("task-gnome-desktop", page)
        self.assertIn("not run (fast release)", page)
        for system, rec in self.five_ft.items():
            self.assertIn(rec["kernel"], page, system)
            self.assertIn(rec["image"]["name"], page, system)
            self.assertIn(rec["image"]["checksum"], page, system)

        # 2. When person, Omarchy, and measures ARE supplied, the page follows them instead of denying them.
        page_with = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=self.reqs,
            auto=[self.u24, self.u26, self.omarchy, self.deb_srv, self.deb_desk],
            person=self.person,
            not_tested=[],
            install_sha256="f" * 64,
            sessions=[self.sess_srv, self.sess_desk],
            fast=True,
            first_try=self.five_ft,
            last_full_release="0.6.0",
            gate=self.gate,
            measures=self.five_measures,
        )
        self.assertIn("Omarchy was tested in the automated suite listed above", page_with)
        self.assertNotIn("no automatic tests ran on Omarchy", page_with)
        self.assertNotIn("Arch / Omarchy", page_with)
        self.assertIn(
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 ",
            page_with,
        )
        self.assertIn("  - **Arch:** first-try official-image check only", page_with)
        self.assertIn("  - **Omarchy:** Omarchy Linux,", page_with)
        self.assertEqual(
            release.check_page_systems(
                page_with,
                autos=[self.u24, self.u26, self.omarchy, self.deb_srv, self.deb_desk],
                sessions=[self.sess_srv, self.sess_desk],
                fast=True,
                first_try=self.five_ft,
                gate=self.gate,
                measures=self.five_measures,
            ),
            [],
        )
        self.assertIn("Person checks supplied:** 1 passed, 0 not tested", page_with)
        self.assertNotIn("Not run for this fast release", page_with)

        # 2b. Fast release without Omarchy says Arch alone and refuses tampered system claims.
        self.assertNotIn("Arch / Omarchy", page)
        self.assertIn(
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 ",
            page,
        )
        no_tests = "- **No automatic tests for this release on:** Omarchy.\n"
        self.assertIn(f"and pinned `pixi` 0.87.0).\n{no_tests}", page)
        self.assertNotIn(no_tests, page_with)
        self.assertIn("  - **Arch:** first-try official-image check only", page)
        self.assertNotIn("  - **Omarchy:** Omarchy", page)
        self.assertEqual(
            release.check_page_systems(
                page,
                autos=[self.u24, self.u26],
                fast=True,
                first_try=self.five_ft,
                gate=gate,
            ),
            [],
        )
        for bad_label, bad_page in (
            (
                "Supported systems leaves Omarchy out",
                page.replace("on Arch, Omarchy, Debian 13", "on Arch, Debian 13", 1),
            ),
            (
                "no word beside Supported systems that Omarchy had no automatic tests",
                page.replace(no_tests, "", 1),
            ),
            (
                "fast section claims person checks on Omarchy without any",
                page.replace(
                    "no automatic tests ran on Omarchy for this release; the official-image first try used the official Arch Linux cloud image.",
                    "only person checks ran on Omarchy for this release; the automated suite was not tried on it, and the official-image first try used the official Arch Linux cloud image.",
                ),
            ),
            (
                "summary names Arch without Arch auto",
                page.replace("on Ubuntu 24.04, Ubuntu 26.04;", "on Arch, Ubuntu 24.04, Ubuntu 26.04;"),
            ),
            (
                "fast section claims Omarchy was tested without Omarchy auto",
                page.replace(
                    "no automatic tests ran on Omarchy for this release; the official-image first try used the official Arch Linux cloud image.",
                    "Omarchy was tested in the automated suite listed above; the official-image first try used the official Arch Linux cloud image.",
                ),
            ),
            (
                "Omarchy marked first-try only",
                page.replace(
                    "  - **Arch:** first-try official-image check only",
                    "  - **Omarchy:** first-try official-image check only",
                ),
            ),
            (
                "first-try table claims Omarchy without Omarchy auto",
                page.replace("| Arch (official image) |", "| Omarchy |"),
            ),
        ):
            with self.subTest(bad_label=bad_label):
                self.assertNotEqual(bad_page, page)
                self.assertTrue(
                    release.check_page_systems(
                        bad_page,
                        autos=[self.u24, self.u26],
                        fast=True,
                        first_try=self.five_ft,
                        gate=gate,
                    ),
                    bad_label,
                )

        # 2b2. Person checks keep their own words: no other line counts them, and none denies them.
        on_omarchy = release.replace(
            self.person,
            rows={text: release.replace(row, machine="Omarchy x86_64") for text, row in self.person.rows.items()},
        )
        page_person = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=self.reqs,
            auto=[self.u24, self.u26],
            person=on_omarchy,
            not_tested=[],
            install_sha256="f" * 64,
            fast=True,
            first_try=self.five_ft,
            last_full_release="0.6.0",
            gate=self.gate,
        )
        self.assertIn("- **Person checks run on:** Omarchy x86_64.", page_person)
        self.assertIn(no_tests, page_person)
        self.assertIn("- **Omarchy:** no automatic tests ran on Omarchy for this release; ", page_person)
        self.assertNotIn("not tried", page_person)

        # 2c. Fast release with both Arch and Omarchy keeps them separate in bullets and summary.
        page_arch_omarchy = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=self.reqs,
            auto=[self.u24, self.u26, self.arch, self.omarchy],
            person=None,
            not_tested=[],
            install_sha256="f" * 64,
            fast=True,
            first_try=self.five_ft,
            last_full_release="0.6.0",
            gate=self.gate,
        )
        self.assertNotIn("Arch / Omarchy", page_arch_omarchy)
        self.assertIn("  - **Arch:** Arch Linux,", page_arch_omarchy)
        self.assertIn("  - **Omarchy:** Omarchy Linux,", page_arch_omarchy)
        self.assertIn("on Arch, Omarchy, Ubuntu 24.04, Ubuntu 26.04;", page_arch_omarchy)
        self.assertEqual(
            release.check_page_systems(
                page_arch_omarchy,
                autos=[self.u24, self.u26, self.arch, self.omarchy],
                fast=True,
                first_try=self.five_ft,
                gate=self.gate,
            ),
            [],
        )
        # 3. Normal 0.7 fast release: measures supplied WITHOUT --person.
        # Measurement rows (start time and idle memory) must be shown as measured with numbers and
        # comparison version (NOT "not run (fast release)"), while non-measurement person rows stay "not run".
        reqs_with_measure = [
            release.Requirement("Auto req one", ("foo::test_one",), False, ""),
            release.Requirement("Eight hours unattended", (), True, "eight hours"),
            release.Requirement(release.MEASURE_START_REQ, (), True, "quiet machine for 100 start-time pairs"),
            release.Requirement(release.MEASURE_MEMORY_REQ, (), True, "quiet machine for 20 memory runs"),
        ]
        page_meas_no_person = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=reqs_with_measure,
            auto=[self.u24, self.u26, self.arch, self.deb_srv, self.deb_desk],
            person=None,
            not_tested=[],
            install_sha256="f" * 64,
            sessions=[self.sess_srv, self.sess_desk],
            fast=True,
            first_try=self.five_ft,
            last_full_release="0.6.0",
            gate=self.gate,
            measures=self.five_measures,
        )
        self.assertIn("Every applicable automated requirement passed", page_meas_no_person)
        self.assertIn(f"| 3 | {release.MEASURE_START_REQ} | measured (person sign-off not run) |", page_meas_no_person)
        self.assertIn(f"| 4 | {release.MEASURE_MEMORY_REQ} | measured (person sign-off not run) |", page_meas_no_person)
        self.assertIn("| 2 | Eight hours unattended | not run (fast release) |", page_meas_no_person)
        self.assertIn("Measured by `tests/release/measure.py` (person sign-off not run):", page_meas_no_person)
        self.assertIn("compared with Sandyard `0.5.0`", page_meas_no_person)
        self.assertIn("median 120 ms (limit 400 ms)", page_meas_no_person)
        self.assertIn("median 24.0 MiB (limit 45.0 MiB)", page_meas_no_person)
        self.assertIn("person sign-off on the measured requirements below", page_meas_no_person)
        self.assertNotIn("judged quiet-machine start-time and idle-memory comparison", page_meas_no_person)

        # Fixed-limits-only measurement (no old version) says so plainly.
        fixed_measures = [_make_measure(s) for s in release.MEASURE_SYSTEMS]
        page_fixed = release.render_page(
            version="0.7.0",
            rehearsal=False,
            build_os=self.os_info,
            built=self.built,
            requirements=reqs_with_measure,
            auto=[self.u24, self.u26],
            person=None,
            not_tested=[],
            install_sha256="f" * 64,
            fast=True,
            first_try=self.five_ft,
            last_full_release="0.6.0",
            gate=self.gate,
            measures=fixed_measures,
        )
        self.assertIn("fixed limits only, not compared with an earlier version", page_fixed)

    def test_contradicting_records_are_refused(self) -> None:
        # 1. Failed run verdict inside a passed row.
        bad_run = _make_auto("ubuntu", "24.04", "Ubuntu 24.04 LTS", "6.8.0-1-generic", run_result="failed")
        with self.assertRaises(release.ReleaseError) as ctx_run:
            release.validate_results(self.reqs, self.built, [bad_run, self.u26], None, expected_version="0.7.0", fast=True)
        self.assertIn("run verdict is 'failed'", str(ctx_run.exception))

        # 2. Mismatched in_place_sha256 inside an archive run.
        bad_sha = _make_auto("ubuntu", "24.04", "Ubuntu 24.04 LTS", "6.8.0-1-generic", in_place_sha="0" * 64)
        with self.assertRaises(release.ReleaseError) as ctx_sha:
            release.validate_results(self.reqs, self.built, [bad_sha, self.u26], None, expected_version="0.7.0", fast=True)
        self.assertIn("in_place_sha256", str(ctx_sha.exception))

        # 3. Arm64 record inside PC results.
        bad_arch = _make_auto("ubuntu", "24.04", "Ubuntu 24.04 LTS", "6.8.0-1-generic", arch="aarch64")
        with self.assertRaises(release.ReleaseError) as ctx_arch:
            release.validate_results(self.reqs, self.built, [bad_arch, self.u26], None, expected_version="0.7.0", fast=True)
        self.assertIn("architecture mismatch", str(ctx_arch.exception))

        # 4. Conflicting archive_sha256 in Debian session record.
        bad_sess = _make_session("server", archive_sha256="0" * 64)
        with self.assertRaises(release.ReleaseError) as ctx_sess:
            release.validate_results(
                self.reqs, self.built, [self.u24, self.u26], None, expected_version="0.7.0", sessions=[bad_sess], fast=True
            )
        self.assertIn("checksum mismatch for the archive", str(ctx_sess.exception))

    def test_default_protected_classifier_renames_cargo_and_measure_requirement(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="fast-prot-")
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name) / "repo"
        repo.mkdir()
        git_run(repo, "init", "-q", "-b", "main", "--template=")
        (repo / "src" / "prove").mkdir(parents=True)
        (repo / "packaging" / "apparmor").mkdir(parents=True)
        (repo / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
        (repo / "Cargo.toml").write_text(
            '[package]\nname = "sandyard"\nversion = "0.6.0"\n\n[dependencies]\nlibc = "0.2"\n',
            encoding="utf-8",
        )
        (repo / "Cargo.lock").write_text(
            '[[package]]\nname = "sandyard"\nversion = "0.6.0"\n\n[[package]]\nname = "libc"\nversion = "0.2.0"\n',
            encoding="utf-8",
        )
        (repo / "build.rs").write_text("// v1\n", encoding="utf-8")
        (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.85.0"\n', encoding="utf-8")
        (repo / "packaging/apparmor/sandyard").write_text("# v1\n", encoding="utf-8")
        (repo / "packaging/program-files.txt").write_text(
            "Cargo.lock\nCargo.toml\nLICENSE\nbuild.rs\npackaging/apparmor/sandyard\n"
            "packaging/program-files.txt\nrust-toolchain.toml\nsrc\n",
            encoding="utf-8",
        )
        (repo / "src/prove/curves.txt").write_text("curve v1\n", encoding="utf-8")
        for f in (
            "src/ls.rs",
            "src/cli.rs",
            "src/hints.rs",
            "src/printed.rs",
            "src/siblings.rs",
            "src/prove/place.rs",
            "src/wall.rs",
            "src/memory.rs",
            "src/rules.rs",
            "src/run.rs",
            "src/service.rs",
            "src/supervisor.rs",
            "src/types.rs",
            "src/test.rs",
            "src/timeout.rs",
            "src/reserve.rs",
            "src/budget.rs",
            "src/starter.rs",
            "src/nono.rs",
            "src/check.rs",
            "src/yards.rs",
            "src/folders.rs",
            "src/main.rs",
            "src/setup.rs",
        ):
            (repo / f).write_text("// v1\n", encoding="utf-8")
        git_run(repo, "add", ".")
        git_run(repo, "commit", "-qm", "full release 0.6.0")
        c_full = git_run(repo, "rev-parse", "HEAD")

        ubuntu_only = [self.u24, self.u26]
        all_five = [self.u24, self.u26, self.arch, self.deb_srv, self.deb_desk]
        both_sessions = [self.sess_srv, self.sess_desk]

        # 1. Narrow ordinary file (LICENSE) + Cargo version-only bump -> ordinary. curves.txt is a program change.
        (repo / "Cargo.toml").write_text(
            '[package]\nname = "sandyard"\nversion = "0.7.0"\n\n[dependencies]\nlibc = "0.2"\n',
            encoding="utf-8",
        )
        (repo / "Cargo.lock").write_text(
            '[[package]]\nname = "sandyard"\nversion = "0.7.0"\n\n[[package]]\nname = "libc"\nversion = "0.2.0"\n',
            encoding="utf-8",
        )
        (repo / "LICENSE").write_text("Apache-2.0 (updated notice)\n", encoding="utf-8")
        git_run(repo, "add", ".")
        git_run(repo, "commit", "-qm", "narrow ordinary change + version bump")
        c_ord = git_run(repo, "rev-parse", "HEAD")
        self.assertEqual(release.classify_fast_changes(repo, c_full, c_ord), ([], []))
        release.check_fast_protected_changes(repo, c_full, c_ord, ubuntu_only, (), ())

        git_run(repo, "reset", "-q", "--hard", c_ord)
        (repo / "src/prove/curves.txt").write_text("curve v2\n", encoding="utf-8")
        git_run(repo, "add", "src/prove/curves.txt")
        git_run(repo, "commit", "-qm", "change curves.txt")
        c_curves = git_run(repo, "rev-parse", "HEAD")
        prot_curves, meas_curves = release.classify_fast_changes(repo, c_full, c_curves)
        self.assertIn("src/prove/curves.txt", prot_curves)
        self.assertEqual(meas_curves, [])
        git_run(repo, "reset", "-q", "--hard", c_ord)

        # 1b. Every Rust module formerly exempted (cli, hints, ls, printed, siblings, prove/place) is now PROTECTED.
        for prot_path in ("src/cli.rs", "src/hints.rs", "src/ls.rs", "src/printed.rs", "src/siblings.rs", "src/prove/place.rs"):
            git_run(repo, "reset", "-q", "--hard", c_ord)
            (repo / prot_path).write_text("// changed\n", encoding="utf-8")
            git_run(repo, "add", prot_path)
            git_run(repo, "commit", "-qm", f"change {prot_path}")
            c_p = git_run(repo, "rev-parse", "HEAD")
            p_list, _m_list = release.classify_fast_changes(repo, c_full, c_p)
            self.assertIn(prot_path, p_list, prot_path)
        git_run(repo, "reset", "-q", "--hard", c_ord)

        # 2. Dependency change in Cargo.toml is protected and needs a new measurement.
        (repo / "Cargo.toml").write_text(
            '[package]\nname = "sandyard"\nversion = "0.7.0"\n\n[dependencies]\nlibc = "0.3"\n',
            encoding="utf-8",
        )
        git_run(repo, "add", "Cargo.toml")
        git_run(repo, "commit", "-qm", "dep change")
        c_dep = git_run(repo, "rev-parse", "HEAD")
        prot, meas = release.classify_fast_changes(repo, c_full, c_dep)
        self.assertEqual(prot, ["Cargo.toml"])
        self.assertEqual(meas, ["Cargo.toml"])

        git_run(repo, "reset", "-q", "--hard", c_ord)
        (repo / "Cargo.lock").write_text(
            '[[package]]\nname = "sandyard"\nversion = "0.7.0"\n\n[[package]]\nname = "libc"\nversion = "0.2.1"\n',
            encoding="utf-8",
        )
        git_run(repo, "add", "Cargo.lock")
        git_run(repo, "commit", "-qm", "lock dep change")
        c_lock = git_run(repo, "rev-parse", "HEAD")
        prot_lock, meas_lock = release.classify_fast_changes(repo, c_full, c_lock)
        self.assertEqual(prot_lock, ["Cargo.lock"])
        self.assertEqual(meas_lock, ["Cargo.lock"])

        # 3. Brand-new unlisted file under src/ is protected by default.
        git_run(repo, "reset", "-q", "--hard", c_ord)
        (repo / "src/brand_new.rs").write_text("// new\n", encoding="utf-8")
        git_run(repo, "add", "src/brand_new.rs")
        git_run(repo, "commit", "-qm", "new file")
        c_new = git_run(repo, "rev-parse", "HEAD")
        with self.assertRaises(release.ReleaseError) as ctx_new:
            release.check_fast_protected_changes(repo, c_full, c_new, ubuntu_only, (), ())
        self.assertIn("src/brand_new.rs", str(ctx_new.exception))
        release.check_fast_protected_changes(repo, c_full, c_new, all_five, both_sessions, ())

        # 4. Renaming src/memory.rs with git mv still triggers BOTH protected AND measure via --no-renames!
        git_run(repo, "reset", "-q", "--hard", c_ord)
        git_run(repo, "mv", "src/memory.rs", "src/moved_mem.rs")
        git_run(repo, "commit", "-qm", "rename memory.rs")
        c_mv = git_run(repo, "rev-parse", "HEAD")
        prot_mv, meas_mv = release.classify_fast_changes(repo, c_full, c_mv)
        self.assertIn("src/memory.rs", prot_mv)
        self.assertIn("src/moved_mem.rs", prot_mv)
        self.assertIn("src/memory.rs", meas_mv)
        with self.assertRaises(release.ReleaseError) as ctx_mv:
            release.check_fast_protected_changes(repo, c_full, c_mv, all_five, both_sessions, ())
        self.assertIn("--measure", str(ctx_mv.exception))
        # Providing all five judged measurements satisfies the check!
        release.check_fast_protected_changes(repo, c_full, c_mv, all_five, both_sessions, self.five_measures)

        # 5. Each measure path requires --measure. src/test.rs and src/timeout.rs do not.
        # src/cli.rs, src/main.rs and src/setup.rs stay protected without a measurement.
        for path in release.FAST_MEASURE_PATHS:
            if path in ("Cargo.toml", "Cargo.lock"):
                continue
            git_run(repo, "reset", "-q", "--hard", c_ord)
            (repo / path).write_text("changed\n", encoding="utf-8")
            git_run(repo, "add", path)
            git_run(repo, "commit", "-qm", f"change {path}")
            c_m = git_run(repo, "rev-parse", "HEAD")
            _p, m = release.classify_fast_changes(repo, c_full, c_m)
            self.assertIn(path, m, path)
        for path in ("src/test.rs", "src/timeout.rs", "src/cli.rs", "src/main.rs", "src/setup.rs"):
            git_run(repo, "reset", "-q", "--hard", c_ord)
            (repo / path).write_text("// changed\n", encoding="utf-8")
            git_run(repo, "add", path)
            git_run(repo, "commit", "-qm", f"change {path}")
            c_plain = git_run(repo, "rev-parse", "HEAD")
            p_plain, m_plain = release.classify_fast_changes(repo, c_full, c_plain)
            self.assertIn(path, p_plain, path)
            self.assertEqual(m_plain, [], path)

        # 6. validate_measure_results rejects failed verdict, wrong archive, and Arm64.
        c_tree = git_run(repo, "rev-parse", f"{c_ord}^{{tree}}")
        good_m = _make_measure("ubuntu-24.04", source_tree=c_tree, commit=self.built.source)
        release.validate_measure_results(repo, c_ord, self.built, [good_m])
        bad_m = release.replace(good_m, memory_verdict="failed")
        with self.assertRaises(release.ReleaseError):
            release.validate_measure_results(repo, c_ord, self.built, [bad_m])
        bad_arch_m = release.replace(good_m, arch="aarch64")
        with self.assertRaises(release.ReleaseError):
            release.validate_measure_results(repo, c_ord, self.built, [bad_arch_m])

        # 7. Pre-0.7 base commits without packaging/program-files.txt still classify changes cleanly.
        tmp2 = tempfile.TemporaryDirectory(prefix="fast-pre07-")
        self.addCleanup(tmp2.cleanup)
        repo2 = Path(tmp2.name) / "repo"
        repo2.mkdir()
        git_run(repo2, "init", "-q", "-b", "main", "--template=")
        (repo2 / "src").mkdir()
        (repo2 / "src/ls.rs").write_text("// v1\n", encoding="utf-8")
        (repo2 / "src/wall.rs").write_text("// v1\n", encoding="utf-8")
        git_run(repo2, "add", ".")
        git_run(repo2, "commit", "-qm", "0.6.0 without program-files.txt")
        c_pre07 = git_run(repo2, "rev-parse", "HEAD")
        (repo2 / "packaging").mkdir()
        (repo2 / "packaging/program-files.txt").write_text("packaging/program-files.txt\nsrc\n", encoding="utf-8")
        (repo2 / "src/wall.rs").write_text("// v2\n", encoding="utf-8")
        git_run(repo2, "add", ".")
        git_run(repo2, "commit", "-qm", "0.7.0 with program-files.txt")
        c_07 = git_run(repo2, "rev-parse", "HEAD")
        prot_pre, meas_pre = release.classify_fast_changes(repo2, c_pre07, c_07)
        self.assertIn("src/wall.rs", prot_pre)
        self.assertIn("src/wall.rs", meas_pre)

    def test_every_fast_list_path_exists_in_the_commit(self) -> None:
        commit = git_run(ROOT, "rev-parse", "HEAD")
        names = set(
            release.evidence.git(ROOT, "ls-tree", "-r", "--name-only", commit).decode("utf-8").splitlines()
        )
        self.assertNotIn("src/prove/curves.txt", release.FAST_ORDINARY_PROGRAM_FILES)
        self.assertEqual(set(release.FAST_ORDINARY_PROGRAM_FILES), {"LICENSE"})
        for gone in ("src/test.rs", "src/timeout.rs", "src/cli.rs", "src/main.rs", "src/setup.rs"):
            self.assertNotIn(gone, release.FAST_MEASURE_PATHS, gone)
        for kept in (
            "src/reserve.rs",
            "src/starter.rs",
            "src/wall.rs",
            "src/nono.rs",
            "src/check.rs",
            "src/yards.rs",
            "src/folders.rs",
            "build.rs",
            "rust-toolchain.toml",
            "packaging/apparmor/sandyard",
            "Cargo.toml",
            "Cargo.lock",
        ):
            self.assertIn(kept, release.FAST_MEASURE_PATHS, kept)
        for path in (*release.FAST_ORDINARY_PROGRAM_FILES, *release.FAST_MEASURE_PATHS):
            self.assertIn(path, names, path)


class TestFirstTryWorkflow(unittest.TestCase):
    WORKFLOW = ROOT / ".github" / "workflows" / "first-try.yml"

    def test_first_try_workflow_is_manual_readonly_pinned_and_uploads_five_jsons(self) -> None:
        import yaml

        text = self.WORKFLOW.read_text(encoding="utf-8")
        flow = yaml.safe_load(text)
        # Only workflow_dispatch trigger (YAML parses `on` as boolean True).
        self.assertEqual(list(flow[True].keys()), ["workflow_dispatch"])
        inputs = flow[True]["workflow_dispatch"]["inputs"]
        for name in ("commit", "archive_url", "archive_sha256", "previous_version", "previous_sha256"):
            self.assertIn(name, inputs, name)
            self.assertTrue(inputs[name].get("required"), name)
        # Strictly read-only token, no secrets.
        self.assertEqual(flow["permissions"], {"contents": "read"})
        self.assertNotIn("secrets.", text)
        # Five jobs or fewer, covering all five required systems on Ubuntu with KVM.
        jobs = flow["jobs"]
        total_jobs = 0
        covered_systems: list[str] = []
        uses_refs: list[str] = []
        upload_found = False
        run_scripts: list[str] = []
        for job_name, job in jobs.items():
            self.assertNotIn("permissions", job, job_name)
            matrix_systems = job.get("strategy", {}).get("matrix", {}).get("system")
            if matrix_systems:
                total_jobs += len(matrix_systems)
                covered_systems.extend(matrix_systems)
            else:
                total_jobs += 1
            for step in job["steps"]:
                if "uses" in step:
                    uses_refs.append(step["uses"])
                    if step["uses"].startswith("actions/upload-artifact@"):
                        upload_found = True
                if "run" in step:
                    self.assertNotIn("${{ inputs.", step["run"], step.get("name"))
                    run_scripts.append(step["run"])
        self.assertLessEqual(total_jobs, 5)
        self.assertEqual(set(covered_systems), set(judge.REQUIRED_SYSTEMS))
        self.assertTrue(upload_found)
        self.assertGreaterEqual(len(uses_refs), 2)
        for ref in uses_refs:
            self.assertRegex(ref, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", ref)
        joined = "\n".join(run_scripts)
        self.assertIn("df -h", joined)
        self.assertIn("/mnt", joined)
        self.assertIn("--disk-reserve-gib 3", joined)


if __name__ == "__main__":
    unittest.main()
