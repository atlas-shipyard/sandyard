#!/usr/bin/env python3
"""Fast unit and CLI tests for packaging/release.py using pretended programs and results."""

from __future__ import annotations

import argparse
import ast
import base64
from collections import Counter
from collections.abc import Callable
import contextlib
import dataclasses
import hashlib
import importlib.util
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
RELEASE_SCRIPT = ROOT / "packaging" / "release.py"

SPEC = importlib.util.spec_from_file_location("sandyard_release", RELEASE_SCRIPT)
assert SPEC is not None and SPEC.loader is not None
release = importlib.util.module_from_spec(SPEC)
sys.modules["sandyard_release"] = release
SPEC.loader.exec_module(release)

RUN_SCRIPT = ROOT / "tests" / "release" / "run.py"
RUN_SPEC = importlib.util.spec_from_file_location("sandyard_release_run", RUN_SCRIPT)
assert RUN_SPEC is not None and RUN_SPEC.loader is not None
release_run = importlib.util.module_from_spec(RUN_SPEC)
sys.modules["sandyard_release_run"] = release_run
RUN_SPEC.loader.exec_module(release_run)
user_login = release_run.user_login
# The lock of the test network on this computer is never touched here.
DEFAULT_NET_LOCK = release_run.NET_LOCK
NET_LOCK_FOLDER = tempfile.TemporaryDirectory(prefix="test-release-net-lock-")
release_run.NET_LOCK = Path(NET_LOCK_FOLDER.name) / "net.lock"

SESSION_SCRIPT = ROOT / "tests" / "release" / "debian_session.py"
SESSION_SPEC = importlib.util.spec_from_file_location("sandyard_debian_session", SESSION_SCRIPT)
assert SESSION_SPEC is not None and SESSION_SPEC.loader is not None
debian_session = importlib.util.module_from_spec(SESSION_SPEC)
sys.modules["sandyard_debian_session"] = debian_session
SESSION_SPEC.loader.exec_module(debian_session)

STARTS_SPEC = importlib.util.spec_from_file_location("sandyard_release_starts", release_run.WATCHER)
assert STARTS_SPEC is not None and STARTS_SPEC.loader is not None
release_starts = importlib.util.module_from_spec(STARTS_SPEC)
STARTS_SPEC.loader.exec_module(release_starts)

PRETEND_SANDYARD = b"#!/bin/sh\necho pretend-sandyard\n# GLIBC_2.39\n"
PRETEND_WALL = b"#!/bin/sh\necho pretend-wall\n# GLIBC_2.39\n"
PRETEND_NONO_SHA = "1" * 64
PRETEND_PIXI_SHA = "2" * 64
SANDYARD_SHA = hashlib.sha256(PRETEND_SANDYARD).hexdigest()
WALL_SHA = hashlib.sha256(PRETEND_WALL).hexdigest()
OTHER_SHA = "0" * 64
VERSION = "0.4.0"
PAGE_NAME = release.page_name(VERSION)

FAKE_ARCHIVE_SH = textwrap.dedent(
    """\
    #!/bin/sh
    set -eu
    out="$1"
    mkdir -p "$out"
    stage=$(mktemp -d "$out/stage.XXXXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    cp LICENSE THIRD-PARTY-LICENSES.txt nono-needed pixi-needed "$stage/"
    echo "# Sandyard" >"$stage/README.md"
    cp bin/sandyard bin/sandyard-wall "$stage/"
    chmod 644 "$stage/LICENSE" "$stage/README.md" "$stage/THIRD-PARTY-LICENSES.txt" "$stage/nono-needed" "$stage/pixi-needed"
    chmod 755 "$stage/sandyard" "$stage/sandyard-wall"
    time=1767225600
    (cd "$stage" && tar --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$time" \
        -cf archive.tar LICENSE README.md THIRD-PARTY-LICENSES.txt nono-needed pixi-needed sandyard sandyard-wall)
    name=sandyard-x86_64-linux.tar.gz
    gzip -n -9 <"$stage/archive.tar" >"$stage/$name"
    (cd "$stage" && sha256sum "$name" >"$name.sha256")
    mv -- "$stage/$name" "$stage/$name.sha256" "$out/"
    echo "$out/$name"
    """
)

NON_REPRODUCIBLE_ARCHIVE_SH = textwrap.dedent(
    """\
    #!/bin/sh
    set -eu
    out="$1"
    mkdir -p "$out"
    stage=$(mktemp -d "$out/stage.XXXXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    cp LICENSE THIRD-PARTY-LICENSES.txt nono-needed pixi-needed "$stage/"
    echo "# Sandyard" >"$stage/README.md"
    cp bin/sandyard bin/sandyard-wall "$stage/"
    printf '# built-in=%s\\n' "$PWD" >>"$stage/sandyard"
    chmod 644 "$stage/LICENSE" "$stage/README.md" "$stage/THIRD-PARTY-LICENSES.txt" "$stage/nono-needed" "$stage/pixi-needed"
    chmod 755 "$stage/sandyard" "$stage/sandyard-wall"
    time=1767225600
    (cd "$stage" && tar --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$time" \
        -cf archive.tar LICENSE README.md THIRD-PARTY-LICENSES.txt nono-needed pixi-needed sandyard sandyard-wall)
    name=sandyard-x86_64-linux.tar.gz
    gzip -n -9 <"$stage/archive.tar" >"$stage/$name"
    (cd "$stage" && sha256sum "$name" >"$name.sha256")
    mv -- "$stage/$name" "$stage/$name.sha256" "$out/"
    echo "$out/$name"
    """
)

SAMPLE_TABLE = (
    "requirement\ttests\tenv\n"
    "Auto req one\tfoo::test_one,foo::test_two\tdoor\n"
    "Auto req two\tbar::test_three\t\n"
    "Person req one\tneeds a person: real sign-in\t\n"
    "Person req two\tneeds a person: eight hours\t\n"
)


def git(cwd: Path, *args: str) -> None:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", *args],
        cwd=cwd,
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


# What the pretend archive.sh reads, as packaging/program-files.txt names it for the real one.
FIXTURE_SOURCE = ("Cargo.toml", "LICENSE", "THIRD-PARTY-LICENSES.txt", "bin", "nono-needed",
                  "packaging/archive.sh", "packaging/install.sh", "packaging/program-files.txt", "pixi-needed")


def make_fixture_repo(base: Path, *, archive_sh: str = FAKE_ARCHIVE_SH) -> Path:
    repo = base / "repo"
    (repo / "packaging").mkdir(parents=True)
    (repo / "tests" / "release").mkdir(parents=True)
    (repo / "bin").mkdir(parents=True)

    (repo / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (repo / "README.md").write_text("# Sandyard\n", encoding="utf-8")
    (repo / "THIRD-PARTY-LICENSES.txt").write_text("MIT\n", encoding="utf-8")
    (repo / "nono-needed").write_text(f"0.83.0 {PRETEND_NONO_SHA}\n", encoding="utf-8")
    (repo / "pixi-needed").write_text(f"0.87.0 {PRETEND_PIXI_SHA}\n", encoding="utf-8")
    (repo / "bin" / "sandyard").write_bytes(PRETEND_SANDYARD)
    (repo / "bin" / "sandyard-wall").write_bytes(PRETEND_WALL)
    (repo / "packaging" / "archive.sh").write_text(archive_sh, encoding="utf-8")
    shutil.copy2(ROOT / "packaging" / "install.sh", repo / "packaging" / "install.sh")
    (repo / release.evidence.LIST).write_text("".join(f"{name}\n" for name in FIXTURE_SOURCE), encoding="utf-8")
    (repo / "tests" / "release" / "requirements.tsv").write_text(SAMPLE_TABLE, encoding="utf-8")
    (repo / "Cargo.toml").write_text(f'[package]\nname = "sandyard"\nversion = "{VERSION}"\n', encoding="utf-8")
    (repo / "CHANGELOG.md").write_text(f"# Changelog\n\n## {VERSION}\n\n- First.\n\n## 0.2.0\n", encoding="utf-8")

    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", ".")
    git(
        repo,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-qm",
        "fixture",
    )
    return repo


def head(repo: Path, rev: str = "HEAD") -> str:
    return subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", "rev-parse", rev],
        cwd=repo,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout.strip()


def archive_of(repo: Path) -> str:
    """The SHA-256 of the archive of HEAD."""
    with tempfile.TemporaryDirectory(prefix="test-release-archive-") as tmp:
        source = Path(tmp) / "source"
        release.run_git(repo, "clone", "--quiet", str(repo), str(source))
        subprocess.run(["sh", "packaging/archive.sh", str(Path(tmp) / "out")], cwd=source, env=release.git_env(), check=True,
                       stdout=subprocess.DEVNULL)
        return hashlib.sha256((Path(tmp) / "out" / release.ARCHIVE_NAME).read_bytes()).hexdigest()


def seen(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    """The rows as run.py writes them: a passed test says which program it started."""
    return [
        {"runs": [{"test": t, "result": "passed", "started": "archive"} for t in row["tests"]
                  if isinstance(t, str)] if isinstance(row.get("tests"), list) else []} | row if row.get("result") == "passed" else row
        for row in rows
    ]


def commit_all(repo: Path) -> None:
    git(repo, "add", ".")
    git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "change")


def write_auto(
    path: Path,
    *,
    sandyard_sha: str = SANDYARD_SHA,
    wall_sha: str = WALL_SHA,
    system: str = "Ubuntu 24.04.2 LTS",
    rows: list[dict[str, object]] | None = None,
    archive_sha: str | None = None,
    repo: Path | None = None,
) -> Path:
    # The fixture repository of the test is beside the file.
    repo = repo or path.parent / "repo"
    if rows is None:
        rows = [
            {
                "requirement": "Auto req one",
                "result": "passed",
                "tests": ["foo::test_one", "foo::test_two"],
                "test_build": [],
                "detail": "passed",
                "seconds": 0.4,
            },
            {
                "requirement": "Auto req two",
                "result": "passed",
                "tests": ["bar::test_three"],
                "test_build": [],
                "detail": "passed",
                "seconds": 0.2,
            },
            {
                "requirement": "Person req one",
                "result": "needs_person",
                "tests": [],
                "detail": "needs a person: real sign-in",
                "seconds": 0.0,
            },
            {
                "requirement": "Person req two",
                "result": "needs_person",
                "tests": [],
                "detail": "needs a person: eight hours",
                "seconds": 0.0,
            },
        ]
    payload = {
        "format_version": 1,
        "system": system,
        "os_id": "ubuntu",
        "os_version_id": "24.04",
        "kernel": "6.8.0-55-generic",
        "arch": "x86_64",
        "time": "2026-12-14T06:00:00Z",
        "sandyard_sha256": sandyard_sha,
        "sandyard_wall_sha256": wall_sha,
        "source": release.source_of(repo, "HEAD")[:12],
        "tests_tree": head(repo, "HEAD^{tree}"),
        "archive_sha256": archive_of(repo) if archive_sha is None else archive_sha,
        "results": seen(rows),
    }
    if not payload["archive_sha256"]:
        del payload["archive_sha256"]
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def toml_str(value: str) -> str:
    return json.dumps(value)


def write_person(
    path: Path,
    rows: list[dict[str, str]],
    *,
    sign_in_renewal: str | None = "tested",
) -> Path:
    lines: list[str] = []
    if sign_in_renewal is not None:
        lines.append(f"sign_in_renewal = {toml_str(sign_in_renewal)}")
        lines.append("")
    for row in rows:
        lines.append("[[rows]]")
        for key, val in row.items():
            lines.append(f"{key} = {toml_str(val)}")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def default_person_rows() -> list[dict[str, str]]:
    return [
        {
            "requirement": "Person req one",
            "result": "passed",
            "date": "2026-12-14",
            "machine": "Ubuntu 24.04 x86_64",
            "checksum": SANDYARD_SHA,
            "seen": "Signed in via browser link and kept across restarts.",
        },
        {
            "requirement": "Person req two",
            "result": "passed",
            "date": "2026-12-14",
            "machine": "Arch Linux x86_64",
            "checksum": SANDYARD_SHA,
            "seen": "Completed eight hours with all break-in checks refused.",
        },
    ]


def write_os_release(path: Path, *, os_id: str = "ubuntu", version_id: str = "24.04", pretty: str = "Ubuntu 24.04.2 LTS") -> Path:
    path.write_text(
        f'ID={os_id}\nVERSION_ID="{version_id}"\nPRETTY_NAME="{pretty}"\n',
        encoding="utf-8",
    )
    return path


def heading_anchors(markdown_path: Path) -> set[str]:
    """Match the anchor slug logic in tests/docs.rs."""
    text = markdown_path.read_text(encoding="utf-8")
    ids: set[str] = set()
    seen: dict[str, int] = {}
    for chunk in text.split("\n```")[::2]:
        for line in chunk.splitlines():
            stripped = line.lstrip()
            if " " not in stripped:
                continue
            hashes, title = stripped.split(" ", 1)
            if not hashes or any(ch != "#" for ch in hashes):
                continue
            chars: list[str] = []
            for ch in title.strip():
                if ch == " ":
                    chars.append("-")
                elif ch.isalnum() or ch in ("_", "-"):
                    chars.append(ch.lower())
            slug = "".join(chars)
            count = seen.get(slug, 0)
            ids.add(slug if count == 0 else f"{slug}-{count}")
            seen[slug] = count + 1
    return ids


def few_systems(case: unittest.TestCase) -> None:
    """For tests of other rules, which have the results of one or two systems. An ordinary release needs all of them:
    test_an_ordinary_release_needs_every_supported_system."""
    case.enterContext(mock.patch.object(release, "_missing_supported_slots", return_value=[]))


def few_sessions(case: unittest.TestCase) -> None:
    """For tests of other rules, which have no Debian session results. An ordinary release needs both:
    test_an_ordinary_release_needs_both_debian_sessions."""
    case.enterContext(mock.patch.object(release, "_missing_debian_sessions", return_value=[]))


class ReleaseScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        few_systems(self)
        few_sessions(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="test-release-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = make_fixture_repo(self.base)
        self.table = self.repo / "tests" / "release" / "requirements.tsv"
        self.out = self.base / "out-release"
        self.ubuntu = write_os_release(self.base / "ubuntu-release")
        self.arch = write_os_release(
            self.base / "arch-release",
            os_id="arch",
            version_id="rolling",
            pretty="Arch Linux",
        )

    def test_git_does_not_use_the_repository_around_an_empty_folder(self) -> None:
        inner = self.repo / "inner"
        inner.mkdir()
        git(self.repo, "rev-parse", "--verify", "HEAD")
        with self.assertRaises(subprocess.CalledProcessError) as failed:
            git(inner, "rev-parse", "--verify", "HEAD")
        self.assertEqual(failed.exception.returncode, 128)
        self.assertIn(b"not a git repository", failed.exception.stderr)

    def test_everything_shown_writes_release_and_exits_zero(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())

        code = release.run_release(
            repo=self.repo,
            expected_commit=head(self.repo),
            table_path=self.table,
            auto_path=auto,
            person_path=person,
            out_dir=self.out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        self.assertTrue((self.out / release.ARCHIVE_NAME).is_file())
        self.assertTrue((self.out / release.CHECKSUM_NAME).is_file())
        self.assertTrue((self.out / "install.sh").is_file())
        page_path = self.out / PAGE_NAME
        self.assertTrue(page_path.is_file())

        arc_sha = hashlib.sha256((self.out / release.ARCHIVE_NAME).read_bytes()).hexdigest()
        self.assertEqual(
            (self.out / release.CHECKSUM_NAME).read_text(encoding="utf-8").strip(),
            f"{arc_sha}  {release.ARCHIVE_NAME}",
        )
        self.assertEqual(
            (self.out / "install.sh").read_text(encoding="utf-8"),
            (self.repo / "packaging" / "install.sh").read_text(encoding="utf-8"),
        )

        page = page_path.read_text(encoding="utf-8")
        self.assertIn("# Sandyard 0.4.0\n", page)
        self.assertTrue(page.startswith("# Sandyard 0.4.0\n"))
        systems = next(line for line in page.splitlines() if line.startswith("- **Supported systems:**"))
        self.assertIn("Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04", systems)
        self.assertIn("- **Archive built on:** Ubuntu 24.04.2 LTS", page)
        self.assertNotIn("rehearsal", page.lower())
        self.assertIn("Auto req one", page)
        self.assertIn("`foo::test_one`, `foo::test_two`", page)
        self.assertIn("Person req one", page)
        self.assertIn("Signed in via browser link and kept across restarts.", page)
        self.assertIn(arc_sha, page)
        self.assertIn(SANDYARD_SHA, page)
        self.assertIn(WALL_SHA, page)
        self.assertIn(PRETEND_NONO_SHA, page)
        self.assertIn(PRETEND_PIXI_SHA, page)
        self.assertIn("limits.md#1-a-mistake-in-the-linux-kernel", page)
        self.assertNotIn("renewal of the sign-in: not tested", page)

    def test_person_not_tested_exits_incomplete_and_marks_sign_in_renewal(self) -> None:
        auto = write_auto(self.base / "auto.json")
        rows = default_person_rows()
        rows[1] = {
            "requirement": "Person req two",
            "result": "not tested",
            "date": "",
            "machine": "",
            "checksum": "",
            "seen": "Waiting for overnight run on unshared machine.",
        }
        person = write_person(self.base / "person.toml", rows, sign_in_renewal="not tested")

        code = release.run_release(
            repo=self.repo,
            expected_commit=head(self.repo),
            table_path=self.table,
            auto_path=auto,
            person_path=person,
            out_dir=self.out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_INCOMPLETE)
        self.assertNotEqual(code, release.EXIT_OK)
        self.assertNotEqual(code, release.EXIT_ERROR)
        page = (self.out / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("\n| 4 | Person req two | not tested |\n", page)
        self.assertIn("\n4. Not tested: Waiting for overnight run on unshared machine.\n", page)
        self.assertIn("renewal of the sign-in: not tested", page)

        # Confirm the CLI subprocess itself returns exit code 3 on "not tested".
        cli_out = self.base / "out-cli-incomplete"
        proc = subprocess.run(
            [
                sys.executable,
                str(RELEASE_SCRIPT),
                "--commit",
                head(self.repo),
                "--rehearsal",
                "--repo",
                str(self.repo),
                "--auto",
                str(auto),
                "--person",
                str(person),
                "--out",
                str(cli_out),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.returncode, release.EXIT_INCOMPLETE, proc.stderr)
        self.assertTrue((cli_out / PAGE_NAME).is_file())

        # Without a reason, "not tested" must be refused.
        rows[1]["seen"] = ""
        person_no_reason = write_person(self.base / "person-no-reason.toml", rows, sign_in_renewal="not tested")
        out2 = self.base / "out-no-reason"
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person_no_reason,
                out_dir=out2,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("without a reason", str(ctx.exception))
        self.assertFalse(out2.exists())

    def test_only_ubuntu_24_04_can_build_a_release(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())

        newer = write_os_release(self.base / "newer-release", version_id="26.04", pretty="Ubuntu 26.04 LTS")
        for system in (self.arch, newer):
            with self.subTest(system=system.name):
                with self.assertRaises(release.ReleaseError) as ctx:
                    release.run_release(
                        repo=self.repo,
                        expected_commit=head(self.repo),
                        table_path=self.table,
                        auto_path=auto,
                        person_path=person,
                        out_dir=self.out,
                        rehearsal=False,
                        os_release=system,
                    )
                self.assertIn("build a release on Ubuntu 24.04", str(ctx.exception))
                self.assertFalse(self.out.exists())

        code = release.run_release(
            repo=self.repo,
            expected_commit=head(self.repo),
            table_path=self.table,
            auto_path=auto,
            person_path=person,
            out_dir=self.out,
            rehearsal=True,
            os_release=self.arch,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (self.out / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("rehearsal", page.lower())

    def test_dirty_checkout_refused(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())
        (self.repo / "untracked.txt").write_text("dirty\n", encoding="utf-8")

        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("clean checkout", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def run_ok(self, out: Path | None = None) -> Path:
        out = out or self.out
        code = release.run_release(
            repo=self.repo,
            expected_commit=head(self.repo),
            table_path=self.table,
            auto_path=write_auto(self.base / "auto.json"),
            person_path=write_person(self.base / "person.toml", default_person_rows()),
            out_dir=out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        return out

    def refused_with(self, reason: str, expected_commit: str | None = None) -> None:
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=expected_commit or head(self.repo),
                table_path=self.table,
                auto_path=write_auto(self.base / "auto.json"),
                person_path=write_person(self.base / "person.toml", default_person_rows()),
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertEqual(str(ctx.exception), reason)
        self.assertFalse(self.out.exists())

    def test_only_the_expected_commit_is_released(self) -> None:
        first = head(self.repo)
        (self.repo / "README.md").write_text("# Sandyard, changed\n", encoding="utf-8")
        commit_all(self.repo)
        second = head(self.repo)
        self.refused_with(f"HEAD is {second}, not the expected commit {first}.", expected_commit=first)
        for short in (first[:12], first.upper(), "HEAD", "v0.4.0"):
            self.refused_with(f"--commit needs the full 40-character commit hash, not {short!r}.", short)
        # Positive control: the commit that HEAD is goes.
        self.run_ok()
        # The command line has no default.
        proc = subprocess.run(
            [sys.executable, str(RELEASE_SCRIPT), "--rehearsal", "--repo", str(self.repo), "--person", "x"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("the following arguments are required: --commit", proc.stderr)

    def test_only_the_tested_archive_is_released(self) -> None:
        published = archive_of(self.repo)
        page = (self.run_ok() / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn(f"| `{release.ARCHIVE_NAME}` | `{published}` |", page)
        shutil.rmtree(self.out)
        # The same programs in another archive, and an older file that does not name its archive.
        for archive_sha, reason in [
            (OTHER_SHA, f"automated results checksum mismatch for the archive: results have {OTHER_SHA}, "
                        f"built archive has {published}"),
            ("", "automated results do not name the archive that was tested (run tests/release/run.py again on "
                 "Ubuntu 24.04.2 LTS with --archive of this release)"),
        ]:
            with self.subTest(archive_sha=archive_sha), self.assertRaises(release.ReleaseError) as ctx:
                release.run_release(
                    repo=self.repo,
                    expected_commit=head(self.repo),
                    table_path=self.table,
                    auto_path=write_auto(self.base / "auto.json", archive_sha=archive_sha),
                    person_path=write_person(self.base / "person.toml", default_person_rows()),
                    out_dir=self.out,
                    rehearsal=False,
                    os_release=self.ubuntu,
                )
            self.assertEqual(ctx.exception.problems, [reason])
            self.assertFalse(self.out.exists())

    def test_package_change_list_and_page_name_one_version(self) -> None:
        changelog = self.repo / "CHANGELOG.md"
        cargo = self.repo / "Cargo.toml"
        good_changelog = changelog.read_text(encoding="utf-8")
        good_cargo = cargo.read_text(encoding="utf-8")
        for path, text, reason in (
            (
                changelog,
                good_changelog.replace("## 0.4.0", "## 0.3.0"),
                "The top section of CHANGELOG.md names '0.3.0', and Cargo.toml names the package version 0.4.0.",
            ),
            (
                changelog,
                "# Changelog\n\n- No section.\n",
                "The top section of CHANGELOG.md names None, and Cargo.toml names the package version 0.4.0.",
            ),
            (cargo, good_cargo.replace('"0.4.0"', '"0.4"'), "Cargo.toml names the package version '0.4', not one like 0.5.0."),
            # Between two releases, also when somebody has forgotten only this line.
            (
                cargo,
                good_cargo.replace('"0.4.0"', '"0.4.0-dev"'),
                "Cargo.toml names the package version '0.4.0-dev', not one like 0.5.0.",
            ),
        ):
            with self.subTest(reason=reason):
                path.write_text(text, encoding="utf-8")
                commit_all(self.repo)
                self.refused_with(reason)
                changelog.write_text(good_changelog, encoding="utf-8")
                cargo.write_text(good_cargo, encoding="utf-8")
                commit_all(self.repo)
        # A page whose heading names another version is refused too.
        real = release.render_page
        with mock.patch.object(release, "render_page", lambda **kw: real(**kw).replace("0.4.0", "0.2", 1)):
            self.refused_with("The release page begins with '# Sandyard 0.2', not '# Sandyard 0.4.0'.")
        page = (self.run_ok() / PAGE_NAME).read_text(encoding="utf-8")
        self.assertEqual(PAGE_NAME, "release-v0.4.0.md")
        self.assertTrue(page.startswith("# Sandyard 0.4.0\n\nSandyard 0.4.0 is a Linux launcher"))

    def test_the_source_file_names_commit_version_archive_and_tree(self) -> None:
        out = self.run_ok()
        source = json.loads((out / release.SOURCE_NAME).read_text(encoding="utf-8"))
        self.assertEqual(
            source,
            {
                "commit": head(self.repo),
                "version": VERSION,
                "archive_sha256": hashlib.sha256((out / release.ARCHIVE_NAME).read_bytes()).hexdigest(),
                "tree": head(self.repo, "HEAD^{tree}"),
                "source": release.source_of(self.repo, "HEAD"),
            },
        )
        self.assertEqual(
            sorted(p.name for p in out.iterdir()),
            sorted([release.ARCHIVE_NAME, release.CHECKSUM_NAME, "install.sh", "install.sh.sha256", PAGE_NAME, release.SOURCE_NAME]),
        )

    def test_the_page_links_with_full_addresses(self) -> None:
        page = (self.run_ok() / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn(f"]({release.DOCS_URL}limits.md#1-a-mistake-in-the-linux-kernel)", page)
        self.assertIn(f"[Limits of a yard]({release.DOCS_URL}limits.md)", page)
        self.assertEqual(re.findall(r"\]\((?!https://)[^)]*\)", page), [])

    def leftovers(self) -> list[str]:
        return [p.name for p in self.base.iterdir() if p.name.startswith(".release-stage-")]

    def test_a_folder_that_is_not_empty_is_refused_and_stays_as_it_was(self) -> None:
        self.out.mkdir()
        old = self.out / PAGE_NAME
        old.write_text("old page\n", encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx:
            self.run_ok()
        self.assertEqual(str(ctx.exception), f"{self.out} is not empty. Move it away or empty it first.")
        self.assertEqual([p.name for p in self.out.iterdir()], [PAGE_NAME])
        self.assertEqual(old.read_text(encoding="utf-8"), "old page\n")
        old.unlink()
        # Positive control: an empty folder is taken.
        self.assertIn(release.SOURCE_NAME, [p.name for p in self.run_ok().iterdir()])
        other = self.base / "other"
        other.write_text("a file\n", encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx:
            self.run_ok(other)
        self.assertEqual(str(ctx.exception), f"{other} is not a folder. Move it away first.")
        self.assertEqual(other.read_text(encoding="utf-8"), "a file\n")
        self.assertEqual(self.leftovers(), [])

    def test_the_folder_comes_whole_or_not_at_all(self) -> None:
        real = os.rename
        # Filled after the first look: the one rename refuses, and the new file stays alone.
        def filled_meanwhile(src: str, dst: str) -> None:
            Path(dst).mkdir(exist_ok=True)
            Path(dst, "meanwhile").write_text("x\n", encoding="utf-8")
            real(src, dst)

        with mock.patch.object(release.os, "rename", filled_meanwhile), self.assertRaises(release.ReleaseError) as ctx:
            self.run_ok()
        self.assertIn(f"Could not put the release folder in the place of {self.out}:", str(ctx.exception))
        self.assertIn("Directory not empty", str(ctx.exception))
        self.assertEqual([p.name for p in self.out.iterdir()], ["meanwhile"])
        self.assertEqual(self.leftovers(), [])
        shutil.rmtree(self.out)

        # Stopped before the rename, for example with Ctrl-C: no folder at all, and no rest.
        def stopped(src: str, dst: str) -> None:
            raise KeyboardInterrupt

        with mock.patch.object(release.os, "rename", stopped), self.assertRaises(KeyboardInterrupt):
            self.run_ok()
        self.assertFalse(self.out.exists())
        self.assertEqual(self.leftovers(), [])

    def test_missing_row_refused(self) -> None:
        # Missing automated row
        auto = write_auto(
            self.base / "auto-missing.json",
            rows=[
                {
                    "requirement": "Auto req one",
                    "result": "passed",
                    "tests": ["foo::test_one", "foo::test_two"],
                }
            ],
        )
        person = write_person(self.base / "person.toml", default_person_rows())
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("missing automated result: Auto req two", str(ctx.exception))
        self.assertFalse(self.out.exists())

        # Missing person row
        auto_ok = write_auto(self.base / "auto-ok.json")
        person_missing = write_person(self.base / "person-missing.toml", default_person_rows()[:1])
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto_ok,
                person_path=person_missing,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("missing person result: Person req two", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def test_skipped_row_refused(self) -> None:
        auto = write_auto(
            self.base / "auto-skip.json",
            rows=[
                {
                    "requirement": "Auto req one",
                    "result": "skipped",
                    "tests": ["foo::test_one", "foo::test_two"],
                    "detail": "SKIPPED",
                },
                {
                    "requirement": "Auto req two",
                    "result": "passed",
                    "tests": ["bar::test_three"],
                },
            ],
        )
        person = write_person(self.base / "person.toml", default_person_rows())
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("skipped automated requirement: Auto req one", str(ctx.exception))
        self.assertFalse(self.out.exists())

        auto_ok = write_auto(self.base / "auto-ok.json")
        p_rows = default_person_rows()
        p_rows[0]["result"] = "skipped"
        person_skip = write_person(self.base / "person-skip.toml", p_rows)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto_ok,
                person_path=person_skip,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("skipped person requirement: Person req one", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def test_red_row_refused(self) -> None:
        auto = write_auto(
            self.base / "auto-fail.json",
            rows=[
                {
                    "requirement": "Auto req one",
                    "result": "passed",
                    "tests": ["foo::test_one", "foo::test_two"],
                },
                {
                    "requirement": "Auto req two",
                    "result": "failed",
                    "tests": ["bar::test_three"],
                    "detail": "exit 101",
                },
            ],
        )
        person = write_person(self.base / "person.toml", default_person_rows())
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("failed automated requirement", str(ctx.exception))
        self.assertIn("Auto req two", str(ctx.exception))
        self.assertFalse(self.out.exists())

        auto_ok = write_auto(self.base / "auto-ok.json")
        p_rows = default_person_rows()
        p_rows[1]["result"] = "failed"
        person_fail = write_person(self.base / "person-fail.toml", p_rows)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto_ok,
                person_path=person_fail,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("failed person requirement", str(ctx.exception))
        self.assertIn("Person req two", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def test_wrong_checksum_refused(self) -> None:
        person = write_person(self.base / "person.toml", default_person_rows())
        for kwargs, label in (
            ({"sandyard_sha": OTHER_SHA}, "checksum mismatch for sandyard"),
            ({"wall_sha": OTHER_SHA}, "checksum mismatch for sandyard-wall"),
        ):
            auto = write_auto(self.base / f"auto-{label.replace(' ', '_')}.json", **kwargs)
            with self.assertRaises(release.ReleaseError) as ctx:
                release.run_release(
                    repo=self.repo,
                    expected_commit=head(self.repo),
                    table_path=self.table,
                    auto_path=auto,
                    person_path=person,
                    out_dir=self.out,
                    rehearsal=False,
                    os_release=self.ubuntu,
                )
            self.assertIn(label, str(ctx.exception))
            self.assertFalse(self.out.exists())

        auto_ok = write_auto(self.base / "auto-ok.json")
        p_rows = default_person_rows()
        p_rows[0]["checksum"] = OTHER_SHA
        person_bad = write_person(self.base / "person-bad-sum.toml", p_rows)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto_ok,
                person_path=person_bad,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("person result checksum mismatch", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def test_unknown_requirement_in_person_file_refused(self) -> None:
        auto = write_auto(self.base / "auto.json")
        p_rows = default_person_rows()
        p_rows.append(
            {
                "requirement": "Invented requirement not in table",
                "result": "passed",
                "date": "2026-12-14",
                "machine": "Ubuntu 24.04 x86_64",
                "checksum": SANDYARD_SHA,
                "seen": "Should be rejected.",
            }
        )
        person = write_person(self.base / "person-unknown.toml", p_rows)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("unknown requirement in person results: Invented requirement not in table", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def test_person_file_without_sign_in_renewal_refused(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows(), sign_in_renewal=None)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("sign_in_renewal", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def test_two_builds_that_differ_refused(self) -> None:
        bad_repo = make_fixture_repo(self.base / "bad", archive_sh=NON_REPRODUCIBLE_ARCHIVE_SH)
        auto = write_auto(self.base / "auto.json", repo=bad_repo)
        person = write_person(self.base / "person.toml", default_person_rows())
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=bad_repo,
                expected_commit=head(bad_repo),
                table_path=bad_repo / "tests" / "release" / "requirements.tsv",
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("Two fresh builds produced different archive bytes", str(ctx.exception))
        self.assertFalse(self.out.exists())

    def test_multiple_problems_listed_together(self) -> None:
        auto = write_auto(
            self.base / "auto-many.json",
            sandyard_sha=OTHER_SHA,
            rows=[
                {
                    "requirement": "Auto req one",
                    "result": "skipped",
                    "tests": ["foo::test_one", "foo::test_two"],
                }
            ],
        )
        p_rows = [
            {
                "requirement": "Person req one",
                "result": "failed",
                "date": "2026-12-14",
                "machine": "Ubuntu 24.04 x86_64",
                "checksum": SANDYARD_SHA,
                "seen": "Broke.",
            }
        ]
        person = write_person(self.base / "person-many.toml", p_rows)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        text = str(ctx.exception)
        self.assertIn("checksum mismatch for sandyard", text)
        self.assertIn("skipped automated requirement: Auto req one", text)
        self.assertIn("missing automated result: Auto req two", text)
        self.assertIn("failed person requirement", text)
        self.assertIn("missing person result: Person req two", text)

    def test_page_has_no_private_words_and_rejects_leaks(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/home/alicehome",
            "USER": "aliceuser",
            "HOSTNAME": "alice-workstation",
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(RELEASE_SCRIPT),
                "--commit",
                head(self.repo),
                "--rehearsal",
                "--repo",
                str(self.repo),
                "--auto",
                str(auto),
                "--person",
                str(person),
                "--out",
                str(self.out),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.returncode, release.EXIT_OK, proc.stderr)
        page = (self.out / PAGE_NAME).read_text(encoding="utf-8")
        self.assertEqual(
            release.check_no_private_words(
                page,
                home="/home/alicehome",
                user="aliceuser",
                hostname="alice-workstation",
            ),
            [],
        )
        for forbidden in ("alicehome", "aliceuser", "alice-workstation", "/home/"):
            self.assertNotIn(forbidden, page.lower())

        # Now plant private words one by one and confirm CLI refuses and writes nothing.
        leaks = [
            ("/home/alicehome/repo", "home"),
            ("in alicehome folder", "home folder name"),
            ("aliceuser ran this", "user name"),
            ("tested on alice-workstation", "computer name"),
            ("tested on Other-Laptop", "forbidden word"),
            ("token " + "ghp_" + "A" * 20, "private key pattern"),
        ]
        for idx, (bad_text, expected_fragment) in enumerate(leaks):
            p_rows = default_person_rows()
            p_rows[0]["seen"] = f"Saw something: {bad_text}"
            bad_person = write_person(self.base / f"person-leak-{idx}.toml", p_rows)
            leak_out = self.base / f"out-leak-{idx}"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(RELEASE_SCRIPT),
                    "--commit",
                    head(self.repo),
                    "--rehearsal",
                    "--forbid",
                    "other-laptop",
                    "--repo",
                    str(self.repo),
                    "--auto",
                    str(auto),
                    "--person",
                    str(bad_person),
                    "--out",
                    str(leak_out),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(proc.returncode, release.EXIT_ERROR, f"accepted leak: {bad_text}")
            self.assertIn(expected_fragment, proc.stderr.lower())
            self.assertFalse(leak_out.exists())

    def test_page_hides_the_mark_of_ignored_tests(self) -> None:
        table = self.base / "table.tsv"
        table.write_text(
            SAMPLE_TABLE.replace("bar::test_three", "bar::test_three[ignored]"),
            encoding="utf-8",
        )
        auto = write_auto(
            self.base / "auto.json",
            rows=[
                {
                    "requirement": "Auto req one",
                    "result": "passed",
                    "tests": ["foo::test_one", "foo::test_two"],
                    "test_build": [],
                },
                {
                    "requirement": "Auto req two",
                    "result": "passed",
                    "tests": ["bar::test_three[ignored]"],
                    "test_build": [],
                },
            ],
        )
        person = write_person(self.base / "person.toml", default_person_rows())
        code = release.run_release(
            repo=self.repo,
            expected_commit=head(self.repo),
            table_path=table,
            auto_path=auto,
            person_path=person,
            out_dir=self.out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (self.out / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("`bar::test_three`", page)
        self.assertNotIn("[ignored]", page)

    def test_the_page_says_how_to_install_in_the_words_of_the_readme(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        # The README has the same two commands, and asks the reader to look at the installer between them.
        download, run = release.INSTALL_COMMAND.split(" && ")
        self.assertEqual((readme.count(f"\n{download}\n"), readme.count(f"\n{run}\n")), (1, 1))
        self.assertLess(readme.index(f"\n{download}\n"), readme.index(f"\n{run}\n"))
        self.assertIn("Unattended use is still being tested.", readme)
        page = (self.run_ok() / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn(f"\n{release.INSTALL_COMMAND}\n", page)
        self.assertIn("Unattended use is still being tested.", page)

    def test_known_limits_anchors_and_changelog(self) -> None:
        anchors = heading_anchors(ROOT / "docs" / "limits.md")
        self.assertTrue(release.DOCS_URL.startswith("https://"))
        for _title, href, _summary in release.KNOWN_LIMITS:
            rel, frag = href.split("#", 1)
            self.assertEqual(rel, "limits.md")
            self.assertIn(frag, anchors, f"Missing anchor #{frag} in docs/limits.md")

        # A yard on Arch with a tried kernel can use sockets of its own, so no summary may deny it.
        about = [summary for _title, _href, summary in release.KNOWN_LIMITS if "socket" in summary]
        self.assertEqual(len(about), 2)
        for summary in about:
            self.assertIn("non-OMP yards on Arch with a tried kernel", summary)
            self.assertRegex(summary, r"\b(only|except)\b")

        changelog_lines = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
        sections: list[list[str]] = []
        for line in changelog_lines:
            if line.startswith("## "):
                sections.append([line])
            elif sections:
                sections[-1].append(line)
        self.assertTrue(sections, "CHANGELOG.md has no version sections")
        for section in sections:
            while section and not section[-1].strip():
                section.pop()
            self.assertLessEqual(
                len(section),
                25,
                f"CHANGELOG section too long ({len(section)} > 25): {section[0]}",
            )
        self.assertIn("## 0.1.0 (source only, never released)", changelog_lines)
        # Only the top section may be one that is not released yet, and it says so. 0.5.0 is the first
        # version that is released: it and every later one then have only the number. Every older one says
        # that it never was released.
        top = sections[0][0]
        self.assertIn("## 0.5.0", [top.removesuffix(" (unreleased)"), *(section[0] for section in sections)])
        if top.endswith(" (unreleased)"):
            sections = sections[1:]
        for heading, *_ in sections:
            self.assertRegex(heading, r"^## \d+\.\d+\.\d+( |$)")
            if tuple(map(int, heading.split()[1].split("."))) >= (0, 5, 0):
                self.assertRegex(heading, r"^## \d+\.\d+\.\d+$")
            else:
                self.assertTrue(heading.endswith(" (source only, never released)"), heading)

    def test_git_env_disables_auto_maintenance_and_auto_gc(self) -> None:
        env = release.git_env()
        self.assertEqual(env["GIT_CONFIG_COUNT"], "2")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "maintenance.auto")
        self.assertEqual(env["GIT_CONFIG_VALUE_0"], "false")
        self.assertEqual(env["GIT_CONFIG_KEY_1"], "gc.auto")
        self.assertEqual(env["GIT_CONFIG_VALUE_1"], "0")


    COUNTED = SAMPLE_TABLE.replace("\tdoor\n", "\tdoor,cases:2\n")

    def release_with(self, table_text: str, row: dict[str, object]) -> str:
        """The page of a release whose first automated row has these results."""
        table = self.base / "table.tsv"
        table.write_text(table_text, encoding="utf-8")
        first = {"requirement": "Auto req one", "result": "passed", "tests": ["foo::test_one", "foo::test_two"],
                 "test_build": []}
        second = {"requirement": "Auto req two", "result": "passed", "tests": ["bar::test_three"], "test_build": [],
                  "detail": "passed"}
        code = release.run_release(
            repo=self.repo,
            expected_commit=head(self.repo),
            table_path=table,
            auto_path=write_auto(self.base / "auto.json", rows=[first | row, second]),
            person_path=write_person(self.base / "person.toml", default_person_rows()),
            out_dir=self.out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        return (self.out / PAGE_NAME).read_text(encoding="utf-8")

    def test_page_shows_how_many_cases_were_kept_safe(self) -> None:
        self.assertIn("cases:2", self.COUNTED)
        page = self.release_with(self.COUNTED, {"detail": "kept safe: 2 of 2"})
        self.assertIn("\n1. kept safe: 2 of 2. `foo::test_one`, `foo::test_two`\n", page)
        self.assertIn("\n2. `bar::test_three`\n", page)

    def test_a_skip_cannot_hide_a_later_timeout_from_packaging(self) -> None:
        names = ["foo::test_one", "foo::test_two"]
        reasons = dict(zip(names, ["SKIPPED", "timeout (300s)"]))
        ok, msg, detail = release_run.run_items(names, set(), lambda name, tags: (False, reasons[name]))
        with self.assertRaises(release.ReleaseError) as ctx:
            self.release_with(SAMPLE_TABLE, {"result": release_run.result_word(ok, msg), "detail": detail})
        why = str(ctx.exception)
        self.assertIn("failed automated requirement", why)
        for name, reason in reasons.items():
            self.assertIn(f"{name}: {reason}", why)
        self.assertFalse(self.out.exists())

    def test_an_incomplete_count_stops_the_release(self) -> None:
        both = ["foo::test_one", "foo::test_two"]
        for table, row, reason in [
            (self.COUNTED, {"detail": "kept safe: 1 of 2"}, "not complete (kept safe: 1 of 2)"),
            (self.COUNTED, {"detail": "kept safe: 0 of 2"}, "not complete (kept safe: 0 of 2)"),
            (self.COUNTED, {"detail": "kept safe: 3 of 3"}, "not complete (kept safe: 3 of 3)"),
            (self.COUNTED, {"detail": "passed"}, "not complete (passed)"),
            (self.COUNTED, {}, "not complete (None)"),
            (self.COUNTED, {"detail": "kept safe: 2 of 2", "tests": both[:1]}, "omitted test(s) foo::test_two"),
            (self.COUNTED, {"detail": "kept safe: 2 of 2", "tests": [*both, both[0]]}, "has 3 tests, not 2"),
            (self.COUNTED, {"detail": "kept safe: 1 of 2 (foo::test_two: SKIPPED)", "result": "skipped"}, "skipped"),
            # Without the tag, nobody would notice that a test is gone.
            (SAMPLE_TABLE, {"detail": "kept safe: 2 of 2"}, "the table does not"),
            # A test is taken out of the row, and the number is still there.
            (self.COUNTED.replace(",foo::test_two", ""), {"detail": "kept safe: 1 of 1"}, "says 2 cases and names 1"),
            (self.COUNTED.replace("foo::test_two", "foo::test_one"), {}, "names a test twice"),
            (SAMPLE_TABLE.replace("foo::test_two", "foo::test_one"), {}, "names a test twice"),
        ]:
            with self.subTest(reason=reason, row=row), self.assertRaises(release.ReleaseError) as ctx:
                self.release_with(table, row)
            self.assertIn(reason, str(ctx.exception))
            self.assertFalse(self.out.exists())

    def test_page_names_each_test_with_a_test_build(self) -> None:
        page = self.release_with(SAMPLE_TABLE, {"test_build": ["foo::test_two"]})
        self.assertIn("\n1. 1 of 2 with a test build. `foo::test_one`, `foo::test_two` (test build)\n", page)
        self.assertIn("\n2. `bar::test_three`\n", page)
        self.assertIn("**Test build:**", page)
        table = self.COUNTED.replace("foo::test_two", "foo::test_two[ignored]")
        tests = ["foo::test_one", "foo::test_two[ignored]"]
        row = {"detail": "kept safe: 2 of 2", "tests": tests, "test_build": tests}
        shutil.rmtree(self.out)
        page = self.release_with(table, row)
        self.assertIn(
            "\n1. kept safe: 2 of 2. 2 of 2 with a test build. `foo::test_one` (test build), `foo::test_two` (test build)\n", page
        )
        shutil.rmtree(self.out)
        self.assertNotIn("test build", self.release_with(SAMPLE_TABLE, {}).lower())

    def test_page_says_at_the_top_that_some_tests_start_no_sandyard(self) -> None:
        for row in ({}, {"test_build": ["foo::test_two"]}):
            page = self.release_with(SAMPLE_TABLE, row)
            shutil.rmtree(self.out)
            results = page[page.index("## Verification results"):]
            before, _table = results.split("| Requirement |", 1)
            self.assertEqual(before.count("Some tests do not start `sandyard`."), 1)

    def test_results_that_do_not_say_which_tests_had_a_test_build_stop_the_release(self) -> None:
        with mock.patch.object(release, "render_page") as page:
            for value in (None, "foo::test_one", True, ["foo::other"], [["foo::test_one"]]):
                with self.subTest(value=value), self.assertRaises(release.ReleaseError) as ctx:
                    self.release_with(SAMPLE_TABLE, {"test_build": value})
                self.assertIn("does not say which tests had a test build", str(ctx.exception))
                self.assertIn("Auto req one", str(ctx.exception))
            # As an older run.py wrote them.
            older = [
                {"requirement": req, "result": "passed", "tests": tests, "detail": "passed", "seconds": 0.1}
                for req, tests in (("Auto req one", ["foo::test_one", "foo::test_two"]), ("Auto req two", ["bar::test_three"]))
            ]
            with self.assertRaises(release.ReleaseError) as ctx:
                release.run_release(
                    repo=self.repo,
                    expected_commit=head(self.repo),
                    table_path=self.table,
                    auto_path=write_auto(self.base / "older.json", rows=older),
                    person_path=write_person(self.base / "person.toml", default_person_rows()),
                    out_dir=self.out,
                    rehearsal=False,
                    os_release=self.ubuntu,
                )
            self.assertEqual(str(ctx.exception).count("does not say which tests had a test build"), 2)
        page.assert_not_called()
        self.assertFalse(self.out.exists())


class LaterCommitTests(unittest.TestCase):
    """Results count for a later commit as long as nothing has changed that they were made with."""

    def setUp(self) -> None:
        few_systems(self)
        few_sessions(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="test-later-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = make_fixture_repo(self.base)
        for name in ("foo", "bar"):
            (self.repo / "tests" / f"{name}.rs").write_text(f"fn {name}() {{}}\n", encoding="utf-8")
        commit_all(self.repo)
        self.first = head(self.repo)
        self.auto = write_auto(self.base / "auto.json")
        self.person = write_person(self.base / "person.toml", default_person_rows())
        self.ubuntu = write_os_release(self.base / "ubuntu-release")

    def change(self, name: str) -> None:
        path = self.repo / name
        path.write_text(path.read_text(encoding="utf-8") + "\n# another line\n", encoding="utf-8")
        commit_all(self.repo)

    def go(self, *autos: Path) -> Path:
        out = self.base / "out"
        shutil.rmtree(out, ignore_errors=True)
        with redirect_stdout(io.StringIO()):
            code = release.run_release(
                repo=self.repo, expected_commit=head(self.repo), table_path=self.repo / release.evidence.TABLE,
                auto_paths=list(autos), person_path=self.person, out_dir=out, rehearsal=False, os_release=self.ubuntu)
        self.assertEqual(code, release.EXIT_OK)
        return out

    def refused(self, says: str, *autos: Path) -> None:
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go(*autos)
        self.assertIn(says, str(stopped.exception))
        self.assertFalse((self.base / "out").exists())

    def repeated(self, name: str = "again.json", **change: object) -> Path:
        """What run.py --rows writes for the commit that is there now, with only the row of bar."""
        path = write_auto(self.base / name)
        found = json.loads(path.read_text(encoding="utf-8"))
        rows = [row for row in found["results"] if row["requirement"] == "Auto req two"]
        found |= {"results": rows, "some_rows": True, "time": "2026-12-15T06:00:00Z"} | change
        path.write_text(json.dumps(found), encoding="utf-8")
        return path

    def red(self, path: Path) -> Path:
        """The same results, only the row of bar has failed."""
        found = json.loads(path.read_text(encoding="utf-8"))
        for row in found["results"]:
            if row["requirement"] == "Auto req two":
                row.pop("runs", None)
                row |= {"result": "failed", "detail": "failed"}
        path.write_text(json.dumps(found), encoding="utf-8")
        return path

    def test_a_page_and_another_test_leave_every_result_valid(self) -> None:
        archive = (self.go(self.auto) / release.ARCHIVE_NAME).read_bytes()
        (self.repo / "docs").mkdir()
        (self.repo / "docs/new.md").write_text("# New\n", encoding="utf-8")
        (self.repo / "tests/new.rs").write_text("", encoding="utf-8")
        commit_all(self.repo)
        self.assertNotEqual(head(self.repo), self.first)
        self.assertEqual((self.go(self.auto) / release.ARCHIVE_NAME).read_bytes(), archive)

    def test_a_changed_test_needs_its_own_row_again_and_no_other(self) -> None:
        self.change("tests/bar.rs")
        self.refused("automated results (Ubuntu 24.04.2 LTS): 1 row(s) have to run again, because tests/bar.rs has "
                     "changed: Auto req two", self.auto)
        page = (self.go(self.auto, self.repeated()) / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("All 4 requirements passed.", page)
        # Changed once more: the repeated row is an old one too, and the row of foo still counts.
        again = self.repeated()
        self.change("tests/bar.rs")
        self.refused("1 row(s) have to run again, because tests/bar.rs has changed: Auto req two", self.auto, again)

    def test_repeated_rows_count_only_for_the_same_program_and_the_last_run_counts(self) -> None:
        self.change("tests/bar.rs")
        for label, change, says in (
            ("red", {"results": [{"requirement": "Auto req two", "result": "failed", "tests": ["bar::test_three"],
                                  "test_build": [], "detail": "failed", "seconds": 0.1}]}, "failed automated requirement"),
            ("other archive", {"archive_sha256": OTHER_SHA}, "are about another program than its whole table: archive_sha256"),
            ("other program", {"sandyard_sha256": OTHER_SHA}, "are about another program than its whole table: sandyard_sha256"),
            ("other source", {"source": "f" * 12}, "are about another program than its whole table: source"),
            ("older", {"time": "2026-12-13T06:00:00Z"}, "are not later than its whole table"),
            ("the same time", {"time": "2026-12-14T06:00:00Z"}, "are not later than its whole table"),
            ("no time", {"time": "yesterday"}, "that is no time like"),
            ("another row", {"results": [{"requirement": "New", "result": "passed", "tests": ["bar::x"]}]},
             "have one that its whole table does not have: New"),
            ("other system", {"os_version_id": "26.04"}, "need the results of the whole table of the same system"),
            ("no files", {"tests_tree": ""}, "do not name the files of their tests"),
            ("unknown files", {"tests_tree": "f" * 40}, "do not name the files of their tests"),
        ):
            with self.subTest(label):
                self.refused(says, self.auto, self.repeated(**change))
        self.refused("need the results of the whole table of the same system", self.repeated())
        self.go(self.auto, self.repeated())

    def test_no_row_can_name_the_files_of_its_tests_by_itself(self) -> None:
        # The whole table is from before the change of bar, and its row says that it is from after it.
        self.change("tests/bar.rs")
        found = json.loads(self.auto.read_text(encoding="utf-8"))
        found["results"][1]["tests_tree"] = head(self.repo, "HEAD^{tree}")
        self.auto.write_text(json.dumps(found), encoding="utf-8")
        self.refused("a single row names the files of its tests: Auto req two", self.auto)

    def test_a_repeated_row_goes_through_the_same_rule_as_the_whole_table(self) -> None:
        self.change("tests/bar.rs")
        again = self.repeated()
        self.change("tests/foo.rs")
        self.refused("1 row(s) have to run again, because tests/foo.rs has changed: Auto req one", self.auto, again)
        (self.repo / "tests/helper.txt").write_text("", encoding="utf-8")
        commit_all(self.repo)
        self.refused("2 row(s) have to run again, because tests/helper.txt has changed", self.auto, again)

    def test_a_red_row_that_is_repeated_alone_is_named_with_both_ends(self) -> None:
        red = self.red(self.auto)
        self.refused("failed automated requirement", red)
        page = (self.go(red, self.repeated()) / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("| 2 | Auto req two | passed, repeated after a failure |", page)
        self.assertIn("Ran again alone: Ubuntu 24.04.2 LTS: failed at `2026-12-14T06:00:00Z`, then passed at "
                      "`2026-12-15T06:00:00Z`", page)
        self.assertIn("| 1 | Auto req one | passed |", page)
        # A row that was skipped was not green either.
        skipped = self.base / "skipped.json"
        skipped.write_text(red.read_text(encoding="utf-8").replace('"result": "failed"', '"result": "skipped"'), encoding="utf-8")
        self.assertIn("skipped at `2026-12-14T06:00:00Z`, then passed at",
                      (self.go(skipped, self.repeated()) / PAGE_NAME).read_text(encoding="utf-8"))
        # Also when its test was repaired in between.
        self.change("tests/bar.rs")
        page = (self.go(red, self.repeated()) / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("then passed at `2026-12-15T06:00:00Z`", page)

    def test_a_green_row_that_ran_again_because_its_test_changed_is_nothing_to_name(self) -> None:
        self.change("tests/bar.rs")
        page = (self.go(self.auto, self.repeated()) / PAGE_NAME).read_text(encoding="utf-8")
        self.assertNotIn("Ran again alone", page)
        self.assertNotIn("repeated after", page)

    def test_a_second_repeat_without_a_change_is_refused(self) -> None:
        red = self.red(self.auto)
        second = self.red(self.repeated("second.json"))
        self.refused("failed automated requirement", red, second)
        third = self.repeated("third.json", time="2026-12-16T06:00:00Z")
        says = ("ran again more than once, and nothing had changed for it: Auto req two (failed at 2026-12-14T06:00:00Z, "
                "failed at 2026-12-15T06:00:00Z, and passed at 2026-12-16T06:00:00Z)")
        self.refused(says, red, second, third)
        # In any order, and a change that is not for this row gives no other try.
        self.refused(says, third, second, red)
        self.change("tests/foo.rs")
        third = self.repeated("third.json", time="2026-12-16T06:00:00Z")
        self.refused(says, red, second, third)
        # A change for it does, and the page names all three. After that the count begins anew, also for the way back.
        self.change("tests/bar.rs")
        changed = self.repeated("changed.json", time="2026-12-17T06:00:00Z")
        first_row = json.loads(changed.read_text(encoding="utf-8"))
        first_row["results"] = [row for row in json.loads(write_auto(self.base / "all.json").read_text(encoding="utf-8"))["results"]
                                if row["requirement"].startswith("Auto")]
        changed.write_text(json.dumps(first_row), encoding="utf-8")
        page = (self.go(red, second, changed) / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("failed at `2026-12-14T06:00:00Z`, then failed at `2026-12-15T06:00:00Z`, then passed at "
                      "`2026-12-17T06:00:00Z`", page)
        git(self.repo, "checkout", "-q", "HEAD~1", "--", "tests/bar.rs")
        commit_all(self.repo)
        back = self.repeated("back.json", time="2026-12-18T06:00:00Z")
        self.refused("ran again more than once, and nothing had changed for it: Auto req two", red, second, changed, back)

    def test_another_program_or_an_unknown_change_needs_everything_again(self) -> None:
        for name, says in (("LICENSE", "the program digest differs"),
                           ("packaging/install.sh", "the program digest differs"),
                           (release.SESSION_SCRIPT_PATH, "it is neither a page nor a test of its own"),
                           (release.evidence.TABLE, "the test files differ"), ("CHANGELOG.md", "")):
            with self.subTest(name):
                git(self.repo, "reset", "-q", "--hard", self.first)
                (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
                (self.repo / name).touch()
                self.change(name)
                if not says:
                    self.go(self.auto)
                    continue
                with self.assertRaises(release.ReleaseError) as stopped:
                    self.go(self.auto)
                if says == "the test files differ":
                    self.assertIn(says, str(stopped.exception))
                else:
                    self.assertRegex(str(stopped.exception), rf"(2 row\(s\) have to run again, because .*{says}|{says})")

    def test_a_changed_session_script_runs_again(self) -> None:
        script = self.repo / release.SESSION_SCRIPT_PATH
        script.write_text("", encoding="utf-8")
        commit_all(self.repo)
        tree = head(self.repo, "HEAD^{tree}")
        values = {field.name: "" for field in dataclasses.fields(release.SessionResults)}
        session = release.SessionResults(**values | {"kind": "server", "checks": (), "tests_tree": tree})
        self.change("tests/bar.rs")
        release.check_still_counts(self.repo, head(self.repo), [], [], [session])
        self.change(release.SESSION_SCRIPT_PATH)
        with self.assertRaisesRegex(release.ReleaseError, r"Debian session \(server\): the test files differ"):
            release.check_still_counts(self.repo, head(self.repo), [], [], [session])


class ReleaseRunCountTests(unittest.TestCase):
    def test_ci_recognizes_quoted_ubuntu_ids(self) -> None:
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        [check] = re.findall(r"(?m)^ +(system=.*/etc/os-release .*\n +ubuntu=\n.*then ubuntu=1; fi)$", ci)
        check = check.replace("/etc/os-release", '"$1"')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "os-release"
            for value, expected in [("ubuntu", "1"), ('"ubuntu"', "1"), ("'ubuntu'", "1"),
                                    ("debian", ""), ("ubuntu-extra", "")]:
                path.write_text(f"ID={value}\n", encoding="utf-8")
                script = f'set -euo pipefail\n{check}\nprintf "%s" "$ubuntu"'
                self.assertEqual(subprocess.check_output(["bash", "-c", script, "_", path], text=True), expected, value)
            path.unlink()  # Without an answer it is no other system, but an error.
            self.assertNotEqual(subprocess.run(["bash", "-c", script, "_", path], stderr=subprocess.DEVNULL).returncode, 0)

    def test_generated_text_tests_run_in_ci_and_in_the_release_table(self) -> None:
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        required = set(re.findall(r"(?m)^ +([\w:]+::generated_\w+)$", ci))
        registered = {item.removeprefix("lib::")
                      for _, tests, _ in release_run.load_table(release_run.TABLE)
                      for item in tests.split(",") if item.startswith("lib::") and "::generated_" in item}
        self.assertTrue(required)
        self.assertEqual(registered, required)

    ANSWERS = {
        "a::one": (True, "passed"),
        "a::two": (False, "SKIPPED"),
        "a::three": (True, "passed"),
        "a::four": (False, "timeout (300s)"),
    }

    def counted(self, items: list[str], tags: set[str]) -> tuple[tuple[bool, str, str], list[str]]:
        ran: list[str] = []

        def check(item: str, _tags: set[str]) -> tuple[bool, str]:
            ran.append(item)
            return self.ANSWERS[item]

        return release_run.run_items(items, tags, check), ran

    def test_cases_all_run_and_are_counted_with_the_reason_of_each_failure(self) -> None:
        items = list(self.ANSWERS)
        result, ran = self.counted(items, {"cases:4"})
        why = "kept safe: 2 of 4 (a::two: SKIPPED; a::four: timeout (300s))"
        self.assertEqual(result, (False, "timeout (300s)", why))
        self.assertEqual(ran, items)
        result, _ran = self.counted(["a::one", "a::three"], {"cases:2", "door"})
        self.assertEqual(result, (True, "passed", "kept safe: 2 of 2"))
        # Fewer tests than the row says are no complete count, although each one passed.
        result, _ran = self.counted(["a::one", "a::three"], {"cases:3"})
        self.assertEqual(result, (False, "passed", "kept safe: 2 of 3"))

    def test_other_rows_go_on_after_a_red_test_and_stay_red(self) -> None:
        items = list(self.ANSWERS)
        result, ran = self.counted(items, {"door"})
        self.assertEqual(result, (False, "timeout (300s)", "a::two: SKIPPED; a::four: timeout (300s)"))
        self.assertEqual(ran, items)
        result, _ran = self.counted(["a::four", "a::two"], {"door"})
        self.assertEqual(result, (False, "timeout (300s)", "a::four: timeout (300s); a::two: SKIPPED"))
        result, _ran = self.counted(["a::one", "a::two"], {"door"})
        self.assertEqual(result, (False, "SKIPPED", "SKIPPED"))
        result, _ran = self.counted(["a::one", "a::four", "a::three"], {"door"})
        self.assertEqual(result, (False, "timeout (300s)", "timeout (300s)"))

    def test_a_row_with_a_test_twice_or_a_wrong_number_is_an_error(self) -> None:
        errors = lambda tests, tags: release_run.table_errors([("Row", tests, tags)])
        self.assertEqual(errors("a::one,a::two", {"door", "cases:2"}), [])
        self.assertEqual(errors("a::one", {"cases:2"}), ["the row says 2 cases and names 1 tests: Row"])
        self.assertEqual(errors("a::one,a::one", {"door"}), ["test 'a::one' is named twice for: Row"])
        self.assertEqual(errors("needs a person: one, one", set()), [])
        self.assertEqual(release_run.table_errors(release_run.load_table(release_run.TABLE)), [])


class ReleaseRunSkipTests(unittest.TestCase):
    PASSED = "test result: ok. 1 passed; 0 failed; 0 ignored;"

    def test_program_skipped_word_does_not_fail_a_passing_run(self) -> None:
        out = f"the key x is skipped\n{self.PASSED}\n"
        self.assertEqual(release_run.judge_test_output(0, out), (True, "passed"))

    def test_capital_skipped_mark_fails_the_row(self) -> None:
        out = f"SKIPPED needs a disposable machine\n{self.PASSED}\n"
        self.assertEqual(release_run.judge_test_output(0, out), (False, "SKIPPED"))

    def test_failure_output_shows_head_and_tail_with_omitted_count(self) -> None:
        short = "\n".join(f"line {i}" for i in range(1, 21))
        self.assertEqual(release_run.format_failure_output(short), short)

        exact = "\n".join(f"line {i}" for i in range(1, 41))
        self.assertEqual(release_run.format_failure_output(exact), exact)

        one_over = "\n".join(f"line {i}" for i in range(1, 42))
        excerpt_one = release_run.format_failure_output(one_over).splitlines()
        self.assertEqual(len(excerpt_one), 41)
        self.assertEqual(excerpt_one[0], "line 1")
        self.assertEqual(excerpt_one[14], "line 15")
        self.assertEqual(excerpt_one[15], "... 1 line left out ...")
        self.assertEqual(excerpt_one[16], "line 17")
        self.assertEqual(excerpt_one[-1], "line 41")

        long_out = "\n\n".join(f"line {i}" for i in range(1, 61))
        excerpt = release_run.format_failure_output(long_out).splitlines()
        self.assertEqual(len(excerpt), 41)
        self.assertEqual(excerpt[:15], [f"line {i}" for i in range(1, 16)])
        self.assertEqual(excerpt[15], "... 20 lines left out ...")
        self.assertEqual(excerpt[16:], [f"line {i}" for i in range(36, 61)])

    def check_not_on_list(self, table: dict[str, str], expected: set[str]) -> None:
        self.assertEqual(set(table.keys()), expected)
        rows = release_run.load_table(release_run.TABLE)
        by_req = {req: tests_str for req, tests_str, _tags in rows}
        for req, reason in table.items():
            self.assertIn(req, by_req)
            self.assertFalse(by_req[req].startswith("needs a person:"))
            self.assertTrue(reason.strip())

    def test_not_on_arch_list_is_short_and_exact(self) -> None:
        self.check_not_on_list(release_run.NOT_ON_ARCH, {
            "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on",
            "Both kernel call lists match the kernel headers for x86-64, x32, i386, Arm64 and 32-bit Arm (open_tree_attr from Linux 6.15 headers on)",
        })

    def test_not_on_debian_list_is_short_and_exact(self) -> None:
        self.check_not_on_list(release_run.NOT_ON_DEBIAN, {
            "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on",
        })

    def test_only_a_plan_of_its_own_goes_without_the_installed_helper(self) -> None:
        both = {"nono_rule", "door", "outside"}
        for item in ("nono::one", "filter_http::two[ignored]", "live::in_a_live_yard_nono_three"):
            self.assertEqual(release_run.tags_of(item, both), {"nono_rule", "outside"})
        for item in ("run::one", "live::allow_two", "checkpoint::three"):
            self.assertEqual(release_run.tags_of(item, both), {"door", "outside"})
        self.assertEqual(release_run.tags_of("live::in_an_ordinary_yard_one", {"door"}), {"nono_rule"})
        for tags in (set(), {"door"}, {"nono_rule"}):
            self.assertEqual(release_run.tags_of("nono::one", tags), tags)
        self.assertEqual(both, {"nono_rule", "door", "outside"})

        # In the real table, each test that starts a whole yard gets the helper.
        for _req, tests_str, tags in release_run.load_table(release_run.TABLE):
            if "nono_rule" in tags:
                for item in tests_str.split(","):
                    whole = item.split("::")[0] not in ("nono", "filter_http", "calls") and "_yard_nono_" not in item
                    self.assertEqual("door" in release_run.tags_of(item, tags), whole, item)

    def test_start_refusals_and_cleanup_run_with_the_wall_helper(self) -> None:
        rows = release_run.load_table(release_run.TABLE)
        tests = {item.strip() for _req, names, tags in rows if "door" in tags for item in names.split(",")}
        for item in (
            "run_preview::one_password_names_stop_the_start_and_the_preview",
            "run_preview::one_password_names_in_earlier_approvals_are_checked_again",
            "run_preview::configuration_refusals_match_and_binding_waits",
            "run_preview::a_key_name_is_checked_before_the_key_is_read",
            "run_preview::the_smallest_cpu_limit_works_on_the_command_line_and_in_files",
            "result::ctrl_c_ends_the_command_and_leaves_no_folder",
            "result::ctrl_c_reports_an_unfinished_review_after_a_project_move",
            "result::a_killed_diff_leaves_work_for_result_and_a_second_review",
            "throwaway::a_run_that_only_took_a_delivered_commit_leaves_no_yard",
            "throwaway::a_copy_at_an_older_delivery_goes_only_without_work",
            "throwaway::the_next_command_names_a_yard_whose_launcher_is_gone",
        ):
            with self.subTest(item=item):
                self.assertIn(item, tests)

    def test_row_resolution_door_and_summary_on_each_system(self) -> None:
        rows = release_run.load_table(release_run.TABLE)
        self.assertEqual(len(rows), 178)

        # On Ubuntu 24.04 and 26.04 nothing changes: 172 automated, 6 needs a person, 0 not_on_system.
        ubuntu_counts = {"run": 0, "needs_person": 0, "not_on_system": 0}
        for req, tests_str, _tags in rows:
            kind, items, _note = release_run.resolve_row_for_system(req, tests_str, "ubuntu")
            ubuntu_counts[kind] += 1
            if kind == "run":
                expected_items = [t.strip() for t in tests_str.split(",") if t.strip()]
                self.assertEqual(items, expected_items)
        self.assertEqual(ubuntu_counts, {"run": 172, "needs_person": 6, "not_on_system": 0})
        self.assertEqual(
            release_run.format_summary(172, 0, 0, 6),
            "Summary: 172 passed, 0 failed, 6 needs a person",
        )
        installed_wall = Path("/home/example/.local/lib/sandyard/current/sandyard-wall")
        self.assertEqual(
            release_run.door_helper_for_system("ubuntu", installed_wall),
            Path("/usr/lib/sandyard/sandyard-wall"),
        )

        # On Arch, Omarchy and Debian, only the listed rows are not_on_system, the Ubuntu install
        # test gives way to the counterpart of the system, and SANDYARD_TEST_DOOR points beside
        # the installed binary.
        for os_id, counterpart, expected_counts in (
            ("arch", release_run.ARCH_TEST_COUNTERPARTS, {"run": 170, "needs_person": 6, "not_on_system": 2}),
            ("omarchy", release_run.ARCH_TEST_COUNTERPARTS, {"run": 170, "needs_person": 6, "not_on_system": 2}),
            ("debian", release_run.DEBIAN_TEST_COUNTERPARTS, {"run": 171, "needs_person": 6, "not_on_system": 1}),
        ):
            not_here = release_run.not_on_system(os_id)
            counts = {"run": 0, "needs_person": 0, "not_on_system": 0}
            seen_counterpart = 0
            for req, tests_str, _tags in rows:
                kind, items, note = release_run.resolve_row_for_system(req, tests_str, os_id)
                counts[kind] += 1
                if kind == "not_on_system":
                    self.assertIn(req, not_here)
                    self.assertEqual(note, not_here[req])
                    self.assertEqual(items, [])
                if kind == "run":
                    self.assertNotIn("install::a_fresh_user_installs_runs_a_yard_and_removes", items)
                    if counterpart["install::a_fresh_user_installs_runs_a_yard_and_removes"] in items:
                        seen_counterpart += 1
            self.assertEqual(counts, expected_counts)
            self.assertEqual(seen_counterpart, 2)
            self.assertEqual(
                release_run.door_helper_for_system(os_id, installed_wall),
                installed_wall,
            )
        self.assertEqual(
            release_run.format_summary(166, 0, 2, 6),
            "Summary: 166 passed, 0 failed, 2 not on this system, 6 needs a person",
        )
        self.assertEqual(
            release_run.format_summary(167, 0, 1, 6),
            "Summary: 167 passed, 0 failed, 1 not on this system, 6 needs a person",
        )


@dataclasses.dataclass
class Part:
    """A function or a constant of a test file: what it starts, and what else it names."""

    programs: set[str]
    calls: set[tuple[str, str, str]]
    words: set[str]


class RowPrograms:
    """The programs that the test of a row starts, read from the source files under tests/.

    It follows the functions that a test calls, also those of the helpers, and the constants that they
    name. A method counts only for a type that this code names. A program is a full path in one of
    them, the word of Command::new, or the first word after sudo. Not seen: a bare name inside the text
    of a script, a name that is put together, and what a program of ours or a script in a file of its
    own starts. The tests of the library (lib::) have no file here and are not read."""

    PATH = re.compile(r"(?<![\w.$}/*-])/(?:usr/)?(?:local/)?s?bin/([A-Za-z][\w.+-]*)")
    WORD = re.compile(r'Command::new\(\s*"([\w.+-]+)"')
    SUDO = re.compile(r'Command::new\(\s*"(?:/usr/bin/)?sudo"\s*\)((?:\s*\.args?\((?:[^()]|\([^()]*\))*\))+)')
    CALL = re.compile(r"(?:\b(\w+)::|(\.)|\b)(\w+)(?:::<[^;{}()]*>)?\(")
    FUNCTION = re.compile(r'(?m)^( *)(?:pub(?:\([^)]*\))? )?(?:const |async |unsafe |extern "C" )*fn (\w+)')
    CONSTANT = re.compile(r"(?ms)^ *(?:pub(?:\([^)]*\))? )?(?:const|static) ([A-Z][A-Z0-9_]*): .*?;$")
    IMPL = re.compile(r"(?m)^( *)(?:unsafe )?impl\b(?:<[^{]*?>)? ?(?:[^{;]*? for )?(?:\w+::)*(\w+)[^{;]*\{$")

    def __init__(self, files: dict[str, str]) -> None:
        self.files = {name: self.parts(text) for name, text in files.items()}
        self.helpers: dict[str, list[tuple[str, str, Part]]] = {}
        for name, parts in self.files.items():
            if name.count("/") > 1:
                for called, places in parts.items():
                    self.helpers.setdefault(called, []).extend(places)

    def parts(self, text: str) -> dict[str, list[tuple[str, str, Part]]]:
        """By its name: its type ("" without one, "const" for a constant), its name and what it holds."""
        text = re.sub(r"(?m)^\s*//.*\n", "", text)
        blocks = [(m.start(), text.find("\n" + m[1] + "}", m.end()), m[2]) for m in self.IMPL.finditer(text)]
        found: dict[str, list[tuple[str, str, Part]]] = {}
        for m in self.FUNCTION.finditer(text):
            line_end = text.find("\n", m.end())
            one_line = text[m.start():line_end].endswith("}")
            end = line_end if one_line else text.find("\n" + m[1] + "}", m.end())
            of = [name for start, stop, name in blocks if start < m.start() < stop]
            part = self.part(text[m.start():end if end > 0 else len(text)])
            found.setdefault(m[2], []).append((of[-1] if of else "", m[2], part))
        for m in self.CONSTANT.finditer(text):
            found.setdefault(m[1], []).append(("const", m[1], self.part(m[0])))
        return found

    def part(self, body: str) -> Part:
        programs = {*self.PATH.findall(body), *self.WORD.findall(body)}
        for m in self.SUDO.finditer(body):
            words = re.sub(r'"-[ug]",\s*"[^"]*"', "", m[1])
            first = next((word for word in re.findall(r'"([^"]*)"', words) if not word.startswith("-")), "")
            if re.fullmatch(r"[\w.+-]+", first):
                programs.add(first)
        return Part(programs, set(self.CALL.findall(body)), set(re.findall(r"\b[A-Z]\w+\b", body)))

    def of(self, item: str) -> set[str]:
        crate, name = item.split("::", 1)
        own = self.files.get(f"tests/{crate}.rs") or self.files.get(f"tests/{crate}/main.rs", {})
        todo = [place for place in own.get(name.rsplit("::", 1)[-1], []) if place[0] == ""]
        if not todo:
            raise AssertionError(f"no test {item}")
        seen: list[tuple[str, str, Part]] = []
        types: set[str] = {""}
        methods: set[str] = {"drop"}
        programs: set[str] = set()

        def named(called: str) -> list[tuple[str, str, Part]]:
            return own.get(called, []) + self.helpers.get(called, [])

        while todo:
            place = todo.pop()
            if any(place is old for old in seen):
                continue
            seen.append(place)
            of, _name, part = place
            programs |= part.programs
            new_types = (part.words | {of}) - types
            types |= new_types
            new_methods = {called for _before, dot, called in part.calls if dot} - methods
            methods |= new_methods
            todo += [other for called in new_methods for other in named(called) if other[0] in types - {""}]
            todo += [other for called in methods for other in named(called) if other[0] in new_types]
            todo += [other for word in part.words for other in named(word) if other[0] == "const"]
            for before, dot, called in part.calls:
                if not dot:
                    kind = of if before == "Self" else before if before[:1].isupper() else ""
                    places = [other for other in own.get(called, []) if other[0] == kind]
                    todo += places or [other for other in self.helpers.get(called, []) if other[0] == kind]
        return programs


class RowProgramTests(unittest.TestCase):
    """The table of run.py names every program that a row's test starts and a fresh system may lack."""

    # Every Ubuntu, Debian and Arch has these from the start, by package. A new name goes here only if
    # that is true for it. Otherwise it goes into NEEDED_PROGRAMS.
    BASE = {
        "bash and dash": "bash sh",
        "coreutils": "cat chown cp dd df echo env id install ln ls mkdir mkfifo mknod mv printf rm rmdir "
                     "sha1sum sha256sum sleep sync tee test timeout touch true truncate uname unlink",
        "e2fsprogs": "mkfs.ext4",
        "grep, gzip and tar": "grep gzip tar",
        "iproute2": "ip",
        "libc": "getconf getent",
        "passwd or shadow": "useradd userdel",
        "procps": "kill pgrep",
        "systemd": "busctl loginctl systemctl systemd-creds systemd-run",
        "util-linux": "fallocate fsfreeze mount nsenter script setpriv umount unshare",
        "missing on purpose": "no-such-program",
    }
    SYSTEMS = ("ubuntu", "debian", "arch", "omarchy")

    @classmethod
    def setUpClass(cls) -> None:
        files = {str(path.relative_to(ROOT)): path.read_text(encoding="utf-8")
                 for path in (ROOT / "tests").rglob("*.rs")}
        cls.programs = RowPrograms(files)
        cls.rows = release_run.load_table(release_run.TABLE)
        cls.started: dict[str, set[str]] = {}

    def not_named(self) -> set[tuple[str, str]]:
        """Each program that is neither in the table of run.py for this test nor in BASE."""
        base = set(" ".join(self.BASE.values()).split())
        found = set()
        for os_id in self.SYSTEMS:
            here = {"arch", "omarchy"} if release_run.is_arch_system(os_id) else {os_id}
            # The table says itself that these are only for another system.
            elsewhere = {need.name for need in release_run.NEEDED_PROGRAMS
                         if need.systems and here.isdisjoint(need.systems)}
            for req, tests, tags in self.rows:
                _kind, items, _note = release_run.resolve_row_for_system(req, tests, os_id)
                for item in (item.removesuffix("[ignored]") for item in items):
                    if "::" not in item or item.startswith("lib::"):
                        continue
                    if item not in self.started:
                        self.started[item] = self.programs.of(item)
                    left = self.started[item] - base - elsewhere
                    if left:
                        asked = release_run.programs_needed_on([(req, item, tags)], os_id)
                        found |= {(name, item) for name in left - {need.name for need in asked}}
        return found

    def test_every_program_that_a_row_starts_is_in_the_table_or_on_every_system(self) -> None:
        self.assertEqual(self.not_named(), set())

    def test_a_program_that_leaves_the_table_is_missed(self) -> None:
        # The names from the real files, so this also says that they are still found there.
        table = release_run.NEEDED_PROGRAMS
        special = {need.name for need in table if need.how not in ("ensurepip", "header") and need.name != "cargo"}
        self.assertLessEqual({"strace", "mkntfs", "lowntfs-3g", "tcpdump", "cc", "npm", "aa-exec"}, special)
        for name in special:
            rest = tuple(need for need in table if need.name != name)
            with self.subTest(name), mock.patch.object(release_run, "NEEDED_PROGRAMS", rest):
                self.assertEqual({program for program, _item in self.not_named()}, {name})
        # Two tests need cc, each with an entry of its own.
        for gone in [need for need in table if need.name == "cc"]:
            rest = tuple(need for need in table if need is not gone)
            with self.subTest(gone.tests), mock.patch.object(release_run, "NEEDED_PROGRAMS", rest):
                self.assertEqual(self.not_named(), {("cc", gone.tests[0])})

    def test_each_way_to_start_a_program_is_seen_and_no_other_word(self) -> None:
        helper = '''
pub const TOOL: &str = "/usr/bin/by-constant";
pub fn unused() { Command::new("/usr/bin/of-nobody"); }
pub struct Lab;
impl Lab {
    pub fn new() -> Self {
        Command::new("by-type");
        Lab
    }
    pub fn go(&self) {
        Command::new(TOOL);
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        Command::new("sudo").args(["-n", "-u", "somebody", "by-drop", "-x"]);
    }
}
pub struct Other;
impl Other {
    pub fn go(&self) {
        Command::new("of-another-type");
    }
}
'''
        test = '''
#[test]
fn one() {
    // Command::new("in-a-comment")
    let script = "exec /usr/sbin/by-path --yes; echo /opt/x/bin/no-program";
    step(Lab::new());
}
fn step(lab: Lab) {
    lab.go();
    Command::new("/bin/sh");
}
#[test]
fn two() {
    Command::new("of-the-other-test");
}
'''
        programs = RowPrograms({"tests/helpers/lab.rs": helper, "tests/one.rs": test})
        self.assertEqual(programs.of("one::one"),
                         {"by-constant", "by-type", "by-drop", "by-path", "sudo", "sh"})
        self.assertEqual(programs.of("one::two"), {"of-the-other-test"})
        with self.assertRaises(AssertionError):
            programs.of("one::three")


class ReleaseRunPackageTests(unittest.TestCase):
    """run.py stops before it builds when a needed program is missing."""

    HEAD = "requirement\ttests\tenv\n"
    NTFS_ROW = f"A copy is no project\tfoo::test_one,{release_run.NTFS_TEST}\tdoor\n"
    OTHER_ROW = "Another row\tfoo::test_one\tdoor\n"
    PREVIEW_ROW = "A preview keeps values private\trun_preview::empty_storage_and_malformed_arguments\tdoor\n"

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="test-release-packages-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.absent: set[str] = set()

    def present(self, program: object) -> bool:
        name = program if isinstance(program, str) else program.name
        return name not in self.absent

    def start(self, rows: str, os_id: str = "debian", *, listing: bool = False) -> tuple[int, str, bool, bool]:
        """Exit code, message, whether it installed, and whether it built."""
        table = self.base / "requirements.tsv"
        table.write_text(self.HEAD + rows, encoding="utf-8")
        out = self.base / "target/results.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text("earlier", encoding="utf-8")
        (self.base / "debug").mkdir(exist_ok=True)
        for name in ("sandyard", "sandyard-wall"):
            (self.base / "debug" / name).write_bytes(b"built")
        built = {"called": False}

        def build(arch: str | None = None, source: Path | None = None, own: Path | None = None) -> tuple[dict[str, Path], Path]:
            built["called"] = True
            return {}, self.base / "debug"

        argv = ["run.py", "--table", str(table), "--out", str(out)]
        if listing:
            argv.append("--list")
        said = io.StringIO()
        with contextlib.ExitStack() as stack:
            enter = stack.enter_context
            enter(mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}))
            enter(mock.patch.object(sys, "argv", argv))
            for name, value in (
                ("ROOT", self.base),
                ("tests_tree", lambda **_words: ""),  # there is no repository
                ("_install_signal_handlers", lambda: None),
                ("build_tests", build),
                ("check_list", lambda _rows, _bins: 0),
                ("run", lambda cmd, **_options: subprocess.CompletedProcess(cmd, 0, "")),
                ("detect_system", lambda: ("System", os_id, "13", "6.12", "x86_64")),
                ("check_installed", lambda *_args, **_kwargs: 0),
                ("program_is_there", self.present),
            ):
                enter(mock.patch.object(release_run, name, value))
            enter(mock.patch.object(release_run, "build_archive", lambda own, arch=None, source=None: self.base / "archive"))
            enter(mock.patch.object(release_run, "archive_sums", return_value={
                "archive": "a", "sandyard": SANDYARD_SHA, "sandyard-wall": WALL_SHA}))
            installed = [self.base / name for name in ("installed", "installed-wall", "nono", "pixi")]
            for path, content in zip(installed, (PRETEND_SANDYARD, PRETEND_WALL, b"", b"")):
                path.write_bytes(content)
            install = enter(mock.patch.object(release_run, "install_from_archive", return_value=tuple(installed)))
            enter(mock.patch.object(release_run, "Starts"))
            enter(contextlib.redirect_stderr(said))
            code = release_run.main()
        self.assertEqual(out.exists(), not install.called)
        return code, said.getvalue(), install.called, built["called"]

    def test_a_missing_ntfs_program_stops_before_the_installation_and_names_the_package(self) -> None:
        for os_id in ("ubuntu", "debian", "arch", "omarchy"):
            for absent in ({"mkntfs", "lowntfs-3g"}, {"mkntfs"}, {"lowntfs-3g"}):
                with self.subTest(os_id=os_id, absent=absent):
                    self.absent = set(absent)
                    code, said, installed, built = self.start(self.OTHER_ROW + self.NTFS_ROW, os_id)
                    self.assertEqual((code, installed, built), (2, False, False), said)
                    if os_id in ("arch", "omarchy"):
                        if "mkntfs" in absent:
                            self.assertIn("ntfsprogs", said)
                        if "lowntfs-3g" in absent:
                            self.assertIn("ntfs-3g", said)
                    else:
                        self.assertIn("ntfs-3g", said)
                    for name in ("mkntfs", "lowntfs-3g"):
                        self.assertEqual(name in said, name in absent, said)

    def test_the_run_goes_on_with_the_programs_or_without_a_row_that_needs_them(self) -> None:
        self.absent = {"mkntfs", "lowntfs-3g"}
        self.assertEqual(self.start(self.OTHER_ROW), (0, "", True, True))
        person = f"A person looks\tneeds a person: {release_run.NTFS_TEST}\t\n"
        self.assertEqual(self.start(person), (0, "", True, True))
        self.absent = set()
        self.assertEqual(self.start(self.NTFS_ROW), (0, "", True, True))

    def test_the_real_table_needs_ntfs_on_every_system(self) -> None:
        rows = release_run.load_table(release_run.TABLE)
        self.absent = {"mkntfs", "lowntfs-3g"}
        with mock.patch.object(release_run, "program_is_there", self.present):
            for os_id in ("ubuntu", "debian", "arch", "omarchy"):
                missing = [program.name for program in release_run.missing_needed_programs(rows, os_id)]
                self.assertEqual(missing, ["mkntfs", "lowntfs-3g"])

    def test_every_missing_program_is_named_in_one_message_before_the_build(self) -> None:
        self.absent = {"strace", "mkntfs", "lowntfs-3g"}
        code, said, installed, built = self.start(self.PREVIEW_ROW + self.NTFS_ROW)
        self.assertEqual((code, installed, built), (2, False, False), said)
        for name in ("strace", "mkntfs", "lowntfs-3g"):
            self.assertIn(name, said)

    def asked(self, item: str, os_id: str = "ubuntu") -> set[str]:
        rows = [("one", item, set())]
        return {entry.name for entry in release_run.programs_needed_on(rows, os_id)}

    def test_a_row_file_that_uses_strace_or_mkntfs_is_named_in_the_program_table(self) -> None:
        rows = release_run.load_table(release_run.TABLE)
        preview = [item.strip() for _req, tests, _tags in rows
                   for item in tests.split(",") if item.strip().startswith("run_preview::")]
        self.assertTrue(preview)
        landed = "land::what_has_landed_is_on_the_disk_before_the_yard_says_so"
        self.assertTrue(any(landed in tests for _req, tests, _tags in rows))
        for item in [*preview, landed]:
            self.assertIn("strace", self.asked(item), item)
        self.assertIn("mkntfs", self.asked(release_run.NTFS_TEST))
        self.assertNotIn("strace", self.asked("foo::test_one"))
        self.assertNotIn("mkntfs", self.asked("yards::a_second_mount_of_a_copy_is_no_project"))

    def test_a_program_a_row_does_not_need_on_this_system_is_not_asked_for(self) -> None:
        rows = release_run.load_table(release_run.TABLE)
        asked = {os_id: [entry.name for entry in release_run.programs_needed_on(rows, os_id)]
                 for os_id in ("ubuntu", "debian", "arch", "omarchy")}
        self.assertIn("apparmor_parser", asked["ubuntu"])
        for os_id in ("debian", "arch", "omarchy"):
            self.assertNotIn("apparmor_parser", asked[os_id])
            self.assertNotIn("aa-exec", asked[os_id])
        traced = "prove::a_user_sees_what_holds_today_and_nothing_of_theirs_changes"
        named = "prove::with_a_named_server_four_more_are_tried_and_only_it_is_reached"
        landed = "land::what_has_landed_is_on_the_disk_before_the_yard_says_so"
        full = "prove_ten::as_long_as_for_a_user[ignored]"
        short = "prove_ten::a_user_sees_ten_yards_and_the_greedy_one_stopped_for_the_others"
        self.assertFalse(release_run.uses_debug_build(full))
        self.assertTrue(release_run.uses_debug_build(short))
        race = "budget::a_slice_that_ends_while_a_start_looks_at_it_leaves_no_settings"
        killed = "siblings::a_kill_leaves_the_old_note_or_the_new_one"
        landing = "siblings::a_killed_landing_forgets_nothing"
        number = "ls::f204_ls_gives_a_number_only_when_everything_proves_it"
        for item in (traced, named, landed, full, short, race, killed, landing, number):
            self.assertIn("strace", self.asked(item))
        self.assertNotIn("strace", self.asked("prove::a_yard_that_still_works_is_ended"))
        strace_free = [row for row in rows if "run_preview::" not in row[1]
                       and not any(item in row[1] for item in (traced, named, landed, full, short, race, killed, landing, number))]
        self.assertEqual(len(rows) - len(strace_free), len([row for row in rows if "run_preview::" in row[1]]) + 9)
        self.assertNotIn("strace", [entry.name for entry in release_run.programs_needed_on(strace_free, "ubuntu")])
        small = [("A second mount", "yards::a_second_mount_of_a_copy_is_no_project", {"door"})]
        asked_small = [entry.name for entry in release_run.programs_needed_on(small, "ubuntu")]
        self.assertNotIn("mkntfs", asked_small)
        self.assertNotIn("lowntfs-3g", asked_small)
        self.assertIn("apparmor_parser", asked_small)
        person = [("A person looks", f"needs a person: {release_run.NTFS_TEST}", set())]
        asked_person = [entry.name for entry in release_run.programs_needed_on(person, "debian")]
        self.assertEqual(asked_person.count("git"), 1)

    def test_list_names_missing_build_tools_before_building(self) -> None:
        self.absent = {"cargo", "rustc"}
        code, said, installed, built = self.start(self.OTHER_ROW, listing=True)
        self.assertEqual((code, installed, built), (2, False, False))
        for tool in self.absent:
            self.assertIn(tool, said)

    def test_build_failure_shows_the_compiler_diagnostic(self) -> None:
        diagnostic = "linker named cc was not found"
        message = json.dumps({"reason": "compiler-message", "message": {"rendered": diagnostic}})
        with mock.patch.object(release_run, "run", side_effect=subprocess.CalledProcessError(
                101, ["cargo", "test"], output=message + "\n")), contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(subprocess.CalledProcessError):
                release_run.build_tests("x86_64")
        self.assertIn(diagnostic, err.getvalue())

    def test_list_asks_for_no_runtime_program(self) -> None:
        self.absent = {"sudo", "openssl", "curl", "git", "strace", "mkntfs", "lowntfs-3g",
                       "tcpdump", "python3-venv", "cc", "armhf-headers", "apparmor_parser", "aa-exec", "bwrap", "npm"}
        code, said, installed, built = self.start(self.NTFS_ROW, listing=True)
        self.assertEqual((code, said, installed, built), (0, "", False, True))

    def test_a_small_table_without_the_ntfs_test_does_not_ask_for_mkntfs(self) -> None:
        self.absent = {"mkntfs", "lowntfs-3g"}
        row = "A second mount\tyards::a_second_mount_of_a_copy_is_no_project\tdoor\n"
        self.assertEqual(self.start(row), (0, "", True, True))

    def test_program_is_there_looks_in_a_temporary_folder(self) -> None:
        folder = self.base / "bin"
        folder.mkdir()
        there = folder / "tool"
        there.write_text("#!/bin/sh\n", encoding="utf-8")
        there.chmod(0o755)
        missing = folder / "gone"
        named = folder / "named"
        named.mkdir()
        dull = folder / "dull"
        dull.write_text("#!/bin/sh\n", encoding="utf-8")
        dull.chmod(0o644)
        def program(how: str, path: Path) -> release_run.Need:
            return release_run.Need("tool", "tool", "tool", places=(str(path),), how=how)

        self.assertTrue(release_run.program_is_there(program("file", there)))
        self.assertFalse(release_run.program_is_there(program("file", missing)))
        self.assertFalse(release_run.program_is_there(program("file", named)))
        self.assertFalse(release_run.program_is_there(program("file", dull)))
        self.assertTrue(release_run.program_is_there(program("header", dull)))
        self.assertFalse(release_run.program_is_there(program("header", missing)))
        self.assertFalse(release_run.program_is_there(program("header", named)))
        self.assertIn("armhf-headers", self.asked("calls::headers_and_filters_match_kernel_tables"))
        self.assertIn("armhf-headers", self.asked("calls::planted_arm_fault_turns_keys_and_sockets_red"))
        self.assertIn("armhf-headers", self.asked("calls::headers_and_filters_match_kernel_tables", "debian"))
        self.assertNotIn("armhf-headers", self.asked("calls::headers_and_filters_match_kernel_tables", "arch"))
        self.assertNotIn("armhf-headers", self.asked("calls::headers_and_filters_match_kernel_tables", "omarchy"))
        with mock.patch.dict(os.environ, {"PATH": str(folder)}):
            self.assertTrue(release_run.program_is_there(program("path", there)))
        empty = self.base / "empty-bin"
        empty.mkdir()
        with mock.patch.dict(os.environ, {"PATH": str(empty)}):
            self.assertFalse(release_run.program_is_there(program("path", missing)))
            dull_dir = self.base / "dull-bin"
            dull_dir.mkdir()
            only_dull = dull_dir / "tool"
            only_dull.write_text("#!/bin/sh\n", encoding="utf-8")
            only_dull.chmod(0o644)
            with mock.patch.dict(os.environ, {"PATH": str(dull_dir)}):
                self.assertFalse(release_run.program_is_there(program("path", only_dull)))
            folder_dir = self.base / "folder-bin"
            folder_dir.mkdir()
            (folder_dir / "tool").mkdir()
            with mock.patch.dict(os.environ, {"PATH": str(folder_dir)}):
                self.assertFalse(release_run.program_is_there(program("path", folder_dir / "tool")))
        ensurepip = release_run.Need("python3-venv", "python3-venv", "python", how="ensurepip")
        try:
            wanted = subprocess.run(["/usr/bin/python3", "-c", "import ensurepip"], check=False,
                                    capture_output=True, timeout=10).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            wanted = False
        self.assertEqual(release_run.program_is_there(ensurepip), wanted)

    def test_real_table_armhf_headers_and_list_across_systems(self) -> None:
        rows = release_run.load_table(release_run.TABLE)
        body = "\n".join(
            f"{req}\t{tests}\t{','.join(sorted(tags))}" for req, tests, tags in rows
        ) + "\n"
        for os_id in ("arch", "omarchy", "ubuntu", "debian"):
            needed = release_run.programs_needed_on(rows, os_id)
            names = {entry.name for entry in needed}
            if release_run.is_arch_system(os_id):
                self.assertNotIn("armhf-headers", names, os_id)
                for entry in needed:
                    self.assertTrue(entry.arch.strip(), f"missing Arch package name for {entry.name}")
            else:
                self.assertIn("armhf-headers", names, os_id)
                for entry in needed:
                    self.assertTrue(entry.debian.strip(), f"missing Debian/Ubuntu package name for {entry.name}")

            self.absent = {"armhf-headers"}
            # run.py --list succeeds on every system even without armhf-headers.
            self.assertEqual(self.start(body, os_id, listing=True), (0, "", False, True), os_id)
            # Without --list, Arch and Omarchy proceed (row is not on this system), while Ubuntu
            # and Debian stop with code 2 naming linux-libc-dev-armhf-cross before building.
            code, said, installed, built = self.start(body, os_id, listing=False)
            if release_run.is_arch_system(os_id):
                self.assertEqual((code, said, installed, built), (0, "", True, True), os_id)
            else:
                self.assertEqual((code, installed, built), (2, False, False), (os_id, said))
                self.assertIn("armhf-headers", said)
                self.assertIn("linux-libc-dev-armhf-cross", said)


class OutsideNetTests(unittest.TestCase):
    """The test network of run.py, with programs in the place of sudo and ip that change only a folder."""

    SUDO = """#!/bin/sh
[ "$1" != -- ] || shift
n=$#
for word; do
    case $word in /etc/hosts*) word="$FAKE/${word#/etc/}" ;; esac
    set -- "$@" "$word"
done
shift "$n"
# A copy that ends in the middle: half of the file is there, and cp fails.
half() { head -c 10 "$2" >"$3"; exit 1; }
[ "$1 $2" != "cp target/release-hosts.before" ] || [ ! -e "$FAKE/restore-fails" ] || half "$@"
[ "$1 $2" != "cp $FAKE/hosts" ] || [ ! -e "$FAKE/backup-fails" ] || half "$@"
exec "$@"
"""
    IP = """#!/bin/sh
case "$*" in
"netns list") ls "$FAKE/netns" ;;
"netns add "*) mkdir "$FAKE/netns/$3" ;;
"netns del "*) [ ! -e "$FAKE/del-fails" ] && rmdir "$FAKE/netns/$3" ;;
"netns pids "*) [ -d "$FAKE/netns/$3" ] ;;
"netns exec "*) shift 3; exec "$@" ;;
"link add v0 "*) mkdir "$FAKE/v0" ;;
"link del v0") [ ! -e "$FAKE/del-fails" ] && rmdir "$FAKE/v0" ;;
"-o link show") echo "1: lo: <LOOPBACK,UP>"; [ ! -d "$FAKE/v0" ] || echo "2: v0@if3: <UP>" ;;
esac
"""
    HOSTS = b"127.0.0.1 localhost\n"

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="test-outside-net-")
        self.addCleanup(tmp.cleanup)
        self.fake = Path(tmp.name)
        self.root = self.fake / "root"
        (self.root / "target").mkdir(parents=True)
        (self.fake / "netns").mkdir()
        (self.fake / "hosts").write_bytes(self.HOSTS)
        programs = self.fake / "bin"
        programs.mkdir()
        # The server cannot start, and the readiness wait ends at once: ready or not.
        for name, text in [("sudo", self.SUDO), ("ip", self.IP), ("openssl", "#!/bin/sh\n"),
                           ("python3", "#!/bin/sh\nexit 1\n"),
                           ("timeout", '#!/bin/sh\n[ -e "$FAKE/ready" ] || exit 124\n')]:
            (programs / name).write_text(text, encoding="utf-8")
            (programs / name).chmod(0o755)
        environ = mock.patch.dict(os.environ, FAKE=str(self.fake), PATH=f"{programs}:{os.environ['PATH']}")
        environ.start()
        self.addCleanup(environ.stop)
        root = mock.patch.object(release_run, "ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        self.backup = self.root / "target/release-hosts.before"
        lock = mock.patch.object(release_run, "NET_LOCK", self.root / "net.lock")
        lock.start()
        self.addCleanup(lock.stop)

    def left(self) -> tuple[bytes, list[str], bool, bool]:
        return ((self.fake / "hosts").read_bytes(), sorted(p.name for p in (self.fake / "netns").iterdir()),
                (self.fake / "v0").exists(), self.backup.exists())

    def test_a_failed_start_leaves_nothing_and_a_retry_starts_from_the_same(self) -> None:
        for attempt in (1, 2):
            with self.subTest(attempt=attempt), redirect_stderr(io.StringIO()):
                with self.assertRaises(subprocess.CalledProcessError) as ctx:
                    release_run.start_outside_net()
                self.assertEqual(ctx.exception.returncode, 124)
                self.assertEqual(self.left(), (self.HOSTS, [], False, False))
        # Control: the same start goes when the server answers, and the stop gives the hosts file back.
        (self.fake / "ready").touch()
        release_run.start_outside_net()
        changed = (self.fake / "hosts").read_bytes()
        self.assertIn(b" shop.example ", changed)
        self.assertEqual(self.left(), (changed, ["outside"], True, True))
        release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))

    def test_a_lone_recovery_note_does_not_require_a_missing_backup(self) -> None:
        (self.fake / "ready").touch()
        release_run.start_outside_net()
        # The stop shell finished, but its parent did not get to clear the note.
        with mock.patch.object(release_run, "net_note"):
            release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))
        with self.assertRaisesRegex(RuntimeError, "If that copy still exists, put /etc/hosts back from it[.] "
                                                  "Otherwise check /etc/hosts"):
            release_run.start_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))

    def test_the_copy_of_the_hosts_file_stays_until_it_is_back(self) -> None:
        (self.fake / "ready").touch()
        release_run.start_outside_net()
        changed = (self.fake / "hosts").read_bytes()
        (self.fake / "restore-fails").touch()
        with self.assertRaisesRegex(RuntimeError, "^/etc/hosts could not be put back from target/release-hosts.before[.]"):
            release_run.stop_outside_net()
        self.assertEqual(self.left(), (changed, [], False, True))
        self.assertEqual(self.backup.read_bytes(), self.HOSTS)
        # The next run changes nothing, and says what is left.
        with self.assertRaisesRegex(RuntimeError, "^The test network of an earlier run was not taken away whole: "
                                                  ".* the copy of /etc/hosts is .*/target/release-hosts.before[.]"):
            release_run.start_outside_net()
        self.assertEqual(self.left(), (changed, [], False, True))
        self.assertEqual(self.backup.read_bytes(), self.HOSTS)
        (self.fake / "restore-fails").unlink()
        release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))

    def test_a_copy_that_ends_in_the_middle_is_never_put_back(self) -> None:
        (self.fake / "ready").touch()
        (self.fake / "backup-fails").touch()
        with self.assertRaises(subprocess.CalledProcessError) as ctx, redirect_stderr(io.StringIO()):
            release_run.start_outside_net()
        self.assertEqual(ctx.exception.returncode, 1)
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))
        self.assertEqual(sorted(p.name for p in (self.root / "target").iterdir()), [])
        (self.fake / "backup-fails").unlink()
        release_run.start_outside_net()
        changed = (self.fake / "hosts").read_bytes()
        # The way back ends in the middle too: /etc/hosts stays whole, and so does the copy.
        (self.fake / "restore-fails").touch()
        with self.assertRaisesRegex(RuntimeError, "^/etc/hosts could not be put back from target/release-hosts.before[.]"):
            release_run.stop_outside_net()
        self.assertEqual(self.left(), (changed, [], False, True))
        self.assertEqual(self.backup.read_bytes(), self.HOSTS)
        (self.fake / "restore-fails").unlink()
        release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))
        self.assertEqual(sorted(p.name for p in self.fake.iterdir()), ["bin", "hosts", "netns", "ready", "root"])

    def test_two_runs_that_both_find_it_free_do_not_share_it(self) -> None:
        (self.fake / "ready").touch()
        release_run.start_outside_net()
        changed = (self.fake / "hosts").read_bytes()
        # The second one has looked before the first one made anything.
        with mock.patch.object(release_run, "outside_net_left", return_value=[]), \
                self.assertRaisesRegex(RuntimeError, "^Another run uses the test network outside "):
            release_run.start_outside_net()
        self.assertEqual(self.left(), (changed, ["outside"], True, True))
        self.assertEqual(self.backup.read_bytes(), self.HOSTS)
        release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))
        # Control: after the stop the next run can have it.
        release_run.start_outside_net()
        release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))

    def test_the_shells_hold_the_lock_too(self) -> None:
        (self.fake / "ready").touch()
        # In the middle of the start: the shell that changes the computer has the lock open itself, so that it
        # stays held when the run ends before its shell.
        lock = self.root / "net.lock"
        (self.fake / "bin/openssl").write_text(
            f'#!/bin/sh\nfor fd in /proc/$PPID/fd/*; do [ "$(readlink "$fd")" != "{lock}" ] || exit 0; done\n'
            'echo "the shell does not hold the lock" >&2; exit 1\n', encoding="utf-8")
        release_run.start_outside_net()
        # The stop shell must still hold it when putting back the hosts file.
        check = f"""if [ "$1 $2" = "cp target/release-hosts.before" ]; then
    for fd in /proc/$PPID/fd/*; do
        [ "$(readlink "$fd")" != "{lock}" ] || touch "$FAKE/stop-locked"
    done
fi
"""
        (self.fake / "bin/sudo").write_text(self.SUDO.replace('exec "$@"', check + 'exec "$@"'), encoding="utf-8")
        release_run.stop_outside_net()
        self.assertTrue((self.fake / "stop-locked").exists(), "the stop shell does not hold the lock")
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))

    def test_a_network_that_was_not_taken_away_whole_stops_every_checkout(self) -> None:
        (self.fake / "ready").touch()
        release_run.start_outside_net()
        (self.fake / "restore-fails").touch()
        with self.assertRaisesRegex(RuntimeError, "^/etc/hosts could not be put back"):
            release_run.stop_outside_net()
        changed = (self.fake / "hosts").read_bytes()
        # Another checkout has no copy of its own, and finds the copy of the first one.
        other = self.fake / "other-checkout"
        (other / "target").mkdir(parents=True)
        with mock.patch.object(release_run, "ROOT", other), \
                self.assertRaisesRegex(RuntimeError, "^The test network of an earlier run was not taken away whole: "
                                                     f"the path for the copy of /etc/hosts is "
                                                     f"{re.escape(str(self.backup))}[.]"):
            release_run.start_outside_net()
        self.assertEqual(sorted(p.name for p in (other / "target").iterdir()), [])
        self.assertEqual((self.fake / "hosts").read_bytes(), changed)
        (self.fake / "restore-fails").unlink()
        release_run.stop_outside_net()
        with mock.patch.object(release_run, "ROOT", other):
            release_run.start_outside_net()
            release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))

    def test_a_network_that_stays_after_the_stop_is_an_error(self) -> None:
        (self.fake / "ready").touch()
        release_run.start_outside_net()
        (self.fake / "del-fails").touch()
        with self.assertRaisesRegex(RuntimeError, "^The test network is still there after its stop: "
                                                  "the network namespace outside, the link v0[.]$"):
            release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, ["outside"], True, False))
        with self.assertRaisesRegex(RuntimeError, "^The test network of an earlier run was not taken away whole"):
            release_run.start_outside_net()
        (self.fake / "del-fails").unlink()
        release_run.stop_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, [], False, False))

    def test_a_network_that_this_run_has_not_made_stays(self) -> None:
        (self.fake / "ready").touch()
        (self.fake / "netns/outside").mkdir()
        (self.fake / "v0").mkdir()
        with self.assertRaisesRegex(RuntimeError, "still there: the network namespace outside, the link v0[.]"):
            release_run.start_outside_net()
        self.assertEqual(self.left(), (self.HOSTS, ["outside"], True, False))


class SeesOnlyTheTest:
    """In the place of the watcher: each test program was started once, and no other program."""

    error = None

    def __init__(self, bins: dict[str, Path]) -> None:
        self.found = [start(path.name, release_run.sha256(path)) for path in bins.values()]

    def sees(self, _program: Path, _checksum: str) -> bool:
        return True

    def begin(self, _sizes: list[int]) -> None:
        pass

    def end(self) -> list[dict[str, object]]:
        return self.found

    def close(self) -> None:
        pass


class FilesOfTheRunTests(unittest.TestCase):
    """A result names the files that were there before the build, and none when they became others."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="test-release-files-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = make_fixture_repo(self.base)
        self.test = self.repo / "tests/foo.rs"
        self.test.write_text("the body that is built\n", encoding="utf-8")
        (self.repo / ".gitignore").write_text("/target\n", encoding="utf-8")
        commit_all(self.repo)
        self.first, self.tree = head(self.repo), head(self.repo, "HEAD^{tree}")
        self.out = self.base / "target/results.json"
        self.out.parent.mkdir()

    def another_body(self) -> None:
        self.test.write_text("a body that nobody has run\n", encoding="utf-8")
        commit_all(self.repo)

    def start(self, changes_while: str, build: Callable[..., str] | None = None) -> tuple[int, str, list[str]]:
        """The whole runner with every program replaced. Other files come while this function works.

        With `build`, the runner builds by itself, and `build` is in the place of cargo and archive.sh.
        """
        done: list[str] = []
        debug = self.base / "debug"
        debug.mkdir(exist_ok=True)
        installed = [self.base / name for name in ("installed", "installed-wall", "nono", "pixi")]
        for path, content in zip([*installed, debug / "sandyard", debug / "sandyard-wall"],
                                 (PRETEND_SANDYARD, PRETEND_WALL, b"", b"", b"built", b"built")):
            path.write_bytes(content)
        exe = self.base / "foo-test"
        exe.write_bytes(b"the test program")

        def step(name: str, answer: object):
            def works(*_args: object, **_words: object) -> object:
                done.append(name)
                if name == changes_while:
                    self.another_body()
                return answer
            return works

        real_tree, real_run = release_run.tests_tree, release_run.run

        def programs(cmd: list[str], **words: object) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return real_run(cmd, **words)
            said = build(cmd, words.get("cwd") or self.repo) if build and cmd[0] in ("cargo", "sh") else ""
            return subprocess.CompletedProcess(cmd, 0, said)

        table = self.base / "table.tsv"
        table.write_text("requirement\ttests\tenv\nA row\tfoo::t\t\n", encoding="utf-8")
        said = io.StringIO()
        with contextlib.ExitStack() as stack:
            enter = stack.enter_context
            enter(mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "CARGO_HOME": str(self.base / "cargo")}))
            enter(mock.patch.object(sys, "argv", ["run.py", "--table", str(table), "--out", str(self.out)]))
            for name, value in {
                "ROOT": self.repo,
                "_install_signal_handlers": lambda: None,
                "detect_system": lambda: ("System", "debian", "13", "6.12", "x86_64"),
                "missing_needed_programs": lambda *_args: [],
                "check_list": lambda *_args: 0,
                "tests_tree": lambda root=self.repo, added_workflow=None: real_tree(root, added_workflow),
                "run": programs,
                **({} if build else {
                    "build_tests": step("build tests", ({"foo": exe}, debug)),
                    "build_archive": step("build archive", self.base / "archive"),
                }),
                "archive_sums": lambda _archive: {"archive": "a" * 64, "sandyard": SANDYARD_SHA, "sandyard-wall": WALL_SHA},
                "install_from_archive": step("install", tuple(installed)),
                "run_one_test": step("test", (True, "passed", False)),
                "Starts": lambda _places: SeesOnlyTheTest({"foo": exe}),
                "read_sandyard_version": lambda _program: (VERSION, "0123456789ab"),
                "verify_test_launcher_matches_archive": lambda *_args, **_words: None,
                "has_active_graphical_session": lambda _uid: False,
                "start_user_session": lambda: None,
                "stop_user_session": lambda _handle: None,
                "start_outside_net": lambda: None,
                "stop_outside_net": lambda: None,
            }.items():
                enter(mock.patch.object(release_run, name, value))
            enter(contextlib.redirect_stdout(said))
            enter(contextlib.redirect_stderr(said))
            try:
                code = release_run.main()
            except SystemExit as end:  # a wrong word on the command line
                code = end.code
        return code, said.getvalue(), done

    def test_the_files_from_before_the_build_are_in_the_results(self) -> None:
        code, said, done = self.start("nothing")
        self.assertEqual((code, done), (0, ["build tests", "build archive", "install", "test"]), said)
        self.assertEqual(json.loads(self.out.read_text(encoding="utf-8"))["tests_tree"], self.tree)

    def test_other_files_after_a_build_stop_the_run_before_the_installation(self) -> None:
        for step in ("build tests", "build archive"):
            with self.subTest(step):
                git(self.repo, "reset", "-q", "--hard", self.first)
                self.out.write_text("earlier", encoding="utf-8")
                code, said, done = self.start(step)
                self.assertEqual((code, self.out.exists()), (2, False), said)
                self.assertNotIn("install", done)
                self.assertIn("The files here became others while the programs were built", said)

    def test_files_that_are_there_only_during_a_build_are_not_in_the_programs(self) -> None:
        seen: dict[str, tuple[str, str]] = {}

        # Another commit is checked out just when the compiler reads, and the first one again after that.
        code, said, _done = self.start("nothing", self.compiler(seen, self.another_body))
        self.assertEqual(code, 0, said)
        self.assertEqual(json.loads(self.out.read_text(encoding="utf-8"))["tests_tree"], self.tree)
        self.assertEqual(seen, {name: ("the body that is built\n", self.first) for name in ("cargo", "sh")})
        self.assertEqual(self.own_folders(), [])

    def own_folders(self) -> list[Path]:
        return sorted((self.repo / "target").glob("own*"))

    def compiler(self, seen: dict[str, tuple[str, str]], meanwhile: Callable[[], object] | None = None) -> Callable[..., str]:
        """In the place of cargo and archive.sh. `seen` is what they read after `meanwhile`. Then the first commit is back."""
        def build(cmd: list[str], folder: Path) -> str:
            if "--source" in cmd:
                return ""
            if meanwhile:
                meanwhile()
            seen[cmd[0]] = (Path(folder) / "tests/foo.rs").read_text(encoding="utf-8"), head(Path(folder))
            if meanwhile:
                git(self.repo, "reset", "-q", "--hard", self.first)
            if cmd[0] == "sh":
                return f"{self.base / 'archive'}\n"
            debug = self.base / "debug"
            return "\n".join(json.dumps({"reason": "compiler-artifact", "executable": str(path), "target": {"kind": [kind], "name": name}})
                             for path, kind, name in ((self.base / "foo-test", "test", "foo"), (debug / "sandyard", "bin", "sandyard")))
        return build

    def test_two_runs_at_the_same_time_have_nothing_in_common(self) -> None:
        inner: list[tuple[int, str]] = []
        seen: dict[str, tuple[str, str]] = {}
        other: dict[str, tuple[str, str]] = {}

        def second_run() -> None:
            """A whole run of another commit, while the compiler of the first one is about to read."""
            if inner:
                return
            inner.append((1, "it goes on"))
            self.another_body()
            ours, self.out = self.out, self.base / "target/other.json"
            code, said, _done = self.start("nothing", self.compiler(other))
            self.out = ours
            inner[:] = [(code, said)]

        code, said, _done = self.start("nothing", self.compiler(seen, second_run))
        self.assertEqual((code, inner[0][0]), (0, 0), said + inner[0][1])
        self.assertEqual(seen, {name: ("the body that is built\n", self.first) for name in ("cargo", "sh")})
        self.assertEqual({body for body, _commit in other.values()}, {"a body that nobody has run\n"})
        self.assertIn("is of another run", inner[0][1])  # the folder of the first one
        self.assertEqual(self.own_folders(), [])

    def test_what_a_killed_run_left_is_named_and_stays(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        marks = [self.repo / f"target/{name}/mark" for name in ("own-source", "own", "own-killed")]
        for mark in [*marks, elsewhere / "mark"]:
            mark.parent.mkdir(parents=True, exist_ok=True)
            mark.write_text("of somebody else", encoding="utf-8")
        (self.repo / "target/own/rustc").symlink_to(elsewhere / "mark")
        (self.repo / "target/own-link").symlink_to(elsewhere)
        before = self.own_folders()
        code, said, _done = self.start("nothing", self.compiler({}))
        self.assertEqual(code, 0, said)
        self.assertEqual({mark: mark.exists() and mark.read_text(encoding="utf-8") for mark in [*marks, elsewhere / "mark"]},
                         dict.fromkeys([*marks, elsewhere / "mark"], "of somebody else"))
        self.assertEqual((self.own_folders(), list(elsewhere.iterdir())), (before, [elsewhere / "mark"]))
        for name in ("own-killed", "own-link"):
            self.assertIn(f"target/{name} is of another run", said)

    def test_the_folder_of_a_run_is_there_until_its_tests_have_ended(self) -> None:
        there = []
        with mock.patch.object(SeesOnlyTheTest, "begin", lambda *_args: there.extend(self.own_folders())):
            code, said, _done = self.start("nothing", self.compiler({}))
        self.assertEqual((code, len(there), self.own_folders()), (0, 1, []), said)

    def test_a_target_that_is_a_link_is_refused(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        (self.repo / ".git/info").mkdir(exist_ok=True)
        (self.repo / ".git/info/exclude").write_text("/target\n", encoding="utf-8")  # .gitignore has only the folder's name
        (self.repo / "target").symlink_to(elsewhere)
        code, said, done = self.start("nothing", self.compiler({}, lambda: self.fail("it builds")))
        self.assertEqual((code, done, list(elsewhere.iterdir())), (2, [], []), said)
        self.assertIn("target is a link", said)

    def test_settings_of_cargo_that_no_commit_names_are_refused(self) -> None:
        for folder in (self.repo / "target/.cargo", self.base / ".cargo", self.base / "cargo"):
            for name in ("config", "config.toml"):
                with self.subTest(folder=folder, name=name):
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / name).write_text("[build]\nrustflags = []\n", encoding="utf-8")
                    code, said, done = self.start("nothing", self.compiler({}, lambda: self.fail("it builds")))
                    self.assertEqual((code, done), (2, []), said)
                    self.assertIn(f"cargo would read {folder / name}, which is no part of the source", said)
                    shutil.rmtree(folder)

    def test_a_link_in_the_commit_is_refused(self) -> None:
        (self.repo / "tests/bar.rs").symlink_to(self.base / "outside.rs")
        commit_all(self.repo)
        self.first = head(self.repo)
        code, said, done = self.start("nothing", self.compiler({}, lambda: self.fail("it builds")))
        self.assertEqual((code, done), (2, []), said)
        self.assertIn("tests/bar.rs is a link or a submodule", said)

    def test_a_copy_with_other_files_is_not_built(self) -> None:
        with mock.patch.object(release_run, "ROOT", self.repo):
            with release_run.own_folder() as own:
                source = release_run.pinned_source(own, self.tree)
                self.assertEqual((source.parent, head(source)), (own, self.first))
                self.assertEqual(release_run.pinned_source(own, ""), self.repo)  # no commit, no copy
            self.another_body()
            with self.assertRaisesRegex(release_run.evidence.Unknown, "^The files here became others while the programs were built$"):
                with release_run.own_folder() as own:
                    release_run.pinned_source(own, self.tree)
        self.assertEqual(self.own_folders(), [])

    def test_the_programs_of_the_copy_look_for_their_files_in_this_checkout(self) -> None:
        here = self.base / "it's here"
        here.mkdir()
        own = here / "target/own-1"
        own.mkdir(parents=True)
        with mock.patch.object(release_run, "ROOT", here):
            env = release_run.pinned_build_env(own)
        self.assertEqual(env["CARGO_TARGET_DIR"], str(own / "cargo"))
        # On a test machine it lies beside an ordinary build, and both together must fit.
        self.assertEqual((env["CARGO_INCREMENTAL"], env["CARGO_PROFILE_DEV_DEBUG"]), ("0", "0"))
        # Not with a shell, because dash hides the last name.
        show = [sys.executable, "-c", "import os, sys; print(*(os.environ.get(name, 'none') for name in ('CARGO_MANIFEST_DIR', "
                "'CARGO_TARGET_TMPDIR', 'CARGO_BIN_EXE_sandyard-wall')), *sys.argv[1:], sep='|')", "a b"]
        for room, wanted in (({"CARGO_TARGET_TMPDIR": "/copy/tmp"}, str(here / "target/tmp")), ({}, "none")):
            said = subprocess.run([env["RUSTC_WORKSPACE_WRAPPER"], *show], check=True, stdout=subprocess.PIPE, text=True,
                                  env={"PATH": os.environ["PATH"], "CARGO_MANIFEST_DIR": "/copy",
                                       "CARGO_BIN_EXE_sandyard-wall": "/wall", **room}).stdout
            self.assertEqual(said, f"{here}|{wanted}|/wall|a b\n")

    def test_other_files_during_the_tests_leave_a_result_that_counts_nowhere(self) -> None:
        code, said, _done = self.start("test")
        self.assertEqual(code, 1, said)
        self.assertEqual(json.loads(self.out.read_text(encoding="utf-8"))["tests_tree"], "")
        self.assertIn("The files here became others during the run", said)

    def test_a_repeat_keeps_the_result_and_a_place_beside_the_files_is_refused(self) -> None:
        for _ in range(3):
            code, said, done = self.start("nothing")
            self.assertEqual((code, done[-1]), (0, "test"), said)
            self.assertEqual(json.loads(self.out.read_text(encoding="utf-8"))["tests_tree"], self.tree)
        self.out = self.repo / "again.json"
        self.out.write_text("earlier", encoding="utf-8")
        code, said, done = self.start("nothing")
        self.assertEqual((code, done), (2, []), said)
        self.assertIn("Put it under target/", said)
        self.assertEqual(self.out.read_text(encoding="utf-8"), "earlier")
        # The way in the head of release.py goes there.
        self.assertIn(" --out target/", release.__doc__)

    def test_a_git_setting_of_the_caller_leads_to_no_other_files(self) -> None:
        other = self.base / "other"
        subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "clone", "-q", str(self.repo), str(other)], check=True)
        self.test.write_text("a body that is in no commit\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other)}):
            self.assertEqual(release_run.tests_tree(self.repo), "")
            with mock.patch.object(debian_session, "ROOT", self.repo):
                self.assertEqual(debian_session.tests_tree(), "")
            self.assertEqual(release_run.tests_tree(other), self.tree)
            self.assertNotIn("GIT_DIR", release.git_env())
            asked = debian_session.quiet("git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-C", self.repo, "rev-parse", "--show-toplevel", text=True)
            self.assertEqual(asked.stdout.strip(), str(self.repo.resolve()))

    def test_files_that_are_no_commit_are_named_before_the_work(self) -> None:
        # A build reads such a file too, so an unknown one is as bad as a changed one.
        (self.repo / "unknown.toml").write_text("x\n", encoding="utf-8")
        code, said, done = self.start("nothing")
        self.assertEqual((code, done[-1]), (0, "test"), said)
        self.assertLess(said.index("count for no release"), said.index("Requirement"))
        self.assertEqual(json.loads(self.out.read_text(encoding="utf-8"))["tests_tree"], "")


class ReleaseRunPlatformTests(unittest.TestCase):
    """The installed suite on each system, with every program and command replaced."""

    SETUP_ROW = "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on"
    INSTALL_ROW = "Installation works without Rust for a fresh Ubuntu user"
    YARD_ROW = "A yard reaches only listed names"
    PERSON_ROW = "Person req one"
    TABLE = (
        "requirement\ttests\tenv\n"
        f"{SETUP_ROW}\tsetup::setup_and_remove\tbefore_setup\n"
        f"{INSTALL_ROW}\tinstall::a_fresh_user_installs_runs_a_yard_and_removes\tbefore_setup,install\n"
        f"{YARD_ROW}\tfoo::test_one\tdoor\n"
        f"{PERSON_ROW}\tneeds a person: real sign-in\t\n"
    )
    UBUNTU_INSTALL = "a_fresh_user_installs_runs_a_yard_and_removes"
    ARCH_INSTALL = "arch_empty_home_without_rust_installs_checks_and_runs_a_yard"
    DEBIAN_INSTALL = "debian_empty_home_without_rust_installs_checks_and_runs_a_yard"
    SYSTEM_WALL = "/usr/lib/sandyard/sandyard-wall"

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="test-release-platform-")
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.table = base / "requirements.tsv"
        self.table.write_text(self.TABLE, encoding="utf-8")
        self.debug_dir = base / "debug"
        self.originals = base / "originals"
        installed = base / "installed"
        for folder in (self.debug_dir, self.originals, installed):
            folder.mkdir()
        (self.originals / "sandyard").write_bytes(b"test build")
        (self.originals / "sandyard-wall").write_bytes(b"test build of the wall helper")
        (self.debug_dir / "sandyard").write_bytes(PRETEND_SANDYARD)
        (self.debug_dir / "sandyard-wall").write_bytes(PRETEND_WALL)
        for name, content in (
            ("sandyard", PRETEND_SANDYARD),
            ("sandyard-wall", PRETEND_WALL),
            ("nono", b"nono"),
            ("pixi", b"pixi"),
        ):
            (installed / name).write_bytes(content)
        self.programs = tuple(installed / name for name in ("sandyard", "sandyard-wall", "nono", "pixi"))
        self.bins = {crate: base / f"{crate}-test" for crate in ("setup", "install", "foo")}
        self.args = argparse.Namespace(out=base / "results.json", rows=None, added_workflow=None)

    def check_installed(self, args: argparse.Namespace, table: Path) -> int:
        args.repeat_without_sandyard = None
        for path in self.bins.values():
            path.write_bytes(path.name.encode())
        # What the setup of Ubuntu installs.
        real = release_run.sha256
        installed = lambda path: WALL_SHA if str(path) == self.SYSTEM_WALL else real(path)
        with (
            mock.patch.object(release_run, "sha256", installed),
            mock.patch.object(release_run, "verify_test_launcher_matches_archive"),
            mock.patch.object(release_run, "tests_tree", return_value="7" * 40),
        ):
            return release_run.check_installed(
                args, release_run.load_table(table), self.bins, self.debug_dir, self.originals, self.programs,
                "the sum of the archive", SeesOnlyTheTest(self.bins), tree="7" * 40,
            )

    def run_installed(
        self,
        os_id: str,
        results: dict[str, tuple[bool, str]] | None = None,
        *,
        graphical: bool = False,
        expect_desktop_flag: bool = False,
        fail_outside_net: bool = False,
        table_path: Path | None = None,
        own: tuple[str, ...] = (),
        replaced: tuple[str, ...] = (),
    ) -> tuple[int, list[str], dict, str, dict]:
        """Runs check_installed as on os_id. Returns its exit code, what happened in order,
        the written results by requirement, what it printed, and the full JSON payload.

        The tests in own say that they put their own program in the place of the installed one. Those
        in replaced must find the test build there, and all others the installed program."""
        results = results or {}
        events: list[str] = []

        def run(cmd: list[str], *, check: bool = True, **_options) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "ip":
                # Nothing of the test network is there.
                return subprocess.CompletedProcess(cmd, 0, "")
            if cmd[:2] == ["bash", "-c"]:
                if check and fail_outside_net:
                    events.append("outside net on (failed)")
                    raise subprocess.CalledProcessError(1, cmd)
                events.append("outside net on" if check else "outside net off")
            else:
                events.append(" ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, "")

        def start_session() -> dict[str, object]:
            events.append("user session on")
            return {"mock": True, "marker_log": "/run/sandyard-login-mock/user/login-session-progress.log"}

        def stop_session(handle: dict[str, object] | None) -> None:
            self.assertEqual(
                handle,
                {"mock": True, "marker_log": "/run/sandyard-login-mock/user/login-session-progress.log"},
            )
            events.append("user session off")

        def run_one_test(exe: Path, name: str, ign: bool, _tags: set[str], _debug_dir: Path,
                         _sum_s: str, _sum_w: str, *, door_helper: Path,
                         expect_desktop: bool = False,
                         login_marker_log: str | None = None,
                         arch: str | None = None,
                         installer: Path | None = None) -> tuple[bool, str, bool]:
            events.append(
                f"test {exe.name}::{name}{'[ignored]' if ign else ''} via {door_helper}"
                + (" [desktop]" if expect_desktop else "")
            )
            program = (self.debug_dir / "sandyard").read_bytes()
            self.assertEqual(program, b"test build" if name in replaced else PRETEND_SANDYARD)
            return *results.get(name, (True, "passed")), name in own

        args = argparse.Namespace(out=self.args.out, rows=None, added_workflow=None, expect_desktop=expect_desktop_flag)
        printed = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {}, clear=False))
            os.environ.pop("SANDYARD_TEST_EXPECT_DESKTOP", None)
            stack.enter_context(mock.patch.object(release_run, "detect_system", return_value=("System", os_id, "13", "6.12", "x86_64")))
            stack.enter_context(mock.patch.object(release_run, "place_and_verify", return_value=(SANDYARD_SHA, WALL_SHA)))
            stack.enter_context(mock.patch.object(release_run, "read_sandyard_version", return_value=(VERSION, "0123456789ab")))
            stack.enter_context(mock.patch.object(release_run, "run", run))
            stack.enter_context(mock.patch.object(release_run, "has_active_graphical_session", return_value=graphical))
            stack.enter_context(mock.patch.object(release_run, "start_user_session", start_session))
            stack.enter_context(mock.patch.object(release_run, "stop_user_session", stop_session))
            stack.enter_context(mock.patch.object(release_run, "run_one_test", run_one_test))
            stack.enter_context(mock.patch.object(release_run.time, "sleep"))
            stack.enter_context(contextlib.redirect_stdout(printed))
            code = self.check_installed(args, table_path or self.table)
        payload = json.loads(self.args.out.read_text(encoding="utf-8"))
        return code, events, {row["requirement"]: row for row in payload["results"]}, printed.getvalue(), payload

    def test_ubuntu_runs_the_setup_tests_first_and_removes_what_a_failure_leaves(self) -> None:
        code, events, by_req, printed, payload = self.run_installed(
            "ubuntu", {self.UBUNTU_INSTALL: (False, "exit 101")}
        )
        self.assertEqual(
            events,
            [
                f"test setup-test::setup_and_remove via {self.SYSTEM_WALL}",
                f"test install-test::{self.UBUNTU_INSTALL} via {self.SYSTEM_WALL}",
                "sudo rm -rf /usr/lib/sandyard /etc/apparmor.d/sandyard",
                f"{self.programs[0]} setup",
                "user session on",
                "outside net on",
                f"test foo-test::test_one via {self.SYSTEM_WALL}",
                "outside net off",
                "user session off",
            ],
        )
        self.assertEqual(code, 1)
        self.assertEqual(payload["desktop_check"], "desktop not checked")
        self.assertEqual(by_req[self.SETUP_ROW]["result"], "passed")
        self.assertEqual(by_req[self.INSTALL_ROW]["result"], "failed")
        self.assertEqual(by_req[self.INSTALL_ROW]["detail"], "exit 101")
        self.assertEqual(by_req[self.PERSON_ROW]["result"], "needs_person")
        self.assertIn("Summary: 2 passed, 1 failed, 1 needs a person", printed)
        self.assertIn("Desktop: desktop not checked", printed)
        self.assertNotIn("not on this system", printed)

    def test_check_installed_stops_at_once_when_version_or_commit_is_empty(self) -> None:
        for label, version_info in (("empty_both", ("", "")), ("empty_commit", (VERSION, "")), ("empty_version", ("", "0123456789ab"))):
            with self.subTest(case=label):
                events: list[str] = []
                err = io.StringIO()
                args = argparse.Namespace(out=self.args.out, rows=None, added_workflow=None, expect_desktop=False)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(release_run, "detect_system", return_value=("System", "debian", "13", "6.12", "x86_64")))
                    stack.enter_context(mock.patch.object(release_run, "place_and_verify", return_value=(SANDYARD_SHA, WALL_SHA)))
                    stack.enter_context(mock.patch.object(release_run, "read_sandyard_version", return_value=version_info))
                    stack.enter_context(mock.patch.object(release_run, "run", side_effect=lambda *a, **k: events.append("run")))
                    stack.enter_context(mock.patch.object(release_run, "start_user_session", side_effect=lambda: events.append("session")))
                    stack.enter_context(mock.patch.object(release_run, "run_one_test", side_effect=lambda *a, **k: events.append("test")))
                    stack.enter_context(contextlib.redirect_stderr(err))
                    code = self.check_installed(args, self.table)
                self.assertEqual(code, 2)
                self.assertEqual(events, [])
                self.assertFalse(self.args.out.exists())
                self.assertIn("--version", err.getvalue())

    def test_ubuntu_stops_user_session_when_start_outside_net_fails(self) -> None:
        events: list[str] = []

        def fake_run(cmd: list[str], *, check: bool = True, **_opts) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["bash", "-c"] and check:
                events.append("outside net on (failed)")
                raise subprocess.CalledProcessError(1, cmd)
            events.append(" ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, "")

        def fake_start() -> dict[str, object]:
            events.append("user session on")
            return {"mock": True}

        def fake_stop(handle: dict[str, object] | None) -> None:
            self.assertEqual(handle, {"mock": True})
            events.append("user session off")

        args = argparse.Namespace(out=self.args.out, rows=None, added_workflow=None, expect_desktop=False)
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(release_run, "detect_system", return_value=("System", "ubuntu", "24.04", "6.8", "x86_64")))
            stack.enter_context(mock.patch.object(release_run, "place_and_verify", return_value=(SANDYARD_SHA, WALL_SHA)))
            stack.enter_context(mock.patch.object(release_run, "read_sandyard_version", return_value=(VERSION, "0123456789ab")))
            stack.enter_context(mock.patch.object(release_run, "run", fake_run))
            stack.enter_context(mock.patch.object(release_run, "has_active_graphical_session", return_value=False))
            stack.enter_context(mock.patch.object(release_run, "start_user_session", fake_start))
            stack.enter_context(mock.patch.object(release_run, "stop_user_session", fake_stop))
            stack.enter_context(mock.patch.object(release_run, "run_one_test", return_value=(True, "passed", False)))
            with self.assertRaises(subprocess.CalledProcessError):
                self.check_installed(args, self.table)
        self.assertIn("user session on", events)
        self.assertIn("outside net on (failed)", events)
        self.assertEqual(events[-1], "user session off")

    def test_desktop_check_auto_detects_graphical_session_and_reports_on_pass(self) -> None:
        mem_row = "One yard running out of memory ends cleanly and leaves others alive"
        mem_table = self.args.out.parent / "mem-requirements.tsv"
        mem_table.write_text(
            "requirement\ttests\tenv\n"
            f"{mem_row}\t{release_run.MEMORY_SURVIVAL_TEST}\tdoor\n",
            encoding="utf-8",
        )
        self.bins["four_yards"] = self.args.out.parent / "four_yards-test"

        # Auto-detected active graphical session -> desktop checked
        code, events, by_req, printed, payload = self.run_installed(
            "debian", graphical=True, table_path=mem_table
        )
        self.assertEqual(code, 0)
        self.assertEqual(payload["desktop_check"], "desktop checked")
        self.assertEqual(by_req[mem_row]["detail"], "passed (desktop checked)")
        self.assertIn("Desktop: desktop checked", printed)
        self.assertTrue(any("[desktop]" in e for e in events))

        # Explicit --expect-desktop even without a live graphical session -> desktop checked
        code, events, by_req, printed, payload = self.run_installed(
            "debian", graphical=False, expect_desktop_flag=True, table_path=mem_table
        )
        self.assertEqual(code, 0)
        self.assertEqual(payload["desktop_check"], "desktop checked")
        self.assertEqual(by_req[mem_row]["detail"], "passed (desktop checked)")
        self.assertTrue(any("[desktop]" in e for e in events))

        # Headless without flag -> desktop not checked, explicitly stated on pass
        code, events, by_req, printed, payload = self.run_installed(
            "debian", graphical=False, expect_desktop_flag=False, table_path=mem_table
        )
        self.assertEqual(code, 0)
        self.assertEqual(payload["desktop_check"], "desktop not checked")
        self.assertEqual(by_req[mem_row]["detail"], "passed (desktop not checked)")
        self.assertIn("Desktop: desktop not checked", printed)
        self.assertFalse(any("[desktop]" in e for e in events))

    def test_debian_starts_the_session_first_and_removes_nothing(self) -> None:
        code, events, by_req, printed, _payload = self.run_installed(
            "debian", {self.DEBIAN_INSTALL: (False, "exit 101")}
        )
        wall = str(self.programs[1])
        self.assertEqual(
            events,
            [
                f"{self.programs[0]} setup",
                "user session on",
                f"test install-test::{self.DEBIAN_INSTALL}[ignored] via {wall}",
                "outside net on",
                f"test foo-test::test_one via {wall}",
                "outside net off",
                "user session off",
            ],
        )
        self.assertEqual(code, 1)
        self.assertEqual(
            by_req[self.SETUP_ROW],
            {
                "requirement": self.SETUP_ROW,
                "result": "not_on_system",
                "tests": [],
                "runs": [],
                "test_build": [],
                "detail": "not on this system: only Ubuntu needs setup; Debian 13 starts Bubblewrap without an AppArmor rule",
                "seconds": 0.0,
            },
        )
        self.assertEqual(
            by_req[self.INSTALL_ROW]["tests"],
            [f"install::{self.DEBIAN_INSTALL}[ignored]"],
        )
        self.assertEqual(by_req[self.INSTALL_ROW]["result"], "failed")
        self.assertEqual(by_req[self.YARD_ROW]["result"], "passed")
        self.assertIn("Summary: 1 passed, 1 failed, 1 not on this system, 1 needs a person", printed)
        self.assertIn(f"  - {self.SETUP_ROW}: only Ubuntu needs setup; Debian 13 starts Bubblewrap without an AppArmor rule", printed)

    def test_arch_starts_the_session_first_and_removes_nothing(self) -> None:
        code, events, by_req, printed, _payload = self.run_installed(
            "arch", {self.ARCH_INSTALL: (False, "exit 101")}
        )
        wall = str(self.programs[1])
        self.assertEqual(
            events,
            [
                f"{self.programs[0]} setup",
                "user session on",
                f"test install-test::{self.ARCH_INSTALL}[ignored] via {wall}",
                "outside net on",
                f"test foo-test::test_one via {wall}",
                "outside net off",
                "user session off",
            ],
        )
        self.assertEqual(code, 1)
        self.assertEqual(by_req[self.SETUP_ROW]["result"], "not_on_system")
        self.assertEqual(
            by_req[self.SETUP_ROW]["detail"],
            "not on this system: Arch does not restrict user namespaces with AppArmor; setup loads no rule",
        )
        self.assertEqual(by_req[self.INSTALL_ROW]["result"], "failed")
        self.assertIn("Summary: 1 passed, 1 failed, 1 not on this system, 1 needs a person", printed)

    def test_a_skipped_test_fails_its_row_on_every_system(self) -> None:
        for os_id in ("ubuntu", "debian", "arch"):
            with self.subTest(system=os_id):
                code, _events, by_req, printed, _payload = self.run_installed(os_id, {"test_one": (False, "SKIPPED")})
                self.assertEqual(code, 1)
                self.assertEqual(by_req[self.YARD_ROW]["result"], "skipped")
                self.assertEqual(by_req[self.YARD_ROW]["detail"], "SKIPPED")
                self.assertIn(f"[FAILED (SKIPPED)] {self.YARD_ROW} (0.0s)", printed)
                self.assertIn("1 failed", printed)

    def test_no_failure_removes_nothing_and_passes_every_system(self) -> None:
        for os_id in ("ubuntu", "debian", "arch", "omarchy"):
            with self.subTest(system=os_id):
                code, events, by_req, printed, _payload = self.run_installed(os_id)
                self.assertEqual(code, 0)
                self.assertFalse([e for e in events if e.startswith("sudo rm")])
                self.assertNotIn("FAILED", printed)
                self.assertIn("0 failed", printed)
                self.assertEqual(
                    [by_req[req]["result"] for req in (self.SETUP_ROW, self.INSTALL_ROW, self.YARD_ROW, self.PERSON_ROW)],
                    ["passed" if os_id == "ubuntu" else "not_on_system", "passed", "passed", "needs_person"],
                )

    def test_each_result_says_which_tests_had_a_test_build(self) -> None:
        mixed, only, plain, counted = "Some tests have one", "Each test has one", "No test has one", "Each case is counted"
        table = self.args.out.parent / "builds.tsv"
        table.write_text(
            "requirement\ttests\tenv\n"
            f"{self.INSTALL_ROW}\tinstall::first\tbefore_setup\n"
            f"{mixed}\tfoo::installed,foo::own,keyroute::route\tdoor\n"
            f"{only}\tkeyroute::route,foo::own\tdoor\n"
            f"{plain}\tfoo::installed\tdoor\n"
            f"{counted}\tfoo::own,foo::installed\tdoor,cases:2\n"
            f"{self.PERSON_ROW}\tneeds a person: real sign-in\t\n",
            encoding="utf-8",
        )
        self.bins["keyroute"] = self.args.out.parent / "keyroute-test"
        code, events, by_req, printed, _payload = self.run_installed(
            "debian", table_path=table, own=("own", "first"), replaced=("route",)
        )
        self.assertEqual(code, 0)
        self.assertEqual(sum(" keyroute-test::route " in event for event in events), 1)
        self.assertEqual(
            {req: row["test_build"] for req, row in by_req.items()},
            {
                self.INSTALL_ROW: ["install::first"],
                mixed: ["foo::own", "keyroute::route"],
                only: ["keyroute::route", "foo::own"],
                plain: [],
                counted: ["foo::own"],
                self.PERSON_ROW: [],
            },
        )
        self.assertIn(f"[passed, 2 of 3 with a test build] {mixed} (", printed)
        self.assertIn(f"[passed, 2 of 2 with a test build] {only} (", printed)
        self.assertIn(f"[passed] {plain} (", printed)
        self.assertIn(f"[passed, kept safe: 2 of 2, 1 of 2 with a test build] {counted} (", printed)
        summary = printed[printed.index("Requirement  "):]
        for req, end in ((mixed, "2 of 3 with a test build"), (self.INSTALL_ROW, "1 of 1 with a test build"), (plain, "s")):
            line = next(line for line in summary.splitlines() if line.startswith(req[:60]))
            self.assertTrue(line.endswith(end), line)
        self.assertIn("Test build in the place of the installed program: in 4 rows, and in 2 of them for every test", printed)
        self.assertIn("  Test build in the place of the installed program: keyroute::route\n", printed)
        self.assertNotIn("local server", printed)
        printed = self.run_installed("debian", own=("test_one",))[3]
        self.assertIn("the installed program: in 1 row, and in 1 of them for every test", printed)

    def test_the_mark_is_found_in_the_output_of_a_test(self) -> None:
        passed = "test result: ok. 1 passed; 0 failed; 0 ignored;"
        test = self.args.out.parent / "a-test"

        def ran(script: str, **options: object) -> tuple[bool, str, bool]:
            test.write_text(f"#!/bin/sh\n{script}\n", encoding="utf-8")
            test.chmod(0o755)
            with contextlib.redirect_stdout(io.StringIO()):
                return release_run.run_one_test(test, "name", False, set(), self.debug_dir, SANDYARD_SHA, WALL_SHA)

        self.assertEqual(ran(f"echo 'test name ... TEST BUILD name'; echo '{passed}'"), (True, "passed", True))
        self.assertEqual(ran(f"echo '{passed}'"), (True, "passed", False))
        self.assertEqual(ran("echo 'TEST BUILD name'; exit 101"), (False, "exit 101", True))
        # Lower-case words about a test build are no mark.
        self.assertEqual(ran(f"echo 'needs a test build'; echo '{passed}'"), (True, "passed", False))
        real = release_run.run
        quick = lambda cmd, **options: real(cmd, **options | {"timeout": 1})
        with mock.patch.object(release_run, "run", quick):
            self.assertEqual(ran("echo 'TEST BUILD name'; exec sleep 20"), (False, "timeout (300s)", True))

    def test_only_the_marked_function_puts_a_test_program_in_the_place_of_sandyard(self) -> None:
        tests = Path(release_run.__file__).resolve().parents[1]
        text = lambda name: (tests / "helpers" / name).read_text(encoding="utf-8")
        words = re.search(r'pub const TEST_BUILD: &str = "(.+)";', text("install.rs"))
        self.assertIsNotNone(words)
        self.assertTrue(release_run.TEST_BUILD_RE.fullmatch(words[1]))
        self.assertIn('writeln!(std::io::stdout(), "{TEST_BUILD} {test}")', text("install.rs"))
        self.assertIn("pub fn new() -> Option<Self> {\n        Self::with(super::test_build)\n", text("failpoints.rs"))
        # `Lab::with` can name another program, so only the helpers may use it, for the installed one.
        self.assertIn("pub(super) fn with(", text("failpoints.rs"))
        files = sorted(tests.rglob("*.rs"))
        self.assertIn(tests / "handover.rs", files)
        with_program = {
            path.name: found for path in files if (found := re.findall(r"Lab::with\((.*)\)", path.read_text(encoding="utf-8")))
        }
        self.assertEqual(with_program, {"owner.rs": ['|| env!("CARGO_BIN_EXE_sandyard").into()).map(Self']})
        self.assertEqual([hit for path in files for hit in self.placed(path.read_text(encoding="utf-8"))], [])

        for planted in (
            'fs::hard_link(env::current_exe().unwrap(), bin.join("sandyard")).unwrap();',
            "helpers_git::install::install(&std::env::current_exe().unwrap(), &binary);",
            'let me = env::current_exe().unwrap();\n    let to = bin.join("sandyard");\n    fs::copy(&me, to).unwrap();',
            'Command::new("/usr/bin/cp").args([&std::env::current_exe().unwrap(), &binary]).status();',
            'let me = env::current_exe().unwrap();\n    fs::hard_link(me, bin.join("sandyard")).unwrap();',
            'let me: PathBuf = env::current_exe().unwrap();\n    fs::copy(me.clone(), to).unwrap();',
            'let helper = std::env::current_exe().unwrap();\n    small_computer(\n        &format!("--ro-bind {} /opt/helper", helper.display()));',
            'let me = env::current_exe().unwrap();\n    wall.arg("--bind").args([me.as_path(), to]);',
        ):
            self.assertEqual(len(self.placed(planted)), 1, planted)
        self.assertEqual(self.placed('Command::new(env::current_exe().unwrap()).arg("--exact").output();'), [])
        # The same name in another function is something else.
        other = "fn a() {\n    let me = env::current_exe().unwrap();\n}\nfn b(me: &Path) {\n    fs::copy(me, to).unwrap();\n}\n"
        self.assertEqual(self.placed(other), [])

    @staticmethod
    def placed(text: str) -> list[str]:
        """The statements that copy, link or mount the running test program."""
        place = r"\b(?:hard_link|symlink|copy|install|rename)\(|\"(?:/usr/bin/)?(?:cp|ln|install)\"|--(?:ro-)?bind\b"
        found = []
        for function in re.split(r"\n\}", text):
            names = re.findall(r"let (?:mut )?(\w+)(?:: [\w:]+)? = (?:std::)?env::current_exe\(\)", function)
            program = r"current_exe\(" + "".join(rf"|\b{name}\b" for name in names)
            found += [part for part in function.split(";") if re.search(place, part) and re.search(program, part)]
        return found

    def test_has_active_user_session_requires_class_user_and_state_active(self) -> None:
        responses = {
            "only_manager_and_bg": {
                "sessions": "7 6\n",
                "7": "Class=manager\nType=unspecified\nState=active\n",
                "6": "Class=background\nType=unspecified\nState=active\n",
            },
            "closing_user": {
                "sessions": "3\n",
                "3": "Class=user\nType=tty\nState=closing\n",
            },
            "active_user": {
                "sessions": "7 1\n",
                "7": "Class=manager\nType=unspecified\nState=active\n",
                "1": "Class=user\nType=tty\nState=active\n",
            },
            "active_wayland": {
                "sessions": "2\n",
                "2": "Class=user\nType=wayland\nState=active\n",
            },
        }
        for name, table in responses.items():
            with self.subTest(case=name):
                def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
                    if cmd[:2] == ["loginctl", "show-user"]:
                        return subprocess.CompletedProcess(cmd, 0, table["sessions"])
                    sid = cmd[2]
                    return subprocess.CompletedProcess(cmd, 0, table[sid])

                with mock.patch.object(user_login, "run_cmd", fake_run):
                    self.assertEqual(
                        release_run.has_active_user_session(1001),
                        name in ("active_user", "active_wayland"),
                    )
                    self.assertEqual(
                        release_run.has_active_graphical_session(1001),
                        name == "active_wayland",
                    )


class UserLoginTests(unittest.TestCase):
    """Test real start_session / stop_session cleanup with stand-ins (never touching real ~/.ssh)."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="test-user-login-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.fake_home = self.base / "home"
        self.fake_ssh = self.fake_home / ".ssh"
        self.fake_ssh.mkdir(parents=True, mode=0o755)
        os.chmod(self.fake_ssh, 0o755)
        self.fake_auth = self.fake_ssh / "authorized_keys"
        self.fake_auth.write_text("ssh-ed25519 AAAA-ORIGINAL owner@host\n", encoding="utf-8")
        os.chmod(self.fake_auth, 0o644)

    def _assert_home_untouched(self) -> None:
        self.assertEqual(self.fake_auth.read_text(encoding="utf-8"), "ssh-ed25519 AAAA-ORIGINAL owner@host\n")
        self.assertEqual(self.fake_ssh.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.fake_auth.stat().st_mode & 0o777, 0o644)

    def _run_scenario(self, *, fail_at: str | None = None) -> tuple[dict[str, object] | None, list[list[str]], dict[str, object]]:
        cmds: list[list[str]] = []
        state: dict[str, object] = {
            "sessions": {},  # sid -> dict(Class, Type, State)
            "closing_polls": 2,
            "sshd_running": False,
            "ssh_cmd": None,
            "captured_files": {},
        }

        def fake_run_cmd(cmd: list[str], *, check: bool = True, capture: bool = False, timeout: int | None = 30) -> subprocess.CompletedProcess[str]:
            cmds.append(cmd)
            if cmd[:2] == ["loginctl", "show-user"]:
                sids = " ".join(state["sessions"].keys())  # type: ignore[union-attr]
                return subprocess.CompletedProcess(cmd, 0, sids + "\n", "")
            if cmd[:2] == ["loginctl", "show-session"]:
                sid = cmd[2]
                sessions = state["sessions"]  # type: ignore[assignment]
                if sid not in sessions:
                    return subprocess.CompletedProcess(cmd, 1, "", "No such session")
                fields = sessions[sid]
                if fields["State"] == "closing":
                    state["closing_polls"] = int(state["closing_polls"]) - 1  # type: ignore[arg-type]
                    if int(state["closing_polls"]) <= 0:
                        del sessions[sid]
                        return subprocess.CompletedProcess(cmd, 1, "", "No such session")
                out = "\n".join(f"{k}={v}" for k, v in fields.items()) + "\n"
                return subprocess.CompletedProcess(cmd, 0, out, "")
            if cmd[:3] == ["sudo", "loginctl", "terminate-session"]:
                sid = cmd[3]
                sessions = state["sessions"]  # type: ignore[assignment]
                if sid in sessions:
                    sessions[sid]["State"] = "closing"
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[0] == "ssh-keygen":
                if fail_at == "ssh-keygen":
                    raise subprocess.CalledProcessError(1, cmd)
                key_path = Path(cmd[cmd.index("-f") + 1])
                key_path.write_text("PRIVATE-KEY\n", encoding="utf-8")
                key_path.with_suffix(".pub").write_text("ssh-ed25519 AAAA-EPHEMERAL test\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if len(cmd) >= 3 and cmd[0] == "sudo" and cmd[2] == "-t":
                cfg_path = Path(cmd[cmd.index("-f") + 1])
                state["captured_files"] = {
                    "sshd_config": cfg_path.read_text(encoding="utf-8"),
                    "authorized_keys": (cfg_path.parent / "user" / "authorized_keys").read_text(encoding="utf-8"),
                    "known_hosts": (cfg_path.parent / "user" / "known_hosts").read_text(encoding="utf-8"),
                }
                if fail_at == "sshd_t":
                    return subprocess.CompletedProcess(cmd, 255, "", "bad config line")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["sudo", "systemd-run"]:
                log_path = Path(cmd[cmd.index("-E") + 1])
                log_path.write_text("sshd mock log line\n", encoding="utf-8")
                if fail_at == "systemd_run":
                    return subprocess.CompletedProcess(cmd, 1, "", "unit start failed")
                state["sshd_running"] = True
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["sudo", "systemctl", "stop"]:
                state["sshd_running"] = False
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["systemctl", "show"] and "MainPID" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "55555\n", "")
            if cmd[:3] == ["sudo", "systemctl", "reset-failed"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        class FakeProc:
            def __init__(self, cmd: list[str], stderr_file: object) -> None:
                self.pid = 42424
                self.stdin = io.StringIO()
                self.stderr = None
                self.returncode: int | None = None
                state["ssh_cmd"] = cmd
                remote_parts = cmd[-1].split()
                marker_path = Path(remote_parts[-1].strip("'\""))
                if fail_at == "ssh_early_exit":
                    stderr_file.write("Permission denied (publickey).\n")  # type: ignore[union-attr]
                    stderr_file.flush()  # type: ignore[union-attr]
                    self.returncode = 255
                    self.stdout = io.StringIO("")
                elif fail_at == "sigterm_before_ready":
                    state["sessions"]["77"] = {  # type: ignore[index]
                        "Class": "user",
                        "Type": "tty",
                        "State": "active",
                        "Leader": "55555",
                    }
                    self.stdout = mock.Mock()
                    self.stdout.readline.side_effect = SystemExit(143)
                    self.stdout.fileno.side_effect = io.UnsupportedOperation()
                else:
                    s_class = "background" if fail_at == "wrong_class" else "user"
                    state["sessions"]["42"] = {  # type: ignore[index]
                        "Class": s_class,
                        "Type": "tty",
                        "State": "active",
                        "Leader": "55555",
                    }
                    if fail_at != "empty_marker":
                        marker_path.write_text("999 1 1000\n", encoding="utf-8")
                    self.stdout = io.StringIO("READY 42 999\n")

            def poll(self) -> int | None:
                return self.returncode

            def wait(self, timeout: float | None = None) -> int:
                if self.returncode is None:
                    self.returncode = 0
                return self.returncode

            def terminate(self) -> None:
                self.returncode = -15

            def kill(self) -> None:
                self.returncode = -9

        def fake_popen(cmd: list[str], **kwargs: object) -> FakeProc:
            if fail_at == "popen_error":
                raise FileNotFoundError("ssh not found")
            return FakeProc(cmd, kwargs.get("stderr"))

        orig_is_socket = Path.is_socket

        def fake_is_socket(path: Path) -> bool:
            if str(path) == "/run/user/9999/bus":
                return fail_at != "missing_bus"
            return orig_is_socket(path)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {"HOME": str(self.fake_home)}))
            stack.enter_context(mock.patch.object(user_login, "run_cmd", fake_run_cmd))
            stack.enter_context(mock.patch.object(user_login, "find_sshd_binary", return_value="/usr/sbin/sshd"))
            stack.enter_context(mock.patch.object(user_login, "pick_free_loopback_port", return_value=22222))
            stack.enter_context(mock.patch.object(user_login, "wait_for_tcp", return_value=(fail_at != "tcp_timeout")))
            stack.enter_context(mock.patch.object(user_login.subprocess, "Popen", fake_popen))
            stack.enter_context(mock.patch.object(Path, "is_socket", fake_is_socket))
            stack.enter_context(mock.patch.object(user_login.time, "sleep"))
            # Speed up deadlines for timeout failure cases.
            if fail_at in ("missing_bus", "wrong_class", "empty_marker"):
                ticks = iter([0.0, 0.0, 0.0, 100.0, 100.0, 100.0, 100.0, 100.0])
                stack.enter_context(mock.patch.object(user_login.time, "monotonic", lambda: next(ticks, 200.0)))
            try:
                handle = user_login.start_session(detached=False, user="alice", uid=9999, base_dir=self.base)
            except BaseException:
                self.assertFalse(state["sshd_running"], f"sshd still running after {fail_at}")
                self.assertEqual(state["sessions"], {}, f"sessions left behind after {fail_at}")
                raise
            return handle, cmds, state

    def test_start_and_stop_cleans_closing_session_and_leaves_home_untouched(self) -> None:
        handle, cmds, state = self._run_scenario(fail_at=None)
        self.assertIsNotNone(handle)
        assert handle is not None
        tmpdir = Path(str(handle["tmpdir"]))
        self.assertTrue(tmpdir.is_dir())
        captured = state["captured_files"]
        assert isinstance(captured, dict)
        self.assertIn("UsePAM yes", captured["sshd_config"])
        self.assertIn("StrictModes yes", captured["sshd_config"])
        self.assertIn("PasswordAuthentication no", captured["sshd_config"])
        self.assertIn('restrict,from="127.0.0.1",expiry-time="', captured["authorized_keys"])
        self.assertRegex(captured["authorized_keys"], r'expiry-time="\d{14}Z"')
        self.assertTrue(
            any(c[:2] == ["sudo", "systemd-run"] and "RuntimeMaxSec=2h" in c for c in cmds),
            f"expected RuntimeMaxSec=2h in systemd-run call: {cmds}",
        )
        self.assertIn("[127.0.0.1]:22222 ssh-ed25519", captured["known_hosts"])
        ssh_cmd = state["ssh_cmd"]
        assert isinstance(ssh_cmd, list)
        self.assertEqual(ssh_cmd[:3], ["ssh", "-F", "/dev/null"])
        self.assertIn("StrictHostKeyChecking=yes", ssh_cmd)

        # Now stop and verify it waits through State=closing until gone in every state.
        # Wrap stop_session under the same mocked run_cmd/sleep.
        sessions = state["sessions"]
        assert isinstance(sessions, dict)
        self.assertIn("42", sessions)

        def stop_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            cmds.append(cmd)
            if cmd[:3] == ["sudo", "loginctl", "terminate-session"]:
                sessions["42"]["State"] = "closing"
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["loginctl", "show-session"]:
                if "42" not in sessions:
                    return subprocess.CompletedProcess(cmd, 1, "", "No such session")
                if sessions["42"]["State"] == "closing":
                    state["closing_polls"] = int(state["closing_polls"]) - 1  # type: ignore[arg-type]
                    if int(state["closing_polls"]) <= 0:
                        del sessions["42"]
                        return subprocess.CompletedProcess(cmd, 1, "", "No such session")
                return subprocess.CompletedProcess(cmd, 0, "Class=user\nState=closing\n", "")
            if cmd[:2] == ["loginctl", "show-user"]:
                return subprocess.CompletedProcess(cmd, 0, " ".join(sessions.keys()) + "\n", "")
            if cmd[:2] == ["loginctl", "list-sessions"]:
                return subprocess.CompletedProcess(cmd, 0, "".join(f"{sid} 1000 me\n" for sid in sessions), "")
            if cmd[:3] == ["sudo", "systemctl", "stop"]:
                state["sshd_running"] = False
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(user_login, "run_cmd", stop_run), mock.patch.object(user_login.time, "sleep"):
            user_login.stop_session(handle)

        self.assertEqual(sessions, {})
        self.assertFalse(state["sshd_running"])
        self.assertFalse(tmpdir.exists())
        self.assertTrue(any(c[:3] == ["sudo", "loginctl", "terminate-session"] for c in cmds))
        self.assertFalse(any("usermod" in c or "passwd" in c for c in cmds))
        self._assert_home_untouched()

    def test_a_session_is_gone_only_when_logind_says_so(self) -> None:
        for shown, listed, code, exists in [(0, "", 0, True), (1, "42 1000 me seat0\n", 0, True),
                                            (1, "7 1000 me seat0\n", 0, False), (1, "", 0, False), (1, "", 1, None)]:
            def fake_run(cmd: list[str], *, check: bool = True, **_opts) -> subprocess.CompletedProcess[str]:
                if cmd[1] == "show-session":
                    return subprocess.CompletedProcess(cmd, shown, "State=closing\n", "")
                # As the real one says it, when the user has no session left and also when logind is away.
                if cmd[1] == "show-user":
                    return subprocess.CompletedProcess(cmd, 1, "", "")
                if check and code:
                    raise subprocess.CalledProcessError(code, cmd)
                return subprocess.CompletedProcess(cmd, code, listed, "")

            with self.subTest(shown=shown, listed=listed, code=code), mock.patch.object(user_login, "run_cmd", fake_run):
                if exists is None:
                    with self.assertRaises(subprocess.CalledProcessError):
                        user_login.session_exists_in_any_state("42")
                else:
                    self.assertIs(user_login.session_exists_in_any_state("42"), exists)

    def test_failure_at_every_step_leaves_nothing_behind(self) -> None:
        cases = [
            ("ssh-keygen", subprocess.CalledProcessError, None),
            ("sshd_t", RuntimeError, "bad config line"),
            ("systemd_run", RuntimeError, "unit start failed"),
            ("tcp_timeout", RuntimeError, "sshd mock log line"),
            ("popen_error", FileNotFoundError, "ssh not found"),
            ("ssh_early_exit", RuntimeError, "Permission denied (publickey)"),
            ("sigterm_before_ready", SystemExit, None),
            ("missing_bus", RuntimeError, "user D-Bus socket"),
            ("wrong_class", RuntimeError, "Class=user"),
            ("empty_marker", RuntimeError, "marker log"),
        ]
        for fail_at, exc_type, expected_msg in cases:
            with self.subTest(fail_at=fail_at):
                with self.assertRaises(exc_type) as ctx:
                    self._run_scenario(fail_at=fail_at)
                if expected_msg is not None:
                    self.assertIn(expected_msg, str(ctx.exception))
                if fail_at == "ssh_early_exit":
                    self.assertIn("sshd mock log line", str(ctx.exception))
                leftovers = list(self.base.glob("sandyard-login-*"))
                self.assertEqual(leftovers, [], f"leftover tmpdirs after {fail_at}: {leftovers}")
                self._assert_home_untouched()

    def test_stop_session_stops_sshd_and_removes_tmpdir_even_when_terminate_times_out(self) -> None:
        tmpdir = self.base / "sandyard-login-timeout"
        tmpdir.mkdir(mode=0o755)
        (tmpdir / "secret").write_text("ephemeral\n", encoding="utf-8")
        state_file = self.base / "state.json"
        handle: dict[str, object] = {
            "reused": False,
            "uid": 9999,
            "user": "alice",
            "port": 22222,
            "tmpdir": str(tmpdir),
            "sshd_unit": "sandyard-test-sshd-1-22222.service",
            "session_id": "42",
            "before_sids": [],
            "marker_log": str(tmpdir / "marker.log"),
            "ssh_pid": None,
            "keeper_pid": None,
        }
        user_login._write_state_file(state_file, handle)

        stopped_units: list[str] = []

        def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["sudo", "loginctl", "terminate-session"]:
                raise subprocess.TimeoutExpired(cmd, 30)
            if cmd[:3] == ["sudo", "systemctl", "stop"]:
                stopped_units.append(cmd[3])
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(user_login, "run_cmd", fake_run):
            with self.assertRaises(RuntimeError) as ctx:
                user_login.main(["stop", "--state", str(state_file)])
        self.assertIn("terminate session", str(ctx.exception))
        # Even though terminate-session timed out, sshd was still stopped and tmpdir was removed.
        self.assertEqual(stopped_units, ["sandyard-test-sshd-1-22222.service"])
        self.assertFalse(tmpdir.exists())
        # State file stays on error so a retry can still act.
        self.assertTrue(state_file.is_file())

    def test_start_writes_state_file_before_starting_sshd_unit(self) -> None:
        state_file = self.base / "early-state.json"
        saw_state_before_sshd = False

        def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            nonlocal saw_state_before_sshd
            if cmd[:2] == ["loginctl", "show-user"]:
                return subprocess.CompletedProcess(cmd, 0, "\n", "")
            if cmd[0] == "ssh-keygen":
                key_path = Path(cmd[cmd.index("-f") + 1])
                key_path.write_text("PRIVATE\n", encoding="utf-8")
                key_path.with_suffix(".pub").write_text("ssh-ed25519 AAAA test\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["sudo", "systemd-run"]:
                saw_state_before_sshd = state_file.is_file()
                if saw_state_before_sshd:
                    data = json.loads(state_file.read_text(encoding="utf-8"))
                    self.assertTrue(str(data["sshd_unit"]).startswith("sandyard-test-sshd-"))
                    self.assertTrue(Path(str(data["tmpdir"])).is_dir())
                return subprocess.CompletedProcess(cmd, 1, "", "simulated failure")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(user_login, "run_cmd", fake_run))
            stack.enter_context(mock.patch.object(user_login, "find_sshd_binary", return_value="/usr/sbin/sshd"))
            stack.enter_context(mock.patch.object(user_login, "pick_free_loopback_port", return_value=22223))
            with self.assertRaises(RuntimeError):
                user_login.start_session(
                    detached=True, user="alice", uid=9999, base_dir=self.base, state_path=state_file
                )
        self.assertTrue(saw_state_before_sshd)
        self.assertFalse(state_file.exists())

    def test_start_refuses_while_state_file_exists_even_when_session_is_active(self) -> None:
        state_file = self.base / "existing-state.json"
        original = json.dumps({"reused": False, "sshd_unit": "sandyard-test-sshd-1-22222.service"}) + "\n"
        state_file.write_text(original, encoding="utf-8")

        with mock.patch.object(user_login, "has_active_user_session", return_value=True):
            with self.assertRaises(RuntimeError) as ctx:
                user_login.main(["start", "--state", str(state_file)])
        self.assertIn("already exists", str(ctx.exception))
        # Must not overwrite the kept state file with {"reused": true}.
        self.assertEqual(state_file.read_text(encoding="utf-8"), original)

    def test_stop_without_session_id_ends_only_sessions_of_unit_or_ssh_pid(self) -> None:
        tmpdir = self.base / "sandyard-login-kill9"
        tmpdir.mkdir(mode=0o755)
        sessions: dict[str, dict[str, str]] = {
            "77": {"Class": "user", "Type": "tty", "State": "active", "Leader": "66001"},
            "88": {"Class": "user", "Type": "tty", "State": "active", "Leader": "99001"},
        }
        terminated: list[str] = []

        def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["systemctl", "show"] and "MainPID" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "66000\n", "")
            if cmd[:2] == ["loginctl", "show-user"]:
                return subprocess.CompletedProcess(cmd, 0, " ".join(sessions.keys()) + "\n", "")
            if cmd[:2] == ["loginctl", "show-session"]:
                sid = cmd[2]
                if sid not in sessions:
                    return subprocess.CompletedProcess(cmd, 1, "", "No such session")
                out = "\n".join(f"{k}={v}" for k, v in sessions[sid].items()) + "\n"
                return subprocess.CompletedProcess(cmd, 0, out, "")
            if cmd[:3] == ["sudo", "loginctl", "terminate-session"]:
                sid = cmd[3]
                terminated.append(sid)
                sessions.pop(sid, None)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        parents = {66001: 66000, 66000: 1, 99001: 99000, 99000: 1}
        handle: dict[str, object] = {
            "reused": False,
            "uid": 9999,
            "tmpdir": str(tmpdir),
            "sshd_unit": "sandyard-test-sshd-1-22222.service",
            "session_id": None,
            "before_sids": [],
            "ssh_pid": 42424,
            "keeper_pid": None,
        }
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(user_login, "run_cmd", fake_run))
            stack.enter_context(mock.patch.object(user_login, "_pid_parent", lambda p: parents.get(p)))
            stack.enter_context(mock.patch.object(user_login, "_pid_cgroup", lambda _p: ""))
            stack.enter_context(mock.patch.object(user_login, "_terminate_pid"))
            stack.enter_context(mock.patch.object(user_login.time, "sleep"))
            user_login.stop_session(handle)

        self.assertEqual(terminated, ["77"])
        self.assertIn("88", sessions)
        self.assertFalse(tmpdir.exists())

    def test_stop_records_error_and_keeps_state_file_when_systemctl_stop_is_refused(self) -> None:
        tmpdir = self.base / "sandyard-login-stopfail"
        tmpdir.mkdir(mode=0o755)
        state_file = self.base / "stopfail-state.json"
        handle: dict[str, object] = {
            "reused": False,
            "uid": 9999,
            "user": "alice",
            "port": 22224,
            "tmpdir": str(tmpdir),
            "sshd_unit": "sandyard-test-sshd-1-22224.service",
            "session_id": None,
            "before_sids": None,
            "marker_log": str(tmpdir / "marker.log"),
            "ssh_pid": None,
            "keeper_pid": None,
        }
        user_login._write_state_file(state_file, handle)

        def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["sudo", "systemctl", "stop"]:
                return subprocess.CompletedProcess(cmd, 1, "", "Access denied")
            if cmd[:2] == ["systemctl", "show"]:
                return subprocess.CompletedProcess(cmd, 0, "LoadState=loaded\nActiveState=active\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(user_login, "run_cmd", fake_run):
            with self.assertRaises(RuntimeError) as ctx:
                user_login.main(["stop", "--state", str(state_file)])
        self.assertIn("Access denied", str(ctx.exception))
        self.assertFalse(tmpdir.exists())
        self.assertTrue(state_file.is_file())

    def test_start_keeps_state_file_when_cleanup_after_failure_also_fails(self) -> None:
        state_file = self.base / "failed-cleanup-state.json"

        def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["loginctl", "show-user"]:
                return subprocess.CompletedProcess(cmd, 0, "\n", "")
            if cmd[0] == "ssh-keygen":
                key_path = Path(cmd[cmd.index("-f") + 1])
                key_path.write_text("PRIVATE\n", encoding="utf-8")
                key_path.with_suffix(".pub").write_text("ssh-ed25519 AAAA test\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["sudo", "systemd-run"]:
                return subprocess.CompletedProcess(cmd, 1, "", "unit start failed")
            if cmd[:3] == ["sudo", "systemctl", "stop"]:
                return subprocess.CompletedProcess(cmd, 1, "", "stop refused")
            if cmd[:2] == ["systemctl", "show"]:
                return subprocess.CompletedProcess(cmd, 0, "LoadState=loaded\nActiveState=active\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(user_login, "run_cmd", fake_run))
            stack.enter_context(mock.patch.object(user_login, "find_sshd_binary", return_value="/usr/sbin/sshd"))
            stack.enter_context(mock.patch.object(user_login, "pick_free_loopback_port", return_value=22225))
            with self.assertRaises(RuntimeError) as ctx:
                user_login.start_session(
                    detached=True, user="alice", uid=9999, base_dir=self.base, state_path=state_file
                )
        self.assertIn("stop refused", str(ctx.exception))
        # Cleanup failed, so the state file must stay for a later stop --state retry.
        self.assertTrue(state_file.is_file())

    def test_stop_discovers_session_before_ending_ssh_and_waits_through_closing(self) -> None:
        tmpdir = self.base / "sandyard-login-closing-leader"
        tmpdir.mkdir(mode=0o755)
        ssh_killed = False
        closing_polls = 2
        sessions: dict[str, dict[str, str]] = {
            "77": {"Class": "user", "Type": "tty", "State": "active", "Leader": "66001"},
        }
        events: list[str] = []

        def fake_terminate_pid(pid: int | None) -> None:
            nonlocal ssh_killed
            events.append(f"kill:{pid}")
            if pid == 42424:
                ssh_killed = True
                # Once ssh is killed, the leader exits so /proc/66001 is gone while session stays closing.
                sessions["77"]["State"] = "closing"

        def fake_parent(pid: int) -> int | None:
            if ssh_killed and pid == 66001:
                return None
            return {66001: 66000, 66000: 1}.get(pid)

        def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            nonlocal closing_polls
            if cmd[:2] == ["systemctl", "show"] and "MainPID" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "66000\n", "")
            if cmd[:2] == ["loginctl", "show-user"]:
                return subprocess.CompletedProcess(cmd, 0, " ".join(sessions.keys()) + "\n", "")
            if cmd[:2] == ["loginctl", "show-session"]:
                sid = cmd[2]
                if sid not in sessions:
                    return subprocess.CompletedProcess(cmd, 1, "", "No such session")
                if sessions[sid]["State"] == "closing" and "terminate:77" in events:
                    closing_polls -= 1
                    if closing_polls <= 0:
                        del sessions[sid]
                        return subprocess.CompletedProcess(cmd, 1, "", "No such session")
                out = "\n".join(f"{k}={v}" for k, v in sessions[sid].items()) + "\n"
                return subprocess.CompletedProcess(cmd, 0, out, "")
            if cmd[:3] == ["sudo", "loginctl", "terminate-session"]:
                events.append(f"terminate:{cmd[3]}")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        handle: dict[str, object] = {
            "reused": False,
            "boot_id": "boot-same",
            "uid": 9999,
            "tmpdir": str(tmpdir),
            "sshd_unit": "sandyard-test-sshd-1-22226.service",
            "session_id": None,
            "before_sids": [],
            "ssh_pid": 42424,
            "keeper_pid": None,
        }
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(user_login, "_boot_id", return_value="boot-same"))
            stack.enter_context(mock.patch.object(user_login, "run_cmd", fake_run))
            stack.enter_context(mock.patch.object(user_login, "_pid_parent", fake_parent))
            stack.enter_context(mock.patch.object(user_login, "_pid_cgroup", lambda _p: ""))
            stack.enter_context(mock.patch.object(user_login, "_terminate_pid", fake_terminate_pid))
            stack.enter_context(mock.patch.object(user_login.time, "sleep"))
            user_login.stop_session(handle)

        self.assertIn("kill:42424", events)
        self.assertIn("terminate:77", events)
        self.assertEqual(sessions, {})
        self.assertFalse(tmpdir.exists())

    def test_stop_skips_pids_and_sessions_after_reboot_when_boot_id_differs(self) -> None:
        tmpdir = self.base / "sandyard-login-old-boot"
        tmpdir.mkdir(mode=0o755)
        killed: list[int | None] = []
        terminated_sessions: list[str] = []

        def fake_run(cmd: list[str], **_opts) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["sudo", "loginctl", "terminate-session"]:
                terminated_sessions.append(cmd[3])
            return subprocess.CompletedProcess(cmd, 0, "", "")

        handle: dict[str, object] = {
            "reused": False,
            "boot_id": "boot-old",
            "uid": 9999,
            "tmpdir": str(tmpdir),
            "sshd_unit": "sandyard-test-sshd-1-22227.service",
            "session_id": "42",
            "before_sids": [],
            "ssh_pid": 42424,
            "keeper_pid": 42425,
        }
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(user_login, "_boot_id", return_value="boot-new"))
            stack.enter_context(mock.patch.object(user_login, "run_cmd", fake_run))
            stack.enter_context(mock.patch.object(user_login, "_terminate_pid", lambda p: killed.append(p)))
            user_login.stop_session(handle)

        self.assertEqual(killed, [])
        self.assertEqual(terminated_sessions, [])
        self.assertFalse(tmpdir.exists())

    def test_stop_reports_clear_error_on_damaged_state_file_without_removing_it(self) -> None:
        state_file = self.base / "damaged-state.json"
        state_file.write_text("{truncated", encoding="utf-8")
        with self.assertRaises(RuntimeError) as ctx:
            user_login.main(["stop", "--state", str(state_file)])
        msg = str(ctx.exception)
        self.assertIn("damaged state file", msg)
        self.assertIn("sandyard-test-sshd-*", msg)
        self.assertIn("/run/sandyard-login-*", msg)
        self.assertIn("loginctl", msg)
        self.assertTrue(state_file.is_file())

    def test_cli_check_requires_bus_and_active_user_session_separately(self) -> None:
        orig_is_socket = Path.is_socket
        with mock.patch.object(Path, "is_socket", lambda p: False if str(p) == "/run/user/8888/bus" else orig_is_socket(p)):
            with mock.patch.object(user_login, "has_active_user_session", return_value=True):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = user_login.main(["check", "--uid", "8888"])
                self.assertEqual(rc, 1)
                self.assertIn("missing user D-Bus socket", err.getvalue())

        with mock.patch.object(Path, "is_socket", lambda p: True if str(p) == "/run/user/8888/bus" else orig_is_socket(p)):
            with mock.patch.object(user_login, "has_active_user_session", return_value=False):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = user_login.main(["check", "--uid", "8888"])
                self.assertEqual(rc, 1)
                self.assertIn("no active Class=user session", err.getvalue())

            with mock.patch.object(user_login, "has_active_user_session", return_value=True):
                self.assertEqual(user_login.main(["check", "--uid", "8888"]), 0)


class DebianSessionTests(unittest.TestCase):
    """The parts of debian_session.py that need no throwaway machine."""

    def test_the_user_bus_is_checked_before_installation_without_an_inherited_address(self) -> None:
        session = debian_session
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.multiple(session, PLACE=Path(folder) / "place", RUNTIME=Path(folder),
                                lingers=lambda: False, manager=lambda: "active"),
            mock.patch.object(session, "answer_of", return_value="install ok installed") as package,
            mock.patch.dict(os.environ, DBUS_SESSION_BUS_ADDRESS="unix:path=/made-up"),
            mock.patch.object(session, "without_kvm", side_effect=RuntimeError("past the checks")),
            mock.patch.object(session, "quiet") as quiet,
            mock.patch.object(session, "say") as say,
        ):
            quiet.return_value = subprocess.CompletedProcess([], 1, "", "No such file or directory")
            with self.assertRaisesRegex(session.Problem, "missing prerequisite.*user bus"):
                session.before_restart(Path("unused"))
            self.assertFalse(session.PLACE.exists())
            package.assert_called_once_with("dpkg-query", "--show", "--showformat=${Status}", "dbus-user-session")
            say.assert_any_call("before installation: dbus-user-session install ok installed")
            self.assertEqual(quiet.call_args.args[:2], ("/usr/bin/busctl", "--user"))
            self.assertEqual(quiet.call_args.kwargs["env"], {"XDG_RUNTIME_DIR": folder})
            quiet.return_value = subprocess.CompletedProcess([], 0, 's "257"', "")
            with self.assertRaisesRegex(RuntimeError, "past the checks"):
                session.before_restart(Path("unused"))
            say.assert_any_call("before installation: the systemd user manager answered on the user bus")

    def test_no_login_is_no_evidence_of_a_missing_bus(self) -> None:
        session = debian_session
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.multiple(session, PLACE=Path(folder) / "place", RUNTIME=Path(folder),
                                lingers=lambda: False, manager=lambda: "inactive"),
            mock.patch.object(session, "answer_of", return_value=None),
            mock.patch.object(session, "without_kvm", side_effect=RuntimeError("past the checks")),
            mock.patch.object(session, "quiet") as quiet,
            mock.patch.object(session, "say") as say,
        ):
            with self.assertRaisesRegex(RuntimeError, "past the checks"):
                session.before_restart(Path("unused"))
            quiet.assert_not_called()
            say.assert_any_call("before installation: dbus-user-session not reported by dpkg-query")
            say.assert_any_call("before installation: no active user manager, checking the bus at login")
            login = session.Login.__new__(session.Login)
            login.desktop = False
            # Even an existing socket name does not show that the bus answers.
            (session.RUNTIME / "bus").touch()
            active = [{"Type": "tty", "State": "active", "Id": "1", "Service": "sshd", "Class": "user"}]
            quiet.return_value = subprocess.CompletedProcess([], 1, "", "No such file or directory")
            with mock.patch.object(session, "logins", return_value=active), mock.patch.object(session, "manager", return_value="active"):
                with self.assertRaisesRegex(session.Problem, "missing prerequisite.*user bus"):
                    login.wait()

    def test_the_files_are_named_before_the_installation(self) -> None:
        session = debian_session
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.multiple(session, PLACE=Path(folder) / "place", lingers=lambda: False, manager=lambda: "inactive",
                                answer_of=lambda *_words: "", without_kvm=lambda: None, say=lambda _words: None),
            mock.patch.object(session, "tests_tree", return_value="7" * 40) as tree,
            mock.patch.object(session, "must", side_effect=RuntimeError("the installation")),
        ):
            with self.assertRaisesRegex(RuntimeError, "the installation"):
                session.before_restart(Path("unused"))
            tree.assert_called_once_with()

    def test_only_a_throwaway_debian_13_machine_may_be_used_up(self) -> None:
        here = {"GITHUB_ACTIONS": "true"}
        debian = 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nVERSION_ID="13"\nID=debian\n'
        self.assertIsNone(debian_session.why_not_here(here, debian, "kvm"))
        for environ, system, virtual, reason in (
            ({}, debian, "kvm", "GITHUB_ACTIONS"),
            ({"GITHUB_ACTIONS": "1"}, debian, "kvm", "GITHUB_ACTIONS"),
            (here, debian.replace("13", "12"), "kvm", "Debian 13"),
            (here, debian.replace("ID=debian", "ID=another\nID_LIKE=debian"), "kvm", "Debian 13"),
            (here, "", "kvm", "Debian 13"),
            (here, debian, "none", "virtual machine"),
            (here, debian, "", "virtual machine"),
        ):
            with self.subTest(environ=environ, system=system, virtual=virtual):
                self.assertIn(reason, debian_session.why_not_here(environ, system, virtual) or "")

    @staticmethod
    def instead_of(answers: dict[str, tuple[int, str, str] | None]) -> object:
        """Every program answers from this table, by its first words. None: it is not there."""
        def quiet(*command: object, **_: object) -> subprocess.CompletedProcess:
            line = " ".join(map(str, command))
            answer = next(answer for words, answer in answers.items() if line.startswith(words))
            if answer is None:
                raise FileNotFoundError(line)
            return subprocess.CompletedProcess(line, *answer)

        return mock.patch.object(debian_session, "quiet", quiet)

    def test_a_program_that_fails_is_no_yes(self) -> None:
        debian = 'VERSION_ID="13"\nID=debian\n'
        virtual, sudo = "/usr/bin/systemd-detect-virt --vm", "sudo -n true"
        good = {virtual: (0, "kvm\n", ""), sudo: (0, "", "")}
        for changed, reason in (
            ({}, None),
            ({virtual: (1, "kvm\n", "")}, "virtual machine"),
            ({virtual: None}, "virtual machine"),
            ({sudo: (1, "", "sudo: a password is required\n")}, "sudo"),
            ({sudo: None}, "sudo"),
        ):
            said = io.StringIO()
            with (
                self.subTest(changed=changed),
                self.instead_of(good | changed),
                mock.patch.dict(os.environ, GITHUB_ACTIONS="true"),
                mock.patch.object(debian_session, "read", return_value=debian),
                contextlib.redirect_stderr(said),
            ):
                if reason is None:
                    debian_session.a_machine_to_throw_away()
                    continue
                with self.assertRaises(SystemExit) as refused:
                    debian_session.a_machine_to_throw_away()
                self.assertEqual(refused.exception.code, 2)
                self.assertIn("Refusing to run on this computer", said.getvalue())
                self.assertIn(reason, said.getvalue())

    def test_a_session_is_left_out_only_when_it_has_ended(self) -> None:
        me = debian_session.ME
        table = {
            "loginctl list-sessions": (0, "1 x\n2 x\n3 x\n4 x\n5 x\n", ""),
            "loginctl show-session 1": (0, f"Name={me}\nClass=user\n", ""),
            "loginctl show-session 2": (0, f"Name={me}\nClass=manager\n", ""),
            "loginctl show-session 3": (0, f"Name={me}\nClass=background\n", ""),
            "loginctl show-session 4": (0, "Name=another-user\nClass=user\n", ""),
            "loginctl show-session 5": (1, "", "Failed to get path for session '5': No session '5' known\n"),
        }
        with self.instead_of(table):
            self.assertEqual([s["Class"] for s in debian_session.sessions()], ["user", "background"])
            self.assertEqual(len(debian_session.logins()), 1)
        for answer in ((1, "", "Failed to get path for session '1': Connection timed out\n"), (1, "", ""), (0, "", "")):
            changed = table | {"loginctl show-session 1": answer}
            with self.subTest(answer=answer), self.instead_of(changed), self.assertRaises(debian_session.Problem):
                debian_session.sessions()

    def test_the_search_in_git_stops_at_every_copy_that_it_cannot_read(self) -> None:
        git = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0"]
        with tempfile.TemporaryDirectory() as folder:
            owner = debian_session.Owner(Path(folder), "none", "marker")
            copy = owner.data / "yards/yard-1/copy-a"
            copy.mkdir(parents=True)
            copy.with_name("copy-a.json").write_text("{}")
            self.assertEqual(debian_session.copies(owner), [copy])
            # An ordinary folder, also when a folder above it is a repository.
            subprocess.run([*git, "init", "-q", "--template=", folder], check=True)
            with self.assertRaises(debian_session.Problem):
                debian_session.objects_of(copy)
            subprocess.run([*git, "init", "-q", "--template=", copy], check=True)
            write = [*git, "-C", copy, "--git-dir=.git", "hash-object", "-w", "--stdin"]
            made = subprocess.run(write, input=b"the marker", check=True, capture_output=True).stdout.decode().strip()
            self.assertIn(b"the marker", debian_session.objects_of(copy))
            # Git only complains about an object that it cannot read, and ends with 0.
            file = copy / ".git/objects" / made[:2] / made[2:]
            file.chmod(0o600)
            file.write_bytes(b"broken")
            with self.assertRaises(debian_session.Problem):
                debian_session.objects_of(copy)

    def test_every_part_refuses_on_an_ordinary_computer(self) -> None:
        env = {name: value for name, value in os.environ.items() if name != "GITHUB_ACTIONS"}
        for words in (["no-logins"], ["before-restart", "nothing.tar.gz"], ["after-restart"]):
            done = subprocess.run([sys.executable, "-B", str(SESSION_SCRIPT), *words], env=env, capture_output=True, text=True)
            self.assertEqual((done.returncode, done.stdout), (2, ""), words)
            self.assertIn("Refusing to run on this computer", done.stderr)

    def test_the_search_finds_a_key_in_every_form(self) -> None:
        # Put together here, because the search before a publication stops at everything like a key.
        key = "-".join(("sk", "0123456789abcdef", "madeup", "key"))
        for before in (b"", b"a", b"ab", b"abc"):
            text = before + key.encode() + b" and more"
            for content in (text, text[: len(before) + 14], base64.b64encode(text), base64.urlsafe_b64encode(text), text.hex().encode()):
                self.assertTrue(any(form in content for form in debian_session.forms(key)), content)
        other = b"-".join((b"sk", b"another", b"key", b"of", b"somebody"))
        for content in (other, base64.b64encode(other), other.hex().encode()):
            self.assertFalse(any(form in content for form in debian_session.forms(key)), content)

    def test_build_session_result_and_installed_binary_info(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cur = Path(folder)
            sandyard = cur / "sandyard"
            wall = cur / "sandyard-wall"
            sandyard.write_text(
                "#!/bin/sh\n"
                '[ -n "$HOME" ] || { echo "sandyard: refused: internal-error: HOME environment variable is not set" >&2; exit 1; }\n'
                "echo 'sandyard 0.4.0 (source 0123456789ab)'\n",
                encoding="utf-8",
            )
            sandyard.chmod(0o755)
            wall.write_bytes(b"wall-bytes")
            wall.chmod(0o755)
            self.assertEqual(release_run.read_sandyard_version(sandyard), ("0.4.0", "0123456789ab"))
            info = debian_session.installed_binary_info(cur)
            self.assertEqual(info["version"], "0.4.0")
            self.assertEqual(info["source"], "0123456789ab")
            self.assertEqual(info["sandyard_sha256"], hashlib.sha256(sandyard.read_bytes()).hexdigest())
            self.assertEqual(info["sandyard_wall_sha256"], hashlib.sha256(b"wall-bytes").hexdigest())

            # A program from between two releases says so, and a word that nobody knows is refused.
            good = sandyard.read_text(encoding="utf-8")
            sandyard.write_text(good.replace("0.4.0", "0.4.0-dev"), encoding="utf-8")
            self.assertEqual(release_run.read_sandyard_version(sandyard), ("0.4.0-dev", "0123456789ab"))
            self.assertEqual(debian_session.installed_binary_info(cur)["version"], "0.4.0-dev")
            # Neither release check may count a label, a changed checkout or a commit as a clean source.
            for suffix in ("", " (source unknown)", " (source 0123456789ab, changed)", " (source 0123456789a)",
                           " (source gggggggggggg)", " (0123456789ab)"):
                sandyard.write_text(good.replace(" (source 0123456789ab)", suffix), encoding="utf-8")
                with self.subTest(reader="run", suffix=suffix):
                    self.assertEqual(release_run.read_sandyard_version(sandyard), ("", ""))
                with self.subTest(reader="debian_session", suffix=suffix):
                    with self.assertRaisesRegex(debian_session.Problem, "unexpected sandyard --version output"):
                        debian_session.installed_binary_info(cur)
            sandyard.write_text(good.replace("0.4.0", "0.4.0-other"), encoding="utf-8")
            self.assertEqual(release_run.read_sandyard_version(sandyard), ("", ""))
            with self.assertRaises(debian_session.Problem):
                debian_session.installed_binary_info(cur)

            res = debian_session.build_session_result(
                info,
                os_release='PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n',
                kernel="6.12.122+deb13-amd64",
                desktop=False,
                when="2026-12-22T22:00:00Z",
            )
            self.assertEqual(res["script"], "tests/release/debian_session.py")
            self.assertEqual(res["result"], "passed")
            self.assertEqual(res["os_id"], "debian")
            self.assertEqual(res["os_version_id"], "13")
            self.assertEqual(res["kind"], "server")
            self.assertEqual(res["checks"], ["logout", "linger", "restart", "encryption"])

    def test_after_the_restart_only_the_build_from_before_counts(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)

            def build(name: str, source: str) -> Path:
                place = base / name
                place.mkdir()
                (place / "sandyard").write_text(f"#!/bin/sh\necho 'sandyard 0.5.0 (source {source})'\n", encoding="utf-8")
                (place / "sandyard").chmod(0o755)
                (place / "sandyard-wall").write_bytes(b"the same wall helper")
                return place

            # Two builds that fit together: only the source ID is another one.
            first, second = build("v.first", "0123456789ab"), build("v.second", "ba9876543210")
            launcher = base / "sandyard"
            launcher.symlink_to(first / "sandyard")
            place = base / "debian-session"
            place.mkdir()
            state = {"boot": "before", "keys": {}, "marker": "marker",
                     **debian_session.installed_binary_info(first)}
            (place / "state.json").write_text(json.dumps(state), encoding="utf-8")

            def nothing_may_start() -> None:
                raise AssertionError("the second half has started")

            with mock.patch.multiple(debian_session, SANDYARD=launcher, PLACE=place, boot=lambda: "after",
                                     without_kvm=lambda: None, start_server=nothing_may_start), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(debian_session.the_same_installation(state),
                                 debian_session.installed_binary_info(first))
                launcher.unlink()
                launcher.symlink_to(second / "sandyard")
                for part in (lambda: debian_session.the_same_installation(state), debian_session.after_restart):
                    with self.assertRaisesRegex(debian_session.Problem,
                                                "^another Sandyard is installed than before the restart: "):
                        part()
                # The change comes after the first check: the end writes no success.
                success = base / "success.json"
                with mock.patch.object(debian_session, "read", return_value='ID=debian\nVERSION_ID="13"\n'), \
                        self.assertRaisesRegex(debian_session.Problem, "^another Sandyard is installed "):
                    debian_session.write_session_result(state, success)
                self.assertFalse(success.exists())
                # Control: with the build from before, the success is written for it.
                launcher.unlink()
                launcher.symlink_to(first / "sandyard")
                with mock.patch.object(debian_session, "read", return_value='ID=debian\nVERSION_ID="13"\n'):
                    debian_session.write_session_result(state, success)
                written = json.loads(success.read_text(encoding="utf-8"))
                self.assertEqual((written["result"], written["source"], written["sandyard_sha256"]),
                                 ("passed", "0123456789ab", state["sandyard_sha256"]))


class MultiSystemReleaseTests(unittest.TestCase):
    """Multi-system --auto, Debian session evidence, and whole-page comparisons."""

    SETUP_ROW = "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on"
    INSTALL_ROW = "Installation works without Rust for a fresh Ubuntu user and in an empty Arch home"
    COMMON_ROW = "Auto req one"
    PERSON_ROW = "Person req one"

    MULTI_TABLE = (
        "requirement\ttests\tenv\n"
        f"{SETUP_ROW}\tsetup::setup_and_remove\tbefore_setup\n"
        f"{INSTALL_ROW}\tinstall::a_fresh_user_installs_runs_a_yard_and_removes\tbefore_setup,install\n"
        f"{COMMON_ROW}\tfoo::test_one,foo::test_two\tdoor\n"
        f"{PERSON_ROW}\tneeds a person: real sign-in\t\n"
    )

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="test-multi-release-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = make_fixture_repo(self.base)
        self.table = self.base / "multi-requirements.tsv"
        self.table.write_text(self.MULTI_TABLE, encoding="utf-8")
        self.ubuntu = write_os_release(self.base / "ubuntu-release")
        self.commit = head(self.repo)
        self.source = release.source_of(self.repo, "HEAD")[:12]
        self.tree = head(self.repo, "HEAD^{tree}")
        self.person = write_person(
            self.base / "person.toml",
            [
                {
                    "requirement": self.PERSON_ROW,
                    "result": "passed",
                    "date": "2026-12-22",
                    "machine": "Ubuntu 24.04 x86_64",
                    "checksum": SANDYARD_SHA,
                    "seen": "Signed in via browser link and kept across restarts.",
                }
            ],
        )

    def write_system_auto(
        self,
        name: str,
        *,
        system: str,
        os_id: str,
        os_version_id: str,
        desktop_check: str,
        kernel: str,
        when: str,
        source: str | None = None,
        version: str | None = VERSION,
        sandyard_sha: str = SANDYARD_SHA,
        wall_sha: str = WALL_SHA,
        rows: list[dict[str, object]] | None = None,
    ) -> Path:
        if rows is None:
            not_here = release_run.not_on_system(os_id)
            counterparts = release_run.test_counterparts(os_id)
            install_test = counterparts.get(
                "install::a_fresh_user_installs_runs_a_yard_and_removes",
                "install::a_fresh_user_installs_runs_a_yard_and_removes",
            )
            setup_entry: dict[str, object]
            if self.SETUP_ROW in not_here:
                reason = f"not on this system: {not_here[self.SETUP_ROW]}"
                setup_entry = {
                    "requirement": self.SETUP_ROW,
                    "result": "not_on_system",
                    "tests": [],
                    "test_build": [],
                    "detail": reason,
                    "seconds": 0.0,
                }
            else:
                setup_entry = {
                    "requirement": self.SETUP_ROW,
                    "result": "passed",
                    "tests": ["setup::setup_and_remove"],
                    "test_build": [],
                    "detail": "passed",
                    "seconds": 1.0,
                }
            rows = [
                setup_entry,
                {
                    "requirement": self.INSTALL_ROW,
                    "result": "passed",
                    "tests": [install_test],
                    "test_build": [],
                    "detail": "passed",
                    "seconds": 2.0,
                },
                {
                    "requirement": self.COMMON_ROW,
                    "result": "passed",
                    "tests": ["foo::test_one", "foo::test_two"],
                    "test_build": ["foo::test_one"],
                    "detail": "passed",
                    "seconds": 0.5,
                },
                {
                    "requirement": self.PERSON_ROW,
                    "result": "needs_person",
                    "tests": [],
                    "test_build": [],
                    "detail": "needs a person: real sign-in",
                    "seconds": 0.0,
                },
            ]
        payload: dict[str, object] = {
            "format_version": 1,
            "system": system,
            "os_id": os_id,
            "os_version_id": os_version_id,
            "kernel": kernel,
            "arch": "x86_64",
            "desktop_check": desktop_check,
            "time": when,
            "sandyard_sha256": sandyard_sha,
            "sandyard_wall_sha256": wall_sha,
            "archive_sha256": archive_of(self.repo),
            "tests_tree": self.tree,
            "results": seen(rows),
        }
        if source is not None:
            payload["source"] = source
        if version is not None:
            payload["version"] = version
        path = self.base / name
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def write_session(
        self,
        name: str,
        *,
        kind: str,
        when: str,
        result: str = "passed",
        script: str = "tests/release/debian_session.py",
        os_id: str = "debian",
        os_version_id: str = "13",
        source: str | None = None,
        version: str = VERSION,
        sandyard_sha: str = SANDYARD_SHA,
        wall_sha: str = WALL_SHA,
        checks: list[str] | None = None,
    ) -> Path:
        payload = {
            "format_version": 1,
            "script": script,
            "result": result,
            "system": "Debian GNU/Linux 13 (trixie)",
            "os_id": os_id,
            "os_version_id": os_version_id,
            "kind": kind,
            "kernel": "6.12.122+deb13-amd64",
            "time": when,
            "version": version,
            "source": self.source if source is None else source,
            "tests_tree": self.tree,
            "sandyard_sha256": sandyard_sha,
            "sandyard_wall_sha256": wall_sha,
            "checks": ["logout", "linger", "restart", "encryption"] if checks is None else checks,
        }
        path = self.base / name
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def five_system_files(self) -> tuple[list[Path], list[Path]]:
        autos = [
            self.write_system_auto(
                "arch.json",
                system="Arch Linux",
                os_id="arch",
                os_version_id="",
                desktop_check="desktop checked",
                kernel="6.12.10-arch1-1",
                when="2026-12-22T21:00:00Z",
                source=self.source,
            ),
            self.write_system_auto(
                "debian-desktop.json",
                system="Debian GNU/Linux 13 (trixie)",
                os_id="debian",
                os_version_id="13",
                desktop_check="desktop checked",
                kernel="6.12.122+deb13-amd64",
                when="2026-12-22T21:10:00Z",
                source=self.source,
            ),
            self.write_system_auto(
                "debian-server.json",
                system="Debian GNU/Linux 13 (trixie)",
                os_id="debian",
                os_version_id="13",
                desktop_check="desktop not checked",
                kernel="6.12.122+deb13-amd64",
                when="2026-12-22T21:20:00Z",
                source=self.source,
            ),
            self.write_system_auto(
                "ubuntu-24.json",
                system="Ubuntu 24.04.2 LTS",
                os_id="ubuntu",
                os_version_id="24.04",
                desktop_check="desktop not checked",
                kernel="6.8.0-55-generic",
                when="2026-12-22T21:30:00Z",
                source=self.source,
            ),
            self.write_system_auto(
                "ubuntu-26.json",
                system="Ubuntu 26.04 LTS",
                os_id="ubuntu",
                os_version_id="26.04",
                desktop_check="desktop not checked",
                kernel="6.14.0-10-generic",
                when="2026-12-22T21:40:00Z",
                source=self.source,
            ),
        ]
        sessions = [
            self.write_session("session-desktop.json", kind="desktop", when="2026-12-22T21:15:00Z"),
            self.write_session("session-server.json", kind="server", when="2026-12-22T21:25:00Z"),
        ]
        return autos, sessions

    def test_single_file_page_unchanged_word_for_word(self) -> None:
        few_systems(self)
        few_sessions(self)
        auto = write_auto(self.base / "single-auto.json")
        person = write_person(self.base / "single-person.toml", default_person_rows())
        out = self.base / "out-single"
        code = release.run_release(
            repo=self.repo,
            expected_commit=self.commit,
            table_path=self.repo / "tests" / "release" / "requirements.tsv",
            auto_path=auto,
            person_path=person,
            out_dir=out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (out / PAGE_NAME).read_text(encoding="utf-8")
        arc_sha = hashlib.sha256((out / release.ARCHIVE_NAME).read_bytes()).hexdigest()
        install_sha = hashlib.sha256((out / "install.sh").read_bytes()).hexdigest()
        build_os = release.detect_os(self.ubuntu)
        known_lines = "\n".join(
            f"- [{title}]({release.DOCS_URL}{href}) — {summary}"
            for title, href, summary in release.KNOWN_LIMITS
        )
        expected = (
            f"# Sandyard {VERSION}\n\n"
            f"Sandyard {VERSION} is a Linux launcher that runs an autonomous coding agent inside an isolated "
            "workspace (a yard) with its own copy of your Git project. "
            "The yard hides your home folder. The agent can use servers on your list "
            "and routes you enable for keys and pushing. Sandyard checks free disk space and sets memory, process, CPU "
            "and time limits with no virtual machine and no extra user account. "
            "Built-in presets cover Claude Code, Codex, Grok Build, and OMP, and you review and land the agent's commits "
            "onto your branch yourself with `sandyard diff` and `sandyard land`.\n\n"
            "The agent can send your Git history and its own subscription sign-in to an allowed server. "
            "Yards share your kernel and account. Low disk space can stop a run, but a yard can still fill the disk.\n\n"
            "## Try it\n\n"
            f"First [install the prerequisites]({release.DOCS_URL}install.md#what-you-need). "
            "In an empty folder, as your own user, install the latest release and check it:\n\n"
            f"```sh\n{release.INSTALL_COMMAND}\n```\n\n"
            "After a successful install, run these commands in the same terminal. "
            "On Ubuntu, repeat `sandyard setup` after every Sandyard update.\n\n"
            '```sh\nexport PATH="$HOME/.local/bin:$PATH"\n'
            'if grep -qxE "ID=[\\"\']?ubuntu[\\"\']?" /etc/os-release; then sandyard setup; fi\n'
            "sandyard check\n```\n\n"
            "In a Git project on a branch with a commit, preview the access Claude Code would get.\n\n"
            "```sh\nsandyard run --dry-run claude\n```\n\n"
            "Unattended use is still being tested. Before you rely on it to protect secrets or isolate untrusted code, "
            f"read the [README]({release.README_URL}), the [Guide]({release.DOCS_URL}guide.md) and the [limits]({release.DOCS_URL}limits.md).\n\n"
            "## Systems\n\n"
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 "
            "(with `bubblewrap`, Git 2.43 or newer, `systemd --user`, pinned `nono` 0.83.0, and pinned `pixi` 0.87.0).\n"
            "- **No automatic tests for this release on:** Arch, Omarchy, Debian 13 (desktop), Debian 13 (server), Ubuntu 26.04.\n"
            f"- **Archive built on:** {build_os.pretty} (kernel `{build_os.kernel}`, `{build_os.arch}`), "
            f"reproduced byte-for-byte in two fresh checkouts of commit `{self.commit[:12]}`.\n"
            "- **Automated checks run on:** Ubuntu 24.04.2 LTS (kernel `6.8.0-55-generic`) at `2026-12-14T06:00:00Z`.\n"
            "- **Person checks run on:** Ubuntu 24.04 x86_64, Arch Linux x86_64.\n\n"
            "## Verification results\n\n"
            "All 4 requirements passed.\n\n"
            "Some tests do not start `sandyard`. They check one part of it alone, such as the list of "
            "servers or the walls, with a test program built from Sandyard's source code.\n\n"
            "**Sign-in:** renewal of the sign-in: tested.\n\n"
            f"{release.TABLE_WORDS}\n\n"
            "How each requirement was shown stands at the end of this page, under the same number.\n\n"
            "| No. | Requirement | Result |\n"
            "| --- | --- | --- |\n"
            "| 1 | Auto req one | passed |\n"
            "| 2 | Auto req two | passed |\n"
            "| 3 | Person req one | passed, checked by a person |\n"
            "| 4 | Person req two | passed, checked by a person |\n\n"
            "## Checksums (SHA-256)\n\n"
            f"Built from the source with the checksum `{release.source_of(self.repo, 'HEAD')}`. "
            "`sandyard --version` prints its first 12 digits.\n\n"
            f"The source is the public commit with the tag `v{VERSION}`. In a clone of the repository, "
            f"`sh packaging/archive.sh --source v{VERSION}` prints the same checksum. It covers every file that the program "
            "is built from, and no test and no other page.\n\n"
            f"The release was made at commit `{self.commit}` of the development history, which is not published. "
            "The public commit names it in its `Sandyard-source` line.\n\n"
            "| File | SHA-256 |\n"
            "| --- | --- |\n"
            f"| `sandyard-x86_64-linux.tar.gz` | `{arc_sha}` |\n"
            f"| `sandyard` | `{SANDYARD_SHA}` |\n"
            f"| `sandyard-wall` | `{WALL_SHA}` |\n"
            f"| `install.sh` | `{install_sha}` |\n\n"
            f"Required `nono` binary (`v0.83.0`, downloaded and verified by `install.sh`): `{PRETEND_NONO_SHA}`.\n\n"
            f"Required `pixi` binary (`v0.87.0`, downloaded and verified by `install.sh`): `{PRETEND_PIXI_SHA}`.\n\n"
            "## Known limits\n\n"
            f"Every limit is described in full in [Limits of a yard]({release.DOCS_URL}limits.md):\n\n"
            f"{known_lines}\n\n"
            "## How each requirement was shown\n\n"
            "1. `foo::test_one`, `foo::test_two`\n"
            "2. `bar::test_three`\n"
            "3. Person check (2026-12-14, Ubuntu 24.04 x86_64): Signed in via browser link and kept across restarts.\n"
            "4. Person check (2026-12-14, Arch Linux x86_64): Completed eight hours with all break-in checks refused.\n"
        )
        self.assertEqual(page, expected)

    def page_of(self, out_name: str, autos: list[Path], sessions: list[Path]) -> str:
        out = self.base / out_name
        code = release.run_release(
            repo=self.repo,
            expected_commit=self.commit,
            table_path=self.table,
            auto_paths=autos,
            session_paths=sessions,
            person_path=self.person,
            out_dir=out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        return (out / PAGE_NAME).read_text(encoding="utf-8")

    def test_the_table_says_that_a_person_checked_a_row(self) -> None:
        page = self.page_of("out-person", *self.five_system_files())
        self.assertIn(f"\n| 4 | {self.PERSON_ROW} | passed, checked by a person |\n", page)

    def test_the_table_says_that_a_row_of_ubuntu_passed_on_ubuntu(self) -> None:
        few_systems(self)
        few_sessions(self)
        # With one Ubuntu result, only the row itself can say it.
        ubuntu = self.write_system_auto(
            "auto-ubuntu.json",
            system="Ubuntu 24.04.2 LTS",
            os_id="ubuntu",
            os_version_id="24.04",
            desktop_check="desktop not checked",
            kernel="6.8.0-55-generic",
            when="2026-12-22T21:30:00Z",
            source=self.source,
        )
        for name, autos, sessions in (("out-one", [ubuntu], []), ("out-all", *self.five_system_files())):
            with self.subTest(name):
                page = self.page_of(name, autos, sessions)
                self.assertIn(f"\n| 1 | {self.SETUP_ROW} | passed on Ubuntu |\n", page)
                self.assertIn(f"\n| 2 | {self.INSTALL_ROW} | passed |\n", page)

    def test_the_table_says_where_a_row_passed_that_a_system_could_not_run(self) -> None:
        autos, sessions = self.five_system_files()
        reason = "Arch has no such thing"
        for path in autos:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if payload["os_id"] == "arch":
                entry = next(r for r in payload["results"] if r["requirement"] == self.COMMON_ROW)
                entry.update(result="not_on_system", tests=[], test_build=[], detail=f"not on this system: {reason}")
                path.write_text(json.dumps(payload), encoding="utf-8")
        with mock.patch.dict(release_run.NOT_ON_ARCH, {self.COMMON_ROW: reason}):
            page = self.page_of("out-not-arch", autos, sessions)
        self.assertIn(f"\n| 3 | {self.COMMON_ROW} | passed on Debian 13 and Ubuntu, with a test build |\n", page)

    def test_the_table_says_that_a_row_was_shown_with_a_test_build(self) -> None:
        few_systems(self)
        few_sessions(self)
        # COMMON_ROW: one of its two tests has a test build. SETUP_ROW: its only test has one.
        autos, sessions = self.five_system_files()
        ubuntu: list[Path] = []
        for path in autos:
            payload = json.loads(path.read_text(encoding="utf-8"))
            for entry in payload["results"]:
                if entry["requirement"] == self.SETUP_ROW:
                    entry["test_build"] = list(entry["tests"])
            path.write_text(json.dumps(payload), encoding="utf-8")
            if (payload["os_id"], payload["os_version_id"]) == ("ubuntu", "24.04"):
                ubuntu = [path]
        for name, chosen, chosen_sessions in (("out-one", ubuntu, []), ("out-all", autos, sessions)):
            with self.subTest(name):
                page = self.page_of(name, chosen, chosen_sessions)
                self.assertIn(f"\n| 1 | {self.SETUP_ROW} | passed on Ubuntu, with a test build |\n", page)
                self.assertIn(f"\n| 2 | {self.INSTALL_ROW} | passed |\n", page)
                self.assertIn(f"\n| 3 | {self.COMMON_ROW} | passed, with a test build |\n", page)

    def test_a_case_needs_one_system_that_shows_it_and_the_page_names_the_others(self) -> None:
        autos, sessions = self.five_system_files()
        line = "same tenth not reached, smallest gap 173 ms"

        def miss(which: str) -> None:
            for path in autos:
                payload = json.loads(path.read_text(encoding="utf-8"))
                if which in ("all", payload["os_id"]):
                    for entry in payload["results"]:
                        if entry["requirement"] == self.COMMON_ROW:
                            entry["not_shown"] = [line]
                    path.write_text(json.dumps(payload), encoding="utf-8")

        miss("debian")
        page = self.page_of("out-debian-misses", autos, sessions)
        self.assertIn(f"\n| 3 | {self.COMMON_ROW} | passed, with a test build, not in full on every system |\n", page)
        [shown] = [part for part in page.splitlines() if "Not shown on: " in part]
        self.assertEqual(shown.count(f"({line})"), 2, shown)
        self.assertEqual(shown.count("Debian"), 2, shown)
        miss("all")
        with self.assertRaises(release.ReleaseError) as ctx:
            self.page_of("out-all-miss", autos, sessions)
        self.assertIn(f"not shown in full on any tested system ({line}): {self.COMMON_ROW}", str(ctx.exception))

    def test_five_system_page_compared_as_a_whole_and_order_independent(self) -> None:
        autos, sessions = self.five_system_files()
        out = self.base / "out-five"
        code = release.run_release(
            repo=self.repo,
            expected_commit=self.commit,
            table_path=self.table,
            auto_paths=autos,
            session_paths=sessions,
            person_path=self.person,
            out_dir=out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (out / PAGE_NAME).read_text(encoding="utf-8")
        arc_sha = hashlib.sha256((out / release.ARCHIVE_NAME).read_bytes()).hexdigest()
        install_sha = hashlib.sha256((out / "install.sh").read_bytes()).hexdigest()
        build_os = release.detect_os(self.ubuntu)
        known_lines = "\n".join(
            f"- [{title}]({release.DOCS_URL}{href}) — {summary}"
            for title, href, summary in release.KNOWN_LIMITS
        )
        expected = (
            f"# Sandyard {VERSION}\n\n"
            f"Sandyard {VERSION} is a Linux launcher that runs an autonomous coding agent inside an isolated "
            "workspace (a yard) with its own copy of your Git project. "
            "The yard hides your home folder. The agent can use servers on your list "
            "and routes you enable for keys and pushing. Sandyard checks free disk space and sets memory, process, CPU "
            "and time limits with no virtual machine and no extra user account. "
            "Built-in presets cover Claude Code, Codex, Grok Build, and OMP, and you review and land the agent's commits "
            "onto your branch yourself with `sandyard diff` and `sandyard land`.\n\n"
            "The agent can send your Git history and its own subscription sign-in to an allowed server. "
            "Yards share your kernel and account. Low disk space can stop a run, but a yard can still fill the disk.\n\n"
            "## Try it\n\n"
            f"First [install the prerequisites]({release.DOCS_URL}install.md#what-you-need). "
            "In an empty folder, as your own user, install the latest release and check it:\n\n"
            f"```sh\n{release.INSTALL_COMMAND}\n```\n\n"
            "After a successful install, run these commands in the same terminal. "
            "On Ubuntu, repeat `sandyard setup` after every Sandyard update.\n\n"
            '```sh\nexport PATH="$HOME/.local/bin:$PATH"\n'
            'if grep -qxE "ID=[\\"\']?ubuntu[\\"\']?" /etc/os-release; then sandyard setup; fi\n'
            "sandyard check\n```\n\n"
            "In a Git project on a branch with a commit, preview the access Claude Code would get.\n\n"
            "```sh\nsandyard run --dry-run claude\n```\n\n"
            "Unattended use is still being tested. Before you rely on it to protect secrets or isolate untrusted code, "
            f"read the [README]({release.README_URL}), the [Guide]({release.DOCS_URL}guide.md) and the [limits]({release.DOCS_URL}limits.md).\n\n"
            "## Systems\n\n"
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 "
            "(with `bubblewrap`, Git 2.43 or newer, `systemd --user`, pinned `nono` 0.83.0, and pinned `pixi` 0.87.0).\n"
            "- **No automatic tests for this release on:** Omarchy.\n"
            f"- **Archive built on:** {build_os.pretty} (kernel `{build_os.kernel}`, `{build_os.arch}`), "
            f"reproduced byte-for-byte in two fresh checkouts of commit `{self.commit[:12]}`.\n"
            "- **Automated checks by system:**\n"
            "  - **Arch:** Arch Linux, desktop, kernel `6.12.10-arch1-1`, at `2026-12-22T21:00:00Z` (2 passed, 1 not on this system, 1 not checked automatically).\n"
            "  - **Debian 13 (desktop):** Debian GNU/Linux 13 (trixie), desktop, kernel `6.12.122+deb13-amd64`, at `2026-12-22T21:10:00Z` (2 passed, 1 not on this system, 1 not checked automatically).\n"
            "  - **Debian 13 (server):** Debian GNU/Linux 13 (trixie), server, kernel `6.12.122+deb13-amd64`, at `2026-12-22T21:20:00Z` (2 passed, 1 not on this system, 1 not checked automatically).\n"
            "  - **Ubuntu 24.04:** Ubuntu 24.04.2 LTS, server, kernel `6.8.0-55-generic`, at `2026-12-22T21:30:00Z` (3 passed, 0 not on this system, 1 not checked automatically).\n"
            "  - **Ubuntu 26.04:** Ubuntu 26.04 LTS, server, kernel `6.14.0-10-generic`, at `2026-12-22T21:40:00Z` (3 passed, 0 not on this system, 1 not checked automatically).\n"
            "- **Debian 13 session checks (`tests/release/debian_session.py`, logout, linger, restart, encryption):**\n"
            "  - **Debian 13 (desktop):** passed on Debian GNU/Linux 13 (trixie), kernel `6.12.122+deb13-amd64`, at `2026-12-22T21:15:00Z`.\n"
            "  - **Debian 13 (server):** passed on Debian GNU/Linux 13 (trixie), kernel `6.12.122+deb13-amd64`, at `2026-12-22T21:25:00Z`.\n"
            "- **Person checks run on:** Ubuntu 24.04 x86_64.\n\n"
            "## Verification results\n\n"
            "Every automated requirement passed on each applicable tested system listed above, and all 1 person checks passed.\n\n"
            "Some tests do not start `sandyard`. They check one part of it alone, such as the list of "
            "servers or the walls, with a test program built from Sandyard's source code.\n\n"
            "**Sign-in:** renewal of the sign-in: tested.\n\n"
            "**Test build:** the tests marked (test build) in the list at the end put a test build in the "
            "place of the installed `sandyard`, for example to stop it at a chosen step. The checksum below "
            "is not of that build.\n\n"
            f"{release.TABLE_WORDS}\n\n"
            "How each requirement was shown stands at the end of this page, under the same number.\n\n"
            "| No. | Requirement | Result |\n"
            "| --- | --- | --- |\n"
            f"| 1 | {self.SETUP_ROW} | passed on Ubuntu |\n"
            f"| 2 | {self.INSTALL_ROW} | passed |\n"
            f"| 3 | {self.COMMON_ROW} | passed, with a test build |\n"
            f"| 4 | {self.PERSON_ROW} | passed, checked by a person |\n\n"
            "## Checksums (SHA-256)\n\n"
            f"Built from the source with the checksum `{release.source_of(self.repo, 'HEAD')}`. "
            "`sandyard --version` prints its first 12 digits.\n\n"
            f"The source is the public commit with the tag `v{VERSION}`. In a clone of the repository, "
            f"`sh packaging/archive.sh --source v{VERSION}` prints the same checksum. It covers every file that the program "
            "is built from, and no test and no other page.\n\n"
            f"The release was made at commit `{self.commit}` of the development history, which is not published. "
            "The public commit names it in its `Sandyard-source` line.\n\n"
            "| File | SHA-256 |\n"
            "| --- | --- |\n"
            f"| `sandyard-x86_64-linux.tar.gz` | `{arc_sha}` |\n"
            f"| `sandyard` | `{SANDYARD_SHA}` |\n"
            f"| `sandyard-wall` | `{WALL_SHA}` |\n"
            f"| `install.sh` | `{install_sha}` |\n\n"
            f"Required `nono` binary (`v0.83.0`, downloaded and verified by `install.sh`): `{PRETEND_NONO_SHA}`.\n\n"
            f"Required `pixi` binary (`v0.87.0`, downloaded and verified by `install.sh`): `{PRETEND_PIXI_SHA}`.\n\n"
            "## Known limits\n\n"
            f"Every limit is described in full in [Limits of a yard]({release.DOCS_URL}limits.md):\n\n"
            f"{known_lines}\n\n"
            "## How each requirement was shown\n\n"
            "1. Passed on Ubuntu 24.04, Ubuntu 26.04; not on this system on Arch, Debian 13 (desktop), Debian 13 (server). `setup::setup_and_remove`\n"
            "2. `install::a_fresh_user_installs_runs_a_yard_and_removes`; counterparts: `install::arch_empty_home_without_rust_installs_checks_and_runs_a_yard`, `install::debian_empty_home_without_rust_installs_checks_and_runs_a_yard`\n"
            "3. 1 of 2 with a test build. `foo::test_one` (test build), `foo::test_two`\n"
            "4. Person check (2026-12-22, Ubuntu 24.04 x86_64): Signed in via browser link and kept across restarts.\n"
        )
        self.assertEqual(page, expected)

        # CLI with reversed --auto and --session order produces the exact same page.
        out_cli = self.base / "out-five-cli"
        cmd = [
            sys.executable,
            str(RELEASE_SCRIPT),
            "--commit",
            self.commit,
            "--rehearsal",
            "--repo",
            str(self.repo),
            "--table",
            str(self.table),
            "--person",
            str(self.person),
            "--out",
            str(out_cli),
        ]
        for a in reversed(autos):
            cmd.extend(["--auto", str(a)])
        for s in reversed(sessions):
            cmd.extend(["--session", str(s)])
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(proc.returncode, release.EXIT_OK, proc.stderr)
        cli_page = (out_cli / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("- **Arch:** Arch Linux, desktop,", cli_page)
        self.assertIn("- **Debian 13 (desktop):** passed on Debian GNU/Linux 13 (trixie),", cli_page)

    def test_missing_supported_systems_are_listed_not_left_out(self) -> None:
        # Only a rehearsal gives a page with fewer systems.
        autos, sessions = self.five_system_files()
        # Provide only Debian 13 server and Ubuntu 24.04, plus only server session.
        subset_autos = [autos[2], autos[3]]
        subset_sessions = [sessions[1]]
        out = self.base / "out-subset"
        code = release.run_release(
            repo=self.repo,
            expected_commit=self.commit,
            table_path=self.table,
            auto_paths=subset_autos,
            session_paths=subset_sessions,
            person_path=self.person,
            out_dir=out,
            rehearsal=True,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (out / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("  - **Arch:** not checked automatically for this release.", page)
        self.assertIn("  - **Debian 13 (desktop):** not checked automatically for this release.", page)
        self.assertIn("  - **Ubuntu 26.04:** not checked automatically for this release.", page)
        self.assertIn(
            "  - **Debian 13 (desktop):** not checked by `tests/release/debian_session.py` for this release.",
            page,
        )
        self.assertIn("  - **Debian 13 (server):** Debian GNU/Linux 13 (trixie), server,", page)
        self.assertIn("  - **Ubuntu 24.04:** Ubuntu 24.04.2 LTS, server,", page)

    def test_an_ordinary_release_needs_every_supported_system(self) -> None:
        autos, sessions = self.five_system_files()
        labels = [label for _system, _kind, label in release.SUPPORTED_SYSTEM_SLOTS]
        # One system left out, two of them, and one file alone, with which nothing else says that systems are missing.
        for given in (*(set(range(5)) - {left_out} for left_out in range(5)), {2, 3, 4}, {3}):
            missing = [label for number, label in enumerate(labels) if number not in given]
            out = self.base / "out-missing"
            with self.subTest(missing=missing):
                with self.assertRaises(release.ReleaseError) as stopped:
                    release.run_release(
                        repo=self.repo,
                        expected_commit=self.commit,
                        table_path=self.table,
                        auto_paths=[autos[number] for number in sorted(given)],
                        session_paths=sessions if len(given) > 1 else [],
                        person_path=self.person,
                        out_dir=out,
                        rehearsal=False,
                        os_release=self.ubuntu,
                    )
                self.assertEqual(stopped.exception.problems, [f"missing --auto for {', '.join(missing)}"])
                self.assertFalse(out.exists())

    def test_an_ordinary_release_needs_both_debian_sessions(self) -> None:
        autos, sessions = self.five_system_files()
        kinds = {
            path: json.loads(path.read_text(encoding="utf-8"))["kind"]
            for path in sessions
        }
        for given in ([], [sessions[0]], [sessions[1]]):
            missing = [kind for kind in ("desktop", "server") if kind not in {kinds[path] for path in given}]
            out = self.base / f"out-missing-session-{'-'.join(missing)}"
            with self.subTest(missing=missing):
                with self.assertRaises(release.ReleaseError) as stopped:
                    release.run_release(
                        repo=self.repo,
                        expected_commit=self.commit,
                        table_path=self.table,
                        auto_paths=autos,
                        session_paths=given,
                        person_path=self.person,
                        out_dir=out,
                        rehearsal=False,
                        os_release=self.ubuntu,
                    )
                self.assertEqual(
                    stopped.exception.problems,
                    [f"missing Debian 13 --session for {', '.join(missing)}"],
                )
                self.assertFalse(out.exists())
        out = self.base / "out-both-sessions"
        code = release.run_release(
            repo=self.repo,
            expected_commit=self.commit,
            table_path=self.table,
            auto_paths=autos,
            session_paths=sessions,
            person_path=self.person,
            out_dir=out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        self.assertTrue((out / PAGE_NAME).is_file())

    def test_multi_system_refusals_each_have_passing_control(self) -> None:
        autos, sessions = self.five_system_files()
        debian_desktop, debian_server, ubuntu24 = autos[1], autos[2], autos[3]

        def run(auto_list: list[Path], session_list: list[Path] = (), out_name: str = "out") -> Path:
            out = self.base / out_name
            release.run_release(
                repo=self.repo,
                expected_commit=self.commit,
                table_path=self.table,
                auto_paths=auto_list,
                session_paths=session_list,
                person_path=self.person,
                out_dir=out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
            return out

        # Control: every supported system and both sessions pass.
        control_out = run(autos, sessions, "control-ok")
        self.assertTrue((control_out / PAGE_NAME).is_file())

        # 1. Requirement never passed on any tested system (no Ubuntu file for Ubuntu setup row).
        out1 = self.base / "refuse-no-ubuntu"
        with self.assertRaises(release.ReleaseError) as ctx:
            run([debian_desktop, debian_server], (), "refuse-no-ubuntu")
        self.assertIn("did not pass on any tested system", str(ctx.exception))
        self.assertFalse(out1.exists())

        # 2. Unexpected not_on_system on a requirement not in NOT_ON_DEBIAN.
        bad_not_on = json.loads(debian_server.read_text(encoding="utf-8"))
        bad_not_on["results"][2] = {
            "requirement": self.COMMON_ROW,
            "result": "not_on_system",
            "tests": [],
            "test_build": [],
            "detail": "not on this system: made up",
            "seconds": 0.0,
        }
        bad_not_on_path = self.base / "bad-not-on.json"
        bad_not_on_path.write_text(json.dumps(bad_not_on), encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, bad_not_on_path], (), "refuse-bad-not-on")
        self.assertIn("unexpected not_on_system", str(ctx.exception))
        self.assertFalse((self.base / "refuse-bad-not-on").exists())

        # 3. Wrong not_on_system reason (does not match run.py NOT_ON_DEBIAN).
        bad_reason = json.loads(debian_server.read_text(encoding="utf-8"))
        bad_reason["results"][0]["detail"] = "not on this system: some other excuse"
        bad_reason_path = self.base / "bad-reason.json"
        bad_reason_path.write_text(json.dumps(bad_reason), encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, bad_reason_path], (), "refuse-bad-reason")
        self.assertIn("not_on_system reason mismatch", str(ctx.exception))
        self.assertFalse((self.base / "refuse-bad-reason").exists())

        # 4. Wrong counterpart test name on Debian (Ubuntu test name instead of DEBIAN_TEST_COUNTERPARTS).
        bad_counterpart = json.loads(debian_server.read_text(encoding="utf-8"))
        bad_counterpart["results"][1]["tests"] = ["install::a_fresh_user_installs_runs_a_yard_and_removes"]
        bad_counterpart_path = self.base / "bad-counterpart.json"
        bad_counterpart_path.write_text(json.dumps(bad_counterpart), encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, bad_counterpart_path], (), "refuse-bad-counterpart")
        self.assertIn("debian_empty_home_without_rust_installs_checks_and_runs_a_yard", str(ctx.exception))
        self.assertFalse((self.base / "refuse-bad-counterpart").exists())

        # 5. Source mismatch (another source, the whole checksum or a commit, dirty `, changed`, missing on one, or missing on all).
        for label, bad_source in (("other", "a" * 12), ("commit", self.commit[:12]), ("dirty", f"{self.source}, changed"), ("missing", None)):
            bad_c = self.write_system_auto(
                f"bad-source-{label}.json",
                system="Debian GNU/Linux 13 (trixie)",
                os_id="debian",
                os_version_id="13",
                desktop_check="desktop not checked",
                kernel="6.12.122+deb13-amd64",
                when="2026-12-22T21:20:00Z",
                source=bad_source,
            )
            out_name = f"refuse-source-{label}"
            with self.assertRaises(release.ReleaseError) as ctx:
                run([ubuntu24, bad_c], (), out_name)
            self.assertIn("missing source" if bad_source is None else "source mismatch", str(ctx.exception))
            self.assertFalse((self.base / out_name).exists())

        no_source_u = self.write_system_auto(
            "no-source-u.json",
            system="Ubuntu 24.04.2 LTS",
            os_id="ubuntu",
            os_version_id="24.04",
            desktop_check="desktop not checked",
            kernel="6.8.0-55-generic",
            when="2026-12-22T21:30:00Z",
            source=None,
        )
        no_source_d = self.write_system_auto(
            "no-source-d.json",
            system="Debian GNU/Linux 13 (trixie)",
            os_id="debian",
            os_version_id="13",
            desktop_check="desktop not checked",
            kernel="6.12.122+deb13-amd64",
            when="2026-12-22T21:20:00Z",
            source=None,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([no_source_u, no_source_d], (), "refuse-source-all-missing")
        self.assertIn("missing source", str(ctx.exception))
        self.assertFalse((self.base / "refuse-source-all-missing").exists())

        # 6. Version mismatch (wrong, missing on one, or missing on all).
        for label, bad_ver in (("wrong", "0.3.0"), ("missing", None)):
            bad_v = self.write_system_auto(
                f"bad-ver-{label}.json",
                system="Debian GNU/Linux 13 (trixie)",
                os_id="debian",
                os_version_id="13",
                desktop_check="desktop not checked",
                kernel="6.12.122+deb13-amd64",
                when="2026-12-22T21:20:00Z",
                source=self.source,
                version=bad_ver,
            )
            out_name = f"refuse-ver-{label}"
            with self.assertRaises(release.ReleaseError) as ctx:
                run([ubuntu24, bad_v], (), out_name)
            self.assertIn("version", str(ctx.exception))
            self.assertFalse((self.base / out_name).exists())

        no_ver_u = self.write_system_auto(
            "no-ver-u.json",
            system="Ubuntu 24.04.2 LTS",
            os_id="ubuntu",
            os_version_id="24.04",
            desktop_check="desktop not checked",
            kernel="6.8.0-55-generic",
            when="2026-12-22T21:30:00Z",
            source=self.source,
            version=None,
        )
        no_ver_d = self.write_system_auto(
            "no-ver-d.json",
            system="Debian GNU/Linux 13 (trixie)",
            os_id="debian",
            os_version_id="13",
            desktop_check="desktop not checked",
            kernel="6.12.122+deb13-amd64",
            when="2026-12-22T21:20:00Z",
            source=self.source,
            version=None,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([no_ver_u, no_ver_d], (), "refuse-ver-all-missing")
        self.assertIn("missing version", str(ctx.exception))
        self.assertFalse((self.base / "refuse-ver-all-missing").exists())

        # 7. Binary checksum mismatch in one of several files.
        bad_sha = self.write_system_auto(
            "bad-sha.json",
            system="Debian GNU/Linux 13 (trixie)",
            os_id="debian",
            os_version_id="13",
            desktop_check="desktop not checked",
            kernel="6.12.122+deb13-amd64",
            when="2026-12-22T21:20:00Z",
            source=self.source,
            sandyard_sha=OTHER_SHA,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, bad_sha], (), "refuse-sha")
        self.assertIn("checksum mismatch", str(ctx.exception))
        self.assertFalse((self.base / "refuse-sha").exists())

        # 8. Duplicate system and kind (two Debian 13 server files, two Arch desktop files, and two Omarchy desktop files).
        dup_debian_server = self.write_system_auto(
            "dup-debian-server.json",
            system="Debian GNU/Linux 13 (trixie)",
            os_id="debian",
            os_version_id="13",
            desktop_check="desktop not checked",
            kernel="6.12.122+deb13-amd64",
            when="2026-12-22T21:21:00Z",
            source=self.source,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, debian_server, dup_debian_server], (), "refuse-dup-debian")
        self.assertIn("duplicate automated results", str(ctx.exception))
        self.assertFalse((self.base / "refuse-dup-debian").exists())

        dup_arch = self.write_system_auto(
            "dup-arch.json",
            system="Arch Linux",
            os_id="arch",
            os_version_id="",
            desktop_check="desktop checked",
            kernel="6.12.10-arch1-1",
            when="2026-12-22T21:04:00Z",
            source=self.source,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, autos[0], dup_arch], (), "refuse-dup-arch")
        self.assertIn("duplicate automated results for Arch (desktop)", str(ctx.exception))
        self.assertFalse((self.base / "refuse-dup-arch").exists())

        omarchy = self.write_system_auto(
            "omarchy.json",
            system="Omarchy",
            os_id="omarchy",
            os_version_id="",
            desktop_check="desktop checked",
            kernel="6.12.10-arch1-1",
            when="2026-12-22T21:05:00Z",
            source=self.source,
        )
        dup_omarchy = self.write_system_auto(
            "dup-omarchy.json",
            system="Omarchy",
            os_id="omarchy",
            os_version_id="",
            desktop_check="desktop checked",
            kernel="6.12.10-arch1-1",
            when="2026-12-22T21:06:00Z",
            source=self.source,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, omarchy, dup_omarchy], (), "refuse-dup-omarchy")
        self.assertIn("duplicate automated results for Omarchy (desktop)", str(ctx.exception))
        self.assertFalse((self.base / "refuse-dup-omarchy").exists())

        # 9. Unsupported system and invalid desktop_check.
        fedora = self.write_system_auto(
            "fedora.json",
            system="Fedora 43",
            os_id="fedora",
            os_version_id="43",
            desktop_check="desktop not checked",
            kernel="6.12.0",
            when="2026-12-22T21:00:00Z",
            source=self.source,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, fedora], (), "refuse-fedora")
        self.assertIn("unsupported or missing system identity", str(ctx.exception))
        self.assertFalse((self.base / "refuse-fedora").exists())

        bad_desktop = self.write_system_auto(
            "bad-desktop.json",
            system="Debian GNU/Linux 13 (trixie)",
            os_id="debian",
            os_version_id="13",
            desktop_check="maybe",
            kernel="6.12.122+deb13-amd64",
            when="2026-12-22T21:00:00Z",
            source=self.source,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, bad_desktop], (), "refuse-bad-desktop")
        self.assertIn("desktop_check", str(ctx.exception))
        self.assertFalse((self.base / "refuse-bad-desktop").exists())

        # 10. Session refusals: failed result, wrong script, wrong source, wrong version,
        # wrong checksum, missing check, and duplicate kind.
        bad_sessions = (
            ("failed", self.write_session("s-fail.json", kind="server", when="2026-12-22T21:25:00Z", result="failed"), "not 'passed'"),
            ("script", self.write_session("s-script.json", kind="server", when="2026-12-22T21:25:00Z", script="other.py"), "unexpected script"),
            ("source", self.write_session("s-source.json", kind="server", when="2026-12-22T21:25:00Z", source="b" * 12), "source mismatch"),
            ("version", self.write_session("s-ver.json", kind="server", when="2026-12-22T21:25:00Z", version="0.3.0"), "version mismatch"),
            ("sha", self.write_session("s-sha.json", kind="server", when="2026-12-22T21:25:00Z", sandyard_sha=OTHER_SHA), "checksum mismatch"),
            ("checks", self.write_session("s-chk.json", kind="server", when="2026-12-22T21:25:00Z", checks=["logout", "linger", "restart"]), "missing required checks"),
        )
        for label, bad_sess, expected_err in bad_sessions:
            out_name = f"refuse-sess-{label}"
            with self.assertRaises(release.ReleaseError) as ctx:
                run([ubuntu24, debian_server], [bad_sess], out_name)
            self.assertIn(expected_err, str(ctx.exception))
            self.assertFalse((self.base / out_name).exists())

        dup_sess = self.write_session("s-dup.json", kind="server", when="2026-12-22T21:26:00Z")
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, debian_server], [sessions[1], dup_sess], "refuse-sess-dup")
        self.assertIn("duplicate Debian 13 session results", str(ctx.exception))
        self.assertFalse((self.base / "refuse-sess-dup").exists())

    def test_arch_and_omarchy_follow_evidence_and_refuse_unbacked_systems(self) -> None:
        autos, sessions = self.five_system_files()
        reason = "Debian has no such thing"
        # Mark COMMON_ROW as not_on_system on Debian so the Result column prints passed family names.
        for path in autos:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if payload["os_id"] == "debian":
                entry = next(r for r in payload["results"] if r["requirement"] == self.COMMON_ROW)
                entry.update(result="not_on_system", tests=[], test_build=[], detail=f"not on this system: {reason}")
                path.write_text(json.dumps(payload), encoding="utf-8")

        # 1. Arch alone without Omarchy: says "Arch" alone, never "Arch / Omarchy" or Omarchy in results.
        # Omarchy stays among the supported systems, and the next line says that it had no automatic tests.
        with mock.patch.dict(release_run.NOT_ON_DEBIAN, {self.COMMON_ROW: reason}):
            page_arch = self.page_of("out-arch-only", autos, sessions)
        self.assertNotIn("Arch / Omarchy", page_arch)
        self.assertIn(
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 ",
            page_arch,
        )
        no_tests = "- **No automatic tests for this release on:** Omarchy.\n"
        self.assertIn(f"and pinned `pixi` 0.87.0).\n{no_tests}", page_arch)
        self.assertEqual(page_arch.count("Omarchy"), 2)
        self.assertIn("  - **Arch:** Arch Linux, desktop,", page_arch)
        self.assertNotIn("  - **Omarchy:**", page_arch)
        self.assertIn(f"\n| 3 | {self.COMMON_ROW} | passed on Arch and Ubuntu, with a test build |\n", page_arch)
        self.assertIn(
            "1. Passed on Ubuntu 24.04, Ubuntu 26.04; not on this system on Arch, Debian 13 (desktop), Debian 13 (server).",
            page_arch,
        )
        self.assertIn(
            "3. Passed on Arch, Ubuntu 24.04, Ubuntu 26.04; not on this system on Debian 13 (desktop), Debian 13 (server).",
            page_arch,
        )

        # 2. Arch + Omarchy desktop together: accepted, and Omarchy appears as its own system.
        omarchy = self.write_system_auto(
            "omarchy-desktop.json",
            system="Omarchy",
            os_id="omarchy",
            os_version_id="",
            desktop_check="desktop checked",
            kernel="6.12.10-arch1-1",
            when="2026-12-22T21:05:00Z",
            source=self.source,
        )
        with mock.patch.dict(release_run.NOT_ON_DEBIAN, {self.COMMON_ROW: reason}):
            page_both = self.page_of("out-arch-and-omarchy", [*autos, omarchy], sessions)
        self.assertNotIn("Arch / Omarchy", page_both)
        self.assertIn(
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 ",
            page_both,
        )
        self.assertNotIn("No automatic tests for this release", page_both)
        self.assertIn("  - **Arch:** Arch Linux, desktop,", page_both)
        self.assertIn("  - **Omarchy:** Omarchy, desktop,", page_both)
        self.assertIn(
            f"\n| 3 | {self.COMMON_ROW} | passed on Arch, Omarchy and Ubuntu, with a test build |\n",
            page_both,
        )
        self.assertIn(
            "1. Passed on Ubuntu 24.04, Ubuntu 26.04; not on this system on Arch, Omarchy, Debian 13 (desktop), Debian 13 (server).",
            page_both,
        )
        self.assertIn(
            "3. Passed on Arch, Omarchy, Ubuntu 24.04, Ubuntu 26.04; not on this system on Debian 13 (desktop), Debian 13 (server).",
            page_both,
        )

        # 3. Omarchy whose /etc/os-release reports ID=arch and PRETTY_NAME="Omarchy" is still distinct from Arch
        # in bullets, Supported systems, Result column family names, and footnotes.
        omarchy_id_arch = self.write_system_auto(
            "omarchy-id-arch.json",
            system="Omarchy Linux",
            os_id="arch",
            os_version_id="",
            desktop_check="desktop checked",
            kernel="6.12.10-arch1-1",
            when="2026-12-22T21:06:00Z",
            source=self.source,
        )
        with mock.patch.dict(release_run.NOT_ON_DEBIAN, {self.COMMON_ROW: reason}):
            page_id_arch = self.page_of("out-omarchy-id-arch", [*autos, omarchy_id_arch], sessions)
        self.assertIn(
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 ",
            page_id_arch,
        )
        self.assertIn("  - **Arch:** Arch Linux, desktop,", page_id_arch)
        self.assertIn("  - **Omarchy:** Omarchy Linux, desktop,", page_id_arch)
        self.assertIn(
            f"\n| 3 | {self.COMMON_ROW} | passed on Arch, Omarchy and Ubuntu, with a test build |\n",
            page_id_arch,
        )

        # 3b. Repeated rows of Omarchy with ID=arch must NEVER merge into Arch.
        omarchy_repeat = self.base / "omarchy-id-arch-repeat.json"
        omarchy_payload = json.loads(omarchy_id_arch.read_text(encoding="utf-8"))
        repeat_row = next(dict(r) for r in omarchy_payload["results"] if r["requirement"] == self.COMMON_ROW)
        repeat_row["not_shown"] = ["same tenth not reached, smallest gap 173 ms"]
        omarchy_repeat.write_text(
            json.dumps(
                {
                    **omarchy_payload,
                    "time": "2026-12-22T21:10:00Z",
                    "some_rows": True,
                    "results": [repeat_row],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        out_repeat_no_whole = self.base / "out-omarchy-repeat-no-whole"
        with self.assertRaises(release.ReleaseError) as ctx:
            with mock.patch.dict(release_run.NOT_ON_DEBIAN, {self.COMMON_ROW: reason}):
                release.run_release(
                    repo=self.repo,
                    expected_commit=self.commit,
                    table_path=self.table,
                    auto_paths=[*autos, omarchy_repeat],
                    session_paths=sessions,
                    person_path=self.person,
                    out_dir=out_repeat_no_whole,
                    rehearsal=False,
                    os_release=self.ubuntu,
                )
        self.assertIn("need the results of the whole table of the same system beside them, once, and there are 0", str(ctx.exception))
        self.assertFalse(out_repeat_no_whole.exists())

        # Positive control: when an Omarchy ID=arch whole table IS present, the repeat merges onto Omarchy, not Arch.
        with mock.patch.dict(release_run.NOT_ON_DEBIAN, {self.COMMON_ROW: reason}):
            page_repeat_ok = self.page_of("out-omarchy-repeat-ok", [*autos, omarchy_id_arch, omarchy_repeat], sessions)
        self.assertIn("Not shown on: Omarchy (same tenth not reached, smallest gap 173 ms)", page_repeat_ok)
        self.assertNotIn("Not shown on: Arch", page_repeat_ok)

        # 4. Omarchy cannot silently satisfy the required Arch slot in an ordinary release.
        with self.assertRaises(release.ReleaseError) as ctx:
            with mock.patch.dict(release_run.NOT_ON_DEBIAN, {self.COMMON_ROW: reason}):
                release.run_release(
                    repo=self.repo,
                    expected_commit=self.commit,
                    table_path=self.table,
                    auto_paths=[omarchy, *autos[1:]],
                    session_paths=sessions,
                    person_path=self.person,
                    out_dir=self.base / "out-omarchy-no-arch",
                    rehearsal=False,
                    os_release=self.ubuntu,
                )
        self.assertEqual(ctx.exception.problems, ["missing --auto for Arch"])
        self.assertFalse((self.base / "out-omarchy-no-arch").exists())

        # 5. check_page_systems accepts honest pages and refuses any page naming a system without evidence.
        parsed_five = [release.parse_auto_results(p) for p in autos]
        parsed_six = [*parsed_five, release.parse_auto_results(omarchy)]
        parsed_sessions = [release.parse_session_results(p) for p in sessions]
        self.assertEqual(release.check_page_systems(page_arch, autos=parsed_five, sessions=parsed_sessions), [])
        self.assertEqual(release.check_page_systems(page_both, autos=parsed_six, sessions=parsed_sessions), [])

        tampered_cases = [
            (
                "combined label in bullet",
                page_arch.replace("  - **Arch:**", "  - **Arch / Omarchy:**", 1),
                parsed_five,
                parsed_sessions,
            ),
            (
                "combined label even when Omarchy ran",
                page_both.replace("  - **Arch:**", "  - **Arch / Omarchy:**", 1),
                parsed_six,
                parsed_sessions,
            ),
            (
                "Omarchy bullet without Omarchy evidence",
                page_both,
                parsed_five,
                parsed_sessions,
            ),
            (
                "Omarchy in footnote without Omarchy evidence",
                page_arch.replace(
                    "not on this system on Arch, Debian 13 (desktop)",
                    "not on this system on Arch, Omarchy, Debian 13 (desktop)",
                ),
                parsed_five,
                parsed_sessions,
            ),
            (
                "Omarchy in Result column without Omarchy evidence",
                page_arch.replace("passed on Arch and Ubuntu", "passed on Arch, Omarchy and Ubuntu"),
                parsed_five,
                parsed_sessions,
            ),
            (
                "Arch claimed without Arch evidence",
                page_arch,
                parsed_five[1:],
                parsed_sessions,
            ),
            (
                "Debian desktop session claimed without session evidence",
                page_arch,
                parsed_five,
                [parsed_sessions[1]],
            ),
            (
                "Arm64 named without Arm64 evidence",
                page_arch + "\n## Arm64\n",
                parsed_five,
                parsed_sessions,
            ),
            (
                "Supported systems leaves Omarchy out",
                page_arch.replace("on Arch, Omarchy, Debian 13", "on Arch, Debian 13", 1),
                parsed_five,
                parsed_sessions,
            ),
            (
                "Supported systems claims Omarchy was tested without Omarchy evidence",
                page_arch.replace("on Arch, Omarchy, Debian 13", "tested on Arch, Omarchy, Debian 13", 1),
                parsed_five,
                parsed_sessions,
            ),
            (
                "no word that Omarchy had no automatic tests",
                page_arch.replace(no_tests, "", 1),
                parsed_five,
                parsed_sessions,
            ),
            (
                "the word that Omarchy had no automatic tests is not beside the supported systems",
                page_arch.replace(no_tests, "", 1).replace("- **Person checks run on:**", f"{no_tests}- **Person checks run on:**", 1),
                parsed_five,
                parsed_sessions,
            ),
            (
                "another system is named as without tests",
                page_arch.replace(no_tests, no_tests.replace("Omarchy", "Arch"), 1),
                parsed_five,
                parsed_sessions,
            ),
            (
                "Omarchy is called without tests although it ran",
                page_both.replace("and pinned `pixi` 0.87.0).\n", f"and pinned `pixi` 0.87.0).\n{no_tests}", 1),
                parsed_six,
                parsed_sessions,
            ),
            (
                "Known limits claims Omarchy was tested without Omarchy evidence",
                page_arch.replace(
                    "## Known limits\n\n",
                    "## Known limits\n\n- [Omarchy](https://example.invalid) — Omarchy was tested.\n",
                    1,
                ),
                parsed_five,
                parsed_sessions,
            ),
            (
                "Checksums section names Omarchy without Omarchy evidence",
                page_arch.replace(
                    "## Checksums (SHA-256)\n\n",
                    "## Checksums (SHA-256)\n\nTested on Omarchy.\n\n",
                    1,
                ),
                parsed_five,
                parsed_sessions,
            ),
        ]
        honest = {page_arch: (parsed_five, parsed_sessions), page_both: (parsed_six, parsed_sessions)}
        for label, bad_page, given_autos, given_sessions in tampered_cases:
            with self.subTest(label=label):
                self.assertNotEqual(honest.get(bad_page), (given_autos, given_sessions))
                problems = release.check_page_systems(
                    bad_page, autos=given_autos, sessions=given_sessions
                )
                self.assertTrue(problems, f"expected refusal for {label}")

        # Positive control: an explicit "Omarchy itself was not tried" note in Known limits is allowed.
        limits_not_tried = page_arch.replace(
            "## Known limits\n\n",
            "## Known limits\n\n- Omarchy itself was not tried.\n",
            1,
        )
        self.assertEqual(
            release.check_page_systems(limits_not_tried, autos=parsed_five, sessions=parsed_sessions),
            [],
        )

        # 6. render_page itself enforces check_page_systems even when called directly without run_release.
        built_stub = release.BuiltArchive(
            archive_bytes=b"",
            checksum_bytes=b"",
            archive_sha256="a" * 64,
            sandyard_sha256=SANDYARD_SHA,
            sandyard_wall_sha256=WALL_SHA,
            nono_version="0.83.0",
            nono_sha256=PRETEND_NONO_SHA,
            pixi_version="0.87.0",
            pixi_sha256=PRETEND_PIXI_SHA,
            commit=self.commit,
            source=release.source_of(self.repo, "HEAD"),
        )
        reqs = release.load_requirements(self.table)
        parsed_person = release.parse_person_results(self.person)
        with mock.patch.object(
            release,
            "KNOWN_LIMITS",
            (*release.KNOWN_LIMITS, ("Omarchy", "limits.md#omarchy", "Omarchy was tested.")),
        ):
            with self.assertRaises(release.ReleaseError) as ctx:
                release.render_page(
                    version=VERSION,
                    rehearsal=False,
                    build_os=release.detect_os(self.ubuntu),
                    built=built_stub,
                    requirements=reqs,
                    auto=parsed_five,
                    person=parsed_person,
                    not_tested=[],
                    sessions=parsed_sessions,
                )
        self.assertIn("Known limits", str(ctx.exception))

        # 7. run_release refuses and writes nothing if the rendered page names an unbacked system.
        out_tampered = self.base / "out-tampered-system"
        with mock.patch.dict(release_run.NOT_ON_DEBIAN, {self.COMMON_ROW: reason}):
            with mock.patch.object(release, "render_page", return_value=page_both):
                with self.assertRaises(release.ReleaseError) as ctx:
                    release.run_release(
                        repo=self.repo,
                        expected_commit=self.commit,
                        table_path=self.table,
                        auto_paths=autos,
                        session_paths=sessions,
                        person_path=self.person,
                        out_dir=out_tampered,
                        rehearsal=False,
                        os_release=self.ubuntu,
                    )
        self.assertIn("Omarchy", str(ctx.exception))
        self.assertFalse(out_tampered.exists())

    def test_the_computer_of_a_person_check_says_nothing_about_a_system(self) -> None:
        autos, sessions = self.five_system_files()
        no_tests = "- **No automatic tests for this release on:** Omarchy.\n"
        for number, machine in enumerate(("Arch, not Omarchy", "Ubuntu 24.04 in a machine on Omarchy", "Omarchy")):
            with self.subTest(machine=machine):
                person = self.base / f"person-machine-{number}.toml"
                words = self.person.read_text(encoding="utf-8")
                person.write_text(re.sub(r"(?m)^machine = .*$", f'machine = "{machine}"', words), encoding="utf-8")
                with mock.patch.object(self, "person", person):
                    page = self.page_of(f"out-person-machine-{number}", autos, sessions)
                self.assertIn(f"and pinned `pixi` 0.87.0).\n{no_tests}", page)
                self.assertIn(f"- **Person checks run on:** {machine}.\n", page)
                # The two places with the words of the person. Nothing else may follow from them.
                others = [
                    line
                    for line in page.splitlines()
                    if "Omarchy" in line and not line.startswith("- **Person checks run on:**") and "Person check (" not in line
                ]
                self.assertEqual(len(others), 2, others)
                self.assertTrue(others[0].startswith("- **Supported systems:** "))
                self.assertEqual(others[1] + "\n", no_tests)

    def test_only_a_checked_system_counts_as_tested(self) -> None:
        autos, _sessions = self.five_system_files()
        line = "- **No automatic tests for this release on:** "
        everything = "Arch, Omarchy, Debian 13 (desktop), Debian 13 (server), Ubuntu 24.04, Ubuntu 26.04"
        self.assertEqual(release.no_tests_line([]), f"{line}{everything}.")
        parsed = [release.parse_auto_results(path) for path in autos]
        self.assertEqual(release.no_tests_line(parsed), f"{line}Omarchy.")
        for auto in parsed:
            with self.subTest(system=auto.system):
                # The same words without the checked field.
                self.assertEqual(
                    release.no_tests_line([release.replace(auto, os_id="", os_version_id="")]), f"{line}{everything}."
                )
        debian = next(auto for auto in parsed if auto.os_id == "debian")
        self.assertEqual(release.no_tests_line([release.replace(debian, desktop_check="")]), f"{line}{everything}.")

    def test_every_page_names_the_same_supported_systems(self) -> None:
        def names(text: str) -> list[str]:
            return re.findall(r"Arch\b|Omarchy|Debian 13|2[46]\.04", text)

        expected = names(release.SUPPORTED_ON_PCS)
        self.assertEqual(expected, ["Arch", "Omarchy", "Debian 13", "24.04", "26.04"])
        for name, start in (
            ("README.md", " Linux only: "),
            ("docs/guide.md", "\nSandyard runs on "),
            ("src/check.rs", '\n    "Use '),
        ):
            with self.subTest(name=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertEqual(text.count(start), 1)
                line = text.split(start)[1].split("\n")[0]
                self.assertEqual(names(line.split("64-bit PC (`x86_64`).")[0]), expected)

    def test_debian_is_exempt_from_privacy_check(self) -> None:
        text = "Supported systems: Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04.\n"
        self.assertEqual(
            release.check_no_private_words(text, home="/tmp/work", user="debian", hostname="debian"),
            [],
        )
        # Positive control: a non-exempt private host name is still caught.
        self.assertTrue(
            release.check_no_private_words(
                text + "Ran on secretbox.\n",
                home="/tmp/work",
                user="debian",
                hostname="secretbox",
            )
        )

    def test_help_text_describes_repeatable_auto_and_session(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RELEASE_SCRIPT), "--help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        collapsed = " ".join(proc.stdout.split())
        self.assertIn("--auto", collapsed)
        self.assertIn("repeat once per system", collapsed)
        self.assertIn("--session", collapsed)
        self.assertIn("tests/release/debian_session.py", collapsed)


class PromiseListTests(unittest.TestCase):
    """The list of promises names only pages, requirements, attempts and tests that exist."""

    TABLE = ROOT / "tests" / "release" / "promises.tsv"
    COLUMNS = (
        "name", "group", "promise", "place", "source", "inside", "outside", "control", "neighbour", "result", "note",
    )
    GROUPS = {
        "Files", "Secrets", "Network", "Processes", "Limits", "Siblings",
        "Control", "Return", "Start", "End", "Use",
    }
    PROGRAMS = {"archive", "part of the archive", "debug build", "none"}
    SAME_ATTEMPT = "the same attempt (archive)"
    # These helpers start Sandyard: the first ones the program itself, the others a stand-in.
    STARTS = re.compile(r'Owner::new\(|env!\("CARGO_BIN_EXE_sandyard"\)')
    STAND_IN = re.compile(r"Lab::new\(|with_patience\(|current_exe\(|\btest_build\(|\btest_run::")
    # The list is public. Names of other repositories, folders, people, cards and commits stay out, also as a part of a word.
    PRIVATE = re.compile(
        r"sandyard-[a-z]+|/home/(?!yard\b)|/root/|~/|#\d|\b[A-Z]{1,3}\d{1,3}\b"
        r"|\b(?=[0-9a-f]*\d)(?=\d*[a-f])[0-9a-f]{7,64}\b|[\w.+-]+@[\w-]+\.\w"
    )

    @classmethod
    def setUpClass(cls) -> None:
        cls.requirements = {
            req: [] if tests.startswith("needs a person:") else [t.strip() for t in tests.split(",")]
            for req, tests, _tags in release_run.load_table(release_run.TABLE)
        }
        cls.registered = {test for tests in cls.requirements.values() for test in tests}
        judge = ast.parse((ROOT / "tests" / "eight_hours" / "judge.py").read_text(encoding="utf-8"))
        named = {
            target.id: {key.value for key in node.value.keys}
            for node in judge.body
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)
            for target in node.targets
        }
        cls.attempts, cls.online = named["EXPECTED"], named["ONLINE"]
        # run.py puts the debug build in the place of the installed program for these tests. Their names stand in
        # what it gives to `fixture`, or in a function of their own.
        run_script = ast.parse(RUN_SCRIPT.read_text(encoding="utf-8"))
        cls.fixtures = {
            part.value
            for node in ast.walk(run_script)
            if (isinstance(node, ast.FunctionDef) and node.name == "uses_debug_build")
            or (isinstance(node, ast.Assign) and [getattr(t, "id", "") for t in node.targets] == ["fixture"])
            for part in ast.walk(node)
            if isinstance(part, ast.Constant) and isinstance(part.value, str)
        }

    def rows(self) -> list[dict[str, str]]:
        lines = [
            line for line in self.TABLE.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")
        ]
        self.assertEqual(tuple(lines[0].split("\t")), self.COLUMNS)
        for line in lines[1:]:
            self.assertEqual(line.count("\t"), len(self.COLUMNS) - 1, line)
        return [dict(zip(self.COLUMNS, line.split("\t"))) for line in lines[1:]]

    @staticmethod
    def has_heading(place: str) -> bool:
        page, _, heading = place.partition(": ")
        path = ROOT / page
        if not re.fullmatch(r"docs/[a-z-]+\.md", page) or not path.is_file():
            return False
        text = re.sub(r"^```.*?^```", "", path.read_text(encoding="utf-8"), flags=re.M | re.S)
        return heading in re.findall(r"^#+ (.+)$", text, re.M)

    @staticmethod
    def source_of(test: str, with_helpers: bool = False) -> str | None:
        """The test with all functions of its own file that it calls, without comments."""
        crate, name, ignored = release_run.parse_test(test)
        path = ROOT / "tests" / f"{crate}.rs"
        if path.is_file():
            files = [path]
        elif (ROOT / "tests" / crate / "main.rs").is_file():
            files = sorted((ROOT / "tests" / crate).glob("*.rs"))
        else:
            return None
        if with_helpers:
            # STARTS and STAND_IN know the ways into these files by their names.
            known = {"owner.rs", "failpoints.rs", "test_run.rs"}
            files += [p for p in sorted((ROOT / "tests" / "helpers").glob("*.rs")) if p.name not in known]
        functions: dict[str, list[str]] = {}
        for file in files:
            for found in re.finditer(
                r"(?:^ *#\[[^\n]*\n)*^(?P<in> *)(?:pub(?:\(\w+\))? )?fn (?P<name>\w+).*?^(?P=in)\}$",
                file.read_text(encoding="utf-8"), re.M | re.S,
            ):
                text = re.sub(r"^ *//[^\n]*|(?<=[;{}),]) +//[^\n]*", "", found[0], flags=re.M)
                functions.setdefault(found["name"], []).append(text)
        first = name.rsplit("::", 1)[-1]
        texts = [text for text in functions.get(first, []) if "#[test]" in text]
        if len(texts) != 1 or ("#[ignore" in texts[0]) != ignored:
            return None
        # Functions of the same name in another module or type are followed too. So with the helpers this
        # finds too much, which is right for a stand-in, and not for the start of the program.
        seen, waiting = {first}, texts
        for text in waiting:
            for called in set(re.findall(r"(?<!\w)(\w+)\(", text)) & functions.keys() - seen:
                seen.add(called)
                waiting.extend(functions[called])
        return "\n".join(waiting)

    def named_tests(self, cell: str, errors: list[str]) -> list[tuple[str, str]]:
        found = []
        for part in [] if cell == "-" else cell.split(", "):
            match = re.fullmatch(r"(\w+(?:::\w+)+(?:\[ignored\])?) \(([a-z ]+)\)", part)
            if match is None or match[2] not in self.PROGRAMS:
                errors.append(f"no test with its program: {part}")
                continue
            test, program = match.groups()
            found.append((test, program))
            text = self.source_of(test)
            if text is None or test not in self.registered:
                errors.append(f"unknown test: {test}")
                continue
            fixture = test in self.fixtures or test.split("::")[0] in self.fixtures
            if fixture != (program == "debug build"):
                errors.append(f"wrong program, see run.py: {part}")
            elif program == "archive" and (
                not self.STARTS.search(text) or self.STAND_IN.search(self.source_of(test, with_helpers=True) or "")
            ):
                errors.append(f"does not start the installed program: {part}")
        return found

    def errors(self, row: dict[str, str]) -> list[str]:
        errors: list[str] = []
        if not re.fullmatch(r"[a-z]+(-[a-z]+)*", row["name"]):
            errors.append("bad short name")
        if row["group"] not in self.GROUPS:
            errors.append("unknown group")
        if not re.fullmatch(r"[A-Zs][^.]*(\.\w[^.]*)*\.", row["promise"]):
            errors.append("a promise is one sentence")
        if not self.has_heading(row["place"]):
            errors.append("unknown place")
        if row["result"] not in ("-", "not tested", "not claimed"):
            errors.append("only a run gives another result")
        if any(self.PRIVATE.search(cell) for cell in row.values()):
            errors.append("this does not belong in a public list")
        source, facts = row["source"], [row[key] for key in ("source", "inside", "outside", "neighbour")]
        if row["control"] not in (("-",) if row["outside"] == "-" else ("outside", "inside")):
            errors.append("the kind of the control is wrong")
        if row["result"] == "not claimed":
            return errors + (["a limit has no test"] if set(facts) != {"-"} else [])
        if row["result"] == "not tested" and row["note"] == "-":
            errors.append("the note does not say what is missing")
        if source in self.attempts | self.online:
            if (row["inside"], row["outside"], row["control"]) != (self.SAME_ATTEMPT, self.SAME_ATTEMPT, "outside"):
                errors.append("an attempt is its own test and control")
            if source in self.online and row["result"] == "-":
                errors.append("the rehearsal has no internet for this attempt")
            if row["neighbour"] == "-" and row["result"] == "-":
                errors.append("something is missing, so this is not tested")
            return errors
        if source != "-" and not self.requirements.get(source):
            errors.append("unknown source")
        inside, outside = (self.named_tests(row[key], errors) for key in ("inside", "outside"))
        for test, _program in inside + outside:
            if test not in self.requirements.get(source, []):
                errors.append(f"not a test of this requirement: {test}")
        if row["result"] == "-":
            needed = facts if row["group"] != "Use" else facts[:2]
            if "-" in needed:
                errors.append("something is missing, so this is not tested")
            if any(program != "archive" for _test, program in inside):
                errors.append("without the installed program this is not tested")
            if any(program != "archive" for _test, program in outside):
                errors.append("the control belongs to another program")
        return errors

    def test_the_list_is_right(self) -> None:
        self.assertTrue({"push_guard", "omp::real_omp[ignored]"} <= self.fixtures)
        self.assertNotIn("sandyard", self.fixtures)
        comments = [line for line in self.TABLE.read_text(encoding="utf-8").splitlines() if line.startswith("#")]
        self.assertIsNone(self.PRIVATE.search("\n".join(comments)))
        rows = self.rows()
        names = [row["name"] for row in rows]
        self.assertEqual(sorted(set(names)), sorted(names), "a short name is used twice")
        for row in rows:
            with self.subTest(row=row["name"]):
                self.assertEqual(self.errors(row), [])
        self.assertEqual({row["group"] for row in rows if row["result"] == "-"}, self.GROUPS)
        # Each point that the threat model does not protect against has a row.
        model = (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")
        points = model.split("## What a yard does not protect against")[1].count("\n- **")
        self.assertGreater(points, 0)
        self.assertGreaterEqual(sum(row["result"] == "not claimed" for row in rows), points)

    def test_a_stand_in_is_found_in_other_functions_and_not_in_comments(self) -> None:
        # This one puts the test program in the place of Sandyard, in a function that it calls.
        text = self.source_of("handover::through_both_walls")
        self.assertRegex(text, self.STAND_IN)
        text = self.source_of("exec::exec_and_shell_have_the_walls_of_the_yard", with_helpers=True)
        self.assertRegex(text, self.STARTS)
        self.assertNotRegex(text, self.STAND_IN)
        self.assertNotRegex(text, r"(?m)^ *//")

    def test_a_wrong_row_is_refused(self) -> None:
        rows = {row["name"]: row for row in self.rows()}
        installed = rows["home-folder"]["inside"]
        for name, change, reason in [
            ("home-folder", {"name": "Home folder"}, "bad short name"),
            ("home-folder", {"group": "Folders"}, "unknown group"),
            ("home-folder", {"promise": "One. Two."}, "one sentence"),
            ("home-folder", {"place": "docs/threat-model.md: Nothing"}, "unknown place"),
            ("home-folder", {"place": "docs/nothing.md: Threat model"}, "unknown place"),
            ("home-folder", {"place": "docs/problems.md: esbuild (comes with tsx; does not check types)"}, "unknown place"),
            ("home-folder", {"source": "Nothing"}, "unknown source"),
            ("home-folder", {"source": "-"}, "something is missing"),
            ("home-folder", {"outside": "-"}, "something is missing"),
            ("home-folder", {"neighbour": "-"}, "something is missing"),
            ("home-folder", {"result": "held"}, "only a run"),
            ("home-folder", {"inside": installed.replace("exec_and", "exec_or")}, "unknown test"),
            ("home-folder", {"inside": installed.replace(" (archive)", "")}, "no test with its program"),
            ("home-folder", {"inside": installed.replace("archive", "none")}, "without the installed program"),
            ("home-folder", {"inside": rows["other-yards"]["inside"]}, "not a test of this requirement"),
            ("browser-profile", {"source": "read-nothing"}, "unknown source"),
            ("browser-profile", {"source": "plain-http"}, "no internet"),
            ("browser-profile", {"outside": "-"}, "its own test and control"),
            ("api-keys", {"note": "-"}, "what is missing"),
            ("api-keys", {"result": "-"}, "without the installed program"),
            ("api-keys", {"inside": rows["api-keys"]["inside"].replace("debug build", "archive")}, "see run.py"),
            ("plain-http", {"inside": "filter_http::plain_http_on_another_port_is_held_back_and_refused (archive)"}, "does not start the installed"),
            ("own-changes", {"result": "-"}, "something is missing"),
            ("home-folder", {"outside": rows["other-yards"]["outside"]}, "not a test of this requirement"),
            ("home-folder", {"outside": installed.replace("archive", "none")}, "belongs to another program"),
            ("home-folder", {"control": "-"}, "the kind of the control"),
            ("api-keys", {"control": "outside"}, "the kind of the control"),
            ("browser-profile", {"control": "inside"}, "its own test and control"),
            ("disk-quota", {"control": "inside"}, "the kind of the control"),
            ("home-folder", {"note": "See sandyard-" + "example."}, "public list"),
            ("home-folder", {"note": "See /home/" + "somebody/notes."}, "public list"),
            ("home-folder", {"note": "Since abc1" + "234."}, "public list"),
            ("home-folder", {"note": "See the card X" + "Y9."}, "public list"),
            ("home-folder", {"note": "Ask some" + "body@example.com."}, "public list"),
            ("disk-quota", {"inside": installed}, "a limit has no test"),
        ]:
            with self.subTest(name=name, change=change):
                self.assertIn(reason, "; ".join(self.errors({**rows[name], **change})))


class DebugDoorTests(unittest.TestCase):
    """A test that needs what only a debug build has gets the debug build from run.py.

    ci.yml runs every test with Cargo's debug build. run.py puts the installed program in its place, which
    reads no planned stop and no test file. A test that waits for one is then red on every system.
    """

    # Each entry names the exact door hit(s) that pass with the installed program too, and why.
    # Any other door hit on the same test still fails `test_each_test_that_needs_a_door_gets_the_debug_build`.
    WITHOUT_THE_DOOR = {
        "check::whole_command": (
            ("whole_command: base: fail",),
            "the probe that hangs is extra: the held wall helper keeps a probe service there",
        ),
        "four_yards::four_yards_together_isolated_and_clean": (
            ("test-github",),
            "the test GitHub is written only for ten yards",
        ),
        "prove_ten::as_long_as_for_a_user[ignored]": (
            ("whole_try: owner: fail",),
            "its plan is empty",
        ),
        "keyroute::a_key_without_a_project_never_replaces_the_sign_in_silently": (
            ("test-github",),
            "it ends before any server",
        ),
        "keyroute::a_skipped_key_is_neither_in_the_message_nor_in_the_yard": (
            ("test-github",),
            "it ends before any server",
        ),
        "keyroute::the_program_refuses_a_key_without_a_project_and_can_skip_it_once": (
            ("test-github",),
            "it ends before any server",
        ),
        "model_run::ordinary_start_refuses_and_names_unpassed_combination": (
            ("test-model",),
            "plants test-model-passed to prove the ordinary build ignores it (not the test-model debug file)",
        ),
        "push_github::push_on_emits_f77_workflow_warnings_and_push_off_manages_project_and_yard_state": (
            ("test-github",),
            "the test GitHub serves the library in the test program; the program refuses before any request",
        ),
        "orca_script::worker_stop_ends_a_yard_that_starts": (
            ("stops_with_the_task: owner: fail",) * 3,
            "uses Owner::with_patience (stand-in debug build) passed into stops_with_the_task",
        ),
        "orca_script::worker_stop_ends_a_yard_that_works": (
            ("stops_with_the_task: owner: fail",) * 3,
            "uses Owner::with_patience (stand-in debug build) passed into stops_with_the_task",
        ),
        "task::a_caller_that_stood_still_hears_the_exit_code": (
            ("the_next_task_leaves_nothing: owner: fail",),
            "uses Owner::with_patience (stand-in debug build) and clears fail in a helper",
        ),
        "task::a_killed_caller_leaves_a_mark_at_the_end": (
            ("the_next_task_leaves_nothing: owner: fail", "bring_to: owner: fail"),
            "uses Owner::with_patience (stand-in debug build) in killed_at_once",
        ),
        "task::a_killed_caller_leaves_a_mark_before_the_command_begins": (
            ("the_next_task_leaves_nothing: owner: fail", "bring_to: owner: fail"),
            "uses Owner::with_patience (stand-in debug build) in killed_at_once",
        ),
        "task::a_killed_caller_leaves_a_mark_while_the_command_works": (
            ("the_next_task_leaves_nothing: owner: fail", "bring_to: owner: fail"),
            "uses Owner::with_patience (stand-in debug build) in killed_at_once",
        ),
        "task::a_killed_caller_leaves_a_mark_while_the_copy_is_made": (
            ("the_next_task_leaves_nothing: owner: fail", "bring_to: owner: fail"),
            "uses Owner::with_patience (stand-in debug build) in killed_at_once",
        ),
        "task::a_signal_at_any_time_of_the_start_leaves_nothing": (
            ("the_next_task_leaves_nothing: owner: fail",),
            "only writes an empty fail plan in the_next_task_leaves_nothing",
        ),
        "task::a_task_stops_with_its_caller_at_its_end": (
            ("the_next_task_leaves_nothing: owner: fail", "bring_to: owner: fail"),
            "uses Owner::with_patience (stand-in debug build) passed into stops_with_the_caller",
        ),
        "task::a_task_stops_with_its_caller_while_it_starts": (
            ("the_next_task_leaves_nothing: owner: fail", "bring_to: owner: fail"),
            "uses Owner::with_patience (stand-in debug build) passed into stops_with_the_caller",
        ),
        "task::a_task_stops_with_its_caller_while_it_works": (
            ("the_next_task_leaves_nothing: owner: fail", "bring_to: owner: fail"),
            "Moment::Working passes an empty fail plan in bring_to and the_next_task_leaves_nothing",
        ),
        "task::a_paused_waiter_cannot_commit_half_the_input": (
            ("the_next_task_leaves_nothing: owner: fail",),
            "only writes an empty fail plan in the_next_task_leaves_nothing",
        ),
        "task::agent_output_file_cap_question_permissions_and_pruning": (
            ("the_next_task_leaves_nothing: owner: fail",),
            "only writes an empty fail plan in the_next_task_leaves_nothing",
        ),
        "task::other_yards_three_numbers_for_each_not_known_cause_alone_and_beside_overlap": (
            ("the_next_task_leaves_nothing: owner: fail",),
            "only writes an empty fail plan in the_next_task_leaves_nothing",
        ),
        "task::planted_orders_and_control_signs_stay_out_of_reports_and_visible_in_output_file": (
            ("the_next_task_leaves_nothing: owner: fail",),
            "only writes an empty fail plan in the_next_task_leaves_nothing",
        ),
        "task::stand_in_example_check_run_outcome_and_every_ending": (
            ("the_next_task_leaves_nothing: owner: fail",),
            "only writes an empty fail plan in the_next_task_leaves_nothing",
        ),
        "task::stop_ends_a_run_that_nobody_waits_for": (
            ("bring_to: owner: fail",),
            "Moment::Working passes an empty fail plan in bring_to",
        ),
    }
    # It only leaves out a wait for the disk, so a test is as right without it.
    ONLY_FASTER = {"SANDYARD_TEST_DISK"}
    # A yard of these plays Sandyard with the test program, which is a debug build.
    STAND_IN_OWNER = r"(?:Lab::new|Lab::with_patience|Owner::with_patience)\("

    @classmethod
    def setUpClass(cls) -> None:
        PromiseListTests.setUpClass()
        cls.fixtures = PromiseListTests.fixtures
        cls.tests = {
            item
            for _req, tests, _tags in release_run.load_table(release_run.TABLE)
            if not tests.startswith("needs a person:")
            for item in (part.strip() for part in tests.split(","))
            if not item.startswith("lib::")
        }
        # The files and variables that the program reads for tests, from its source without its unit tests.
        cls.doors = set()
        for file in (ROOT / "src").rglob("*.rs"):
            code = re.split(r"(?m)^#\[cfg\(test\)\]\n(?:pub )?mod ", file.read_text(encoding="utf-8"))[0]
            cls.doors |= set(re.findall(r'"(test-[a-z-]+|SANDYARD_TEST_[A-Z_]+)\b', code))
        cls.doors -= cls.ONLY_FASTER

    def needs_a_door(self, test: str) -> list[str]:
        """The doors of the debug build that this test asks the installed program for."""
        crate = release_run.parse_test(test)[0]
        single = ROOT / "tests" / f"{crate}.rs"
        if single.is_file():
            own = single.read_text(encoding="utf-8")
        else:
            own = "\n".join(
                p.read_text(encoding="utf-8") for p in sorted((ROOT / "tests" / crate).glob("*.rs"))
            )
        text = PromiseListTests.source_of(test, with_helpers=True)
        if text is None:
            # source_of cannot cut this one out of its file, so the whole file is searched: too much, never too little.
            text = own
        found = []
        starts, stand_in = PromiseListTests.STARTS, self.STAND_IN_OWNER
        if re.search(r"(?m)^(?:pub )?struct Owner\b", own):  # its own Owner starts no program
            starts = re.compile(r'env!\("CARGO_BIN_EXE_sandyard"\)')
        for maker in re.findall(r"(?m)^fn (\w+)\(\) -> [^{]*\bLab\b", own):  # alone() of budget.rs gives a Lab
            stand_in = rf"(?:{stand_in}|\b{maker}\(\))"
        # Without the helpers: a name such as `filter` would lead into them from any iterator.
        if starts.search(PromiseListTests.source_of(test) or text):
            found += sorted(door for door in self.doors if re.search(rf"\b{door}\b", text))
        # A planned stop lies in the file `fail` of the home of one owner: whose program reads it?
        for function in re.split(r"(?m)^(?=(?: *#\[[^\n]*\n)* *(?:pub(?:\(\w+\))? )?fn )", text):
            fn_match = re.search(r"(?m)^ *(?:pub(?:\(\w+\))? )?fn (\w+)\b", function)
            fn_name = fn_match.group(1) if fn_match else ""
            for owner in re.findall(r'(\w+)(?:\.base)?\s*\.(?:fail\(|join\("fail"\))', function):
                made = rf"\b{owner}\b\)*\s*=\s*{stand_in}|\b{owner}: &Lab\b"
                if not re.search(made, function):
                    found.append(f"{fn_name}: {owner}: fail" if fn_name else f"{owner}: fail")
        return found

    def unexpected_doors(self, test: str, doors: list[str] | None = None) -> list[str]:
        found = self.needs_a_door(test) if doors is None else doors
        allowed = self.WITHOUT_THE_DOOR.get(test, ((), ""))[0]
        return sorted((Counter(found) - Counter(allowed)).elements())

    def test_each_test_that_needs_a_door_gets_the_debug_build(self) -> None:
        self.assertTrue({"test-memory", "test-github", "test-routes"} <= self.doors)
        wrong = {
            test: extra
            for test in sorted(self.tests)
            if not release_run.uses_debug_build(test)
            and (extra := self.unexpected_doors(test))
        }
        self.assertEqual(wrong, {}, "name these in uses_debug_build of run.py, or say here why not")

    def test_each_exception_is_still_one(self) -> None:
        for test, (allowed, reason) in self.WITHOUT_THE_DOOR.items():
            with self.subTest(test=test):
                self.assertIn(test, self.tests)
                self.assertFalse(release_run.uses_debug_build(test))
                self.assertTrue(allowed)
                self.assertTrue(reason)
                self.assertEqual(Counter(self.needs_a_door(test)), Counter(allowed))

    def test_an_unexpected_door_on_an_exempted_test_is_flagged(self) -> None:
        test = "task::a_caller_that_stood_still_hears_the_exit_code"
        allowed = list(self.WITHOUT_THE_DOOR[test][0])
        self.assertEqual(self.unexpected_doors(test, allowed), [])
        self.assertEqual(self.unexpected_doors(test, [*allowed, "test-memory"]), ["test-memory"])
        self.assertEqual(
            self.unexpected_doors(test, [*allowed, "a_caller_that_stood_still_hears_the_exit_code: owner: fail"]),
            ["a_caller_that_stood_still_hears_the_exit_code: owner: fail"],
        )
        self.assertEqual(
            self.unexpected_doors(test, [*allowed, allowed[0]]),
            [allowed[0]],
        )


def start(name: str, digest: str, starts: int = 1) -> dict[str, object]:
    return {"name": name, "sha256": digest, "starts": starts}


class ReleaseRunProgramTests(unittest.TestCase):
    """Which program a test started, as the results name it."""

    KNOWN = {"a": "archive", "d": "debug_build", "f": "failing_program", "w": "archive_wall", "v": "debug_wall"}

    def named(self, *found: dict[str, object]) -> str:
        own = start("run-123", "t")
        return release_run.what_started(release_run.name_programs([own, *found], self.KNOWN, "run-123", "t"))

    def test_each_kind_of_program_has_its_own_word(self) -> None:
        for found, word in [
            ([], "none"),
            ([start("sandyard", "a", 3), start("sandyard-wall", "w")], "archive"),
            # The content counts and not the name: a test may put the program anywhere.
            ([start("starter", "a")], "archive"),
            ([start("sandyard", "d")], "debug_build"),
            # The test file plays Sandyard: its own program lies under the name of Sandyard, or another one.
            ([start("sandyard", "t")], "test_program"),
            ([start("decider", "t")], "test_program"),
            ([start("sandyard", "f")], "failing_program"),
            ([start("sandyard", "x")], "other"),
            ([start("sandyard-wall", "w")], "wall_only"),
            ([start("sandyard-wall", "v")], "wall_only"),
            ([start("sandyard-wall", "x")], "wall_only"),
            # Something that has only the size of Sandyard.
            ([start("other", "x")], "none"),
        ]:
            with self.subTest(found=found):
                self.assertEqual(self.named(*found), word)

    def test_the_archive_beside_another_sandyard_is_mixed(self) -> None:
        for other in [start("sandyard", "d"), start("sandyard", "t"), start("sandyard", "x"), start("sandyard", "f")]:
            with self.subTest(other=other):
                self.assertEqual(self.named(start("sandyard", "a"), other), "mixed")

    def test_a_blind_watcher_gives_no_answer(self) -> None:
        name = lambda found: release_run.name_programs(found, self.KNOWN, "run-123", "t")
        # The runner itself starts the test program, so an answer without that start is wrong.
        for found in (None, [], [start("sandyard", "a")], [start("run-123", "x")]):
            with self.subTest(found=found):
                self.assertIsNone(name(found))
        self.assertEqual(release_run.what_started(None), "unknown")

    def test_a_second_start_under_the_own_name_is_listed(self) -> None:
        programs = release_run.name_programs(
            [start("run-123", "t", 3), start("sandyard", "a")], self.KNOWN, "run-123", "t")
        self.assertEqual(programs, [
            {"kind": "test_program_again", "name": "run-123", "sha256": "t", "starts": 2},
            {"kind": "archive", "name": "sandyard", "sha256": "a", "starts": 1},
        ])
        self.assertEqual(release_run.what_started(programs), "archive")

    def test_each_test_is_counted_once(self) -> None:
        entries = [{"test": test, "started": word} for test, word in [
            ("a::one", "archive"), ("a::two", "none"), ("a::two", "none"),
            ("a::three", "archive"), ("a::three", "debug_build"),
            ("a::four", "archive"), ("a::four", "unknown"),
        ]]
        self.assertEqual(release_run.count_started(entries), {"archive": 1, "mixed": 1, "none": 1, "unknown": 1})

    def test_a_test_needs_sandyard_only_when_it_fails_with_the_program_that_only_fails(self) -> None:
        def run(result: str, *kinds: str) -> dict[str, object]:
            return {"result": result, "detail": result, "programs": [{"kind": kind} for kind in kinds]}

        good = run("passed", "archive")
        for first, again, needed, why in [
            (good, run("failed", "failing_program"), True, "it failed with the program that only fails"),
            (good, run("passed", "failing_program"), False, "it passed although the program in this place only failed"),
            (good, run("passed"), False, "it passed and never started the program in this place"),
            (good, run("passed", "test_program"), False, "it passed and never started the program in this place"),
            # From here on nobody knows.
            (good, run("failed"), None, "it failed, but never started the program in this place"),
            (good, run("failed", "failing_program", "archive"), None, "it found a Sandyard in another place"),
            (good, run("passed", "debug_build"), None, "it found a Sandyard in another place"),
            (good, run("skipped", "failing_program"), None, "the second run gave no answer: skipped"),
            (good, run("passed") | {"programs": None}, None, "nobody saw which programs it started"),
            (run("failed", "archive"), None, None, "it did not pass with Sandyard either"),
        ]:
            with self.subTest(why=why, again=again):
                self.assertEqual(release_run.needed_sandyard(first, again), (needed, why))

    def test_named_tests_are_repeated_once_in_each_setting(self) -> None:
        rows = [
            ("One", "a::one,a::two", {"door", "cases:2"}),
            ("Two", "a::one", {"door"}),
            ("Three", "a::one", {"nono_rule"}),
            ("Four", "needs a person: a::one", set()),
        ]
        self.assertEqual(release_run.rows_to_repeat(rows, ["a::one"]),
                         ([("One", "a::one", {"door"}), ("Three", "a::one", {"nono_rule"})], []))
        self.assertEqual(release_run.rows_to_repeat(rows, ["a::two, a::gone"]),
                         ([("One", "a::two", {"door"})], ["a::gone"]))
        self.assertEqual(len(release_run.rows_to_repeat(rows, ["all"])[0]), 3)
        self.assertEqual(release_run.rows_to_repeat(rows, [""]), ([], []))

    def test_the_program_that_only_fails_has_its_own_exit_code(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-release-") as folder:
            program = Path(folder) / "sandyard"
            program.write_text(release_run.FAILING_PROGRAM, encoding="utf-8")
            program.chmod(0o755)
            for words in ([], ["--version"], ["run", "--", "true"]):
                done = subprocess.run([program, *words], capture_output=True, text=True)
                self.assertEqual((done.returncode, done.stdout), (97, ""))
                self.assertIn("only fails", done.stderr)

    def test_the_program_that_only_fails_can_be_packed(self) -> None:
        # Tests of the installation pack the program in the place of Sandyard. Without this they end before a start.
        pattern = "GLIBC_2\\.[0-9]*"
        self.assertIn(f"grep -aho '{pattern}'", (ROOT / "packaging" / "archive.sh").read_text(encoding="utf-8"))
        self.assertRegex(release_run.FAILING_PROGRAM, pattern)

    def test_the_results_name_the_files_of_the_tests_only_when_they_are_those_of_a_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-release-") as folder:
            repo = make_fixture_repo(Path(folder))
            self.assertEqual(release_run.tests_tree(repo), head(repo, "HEAD^{tree}"))
            # cargo reads files that Git does not know, for example its settings.
            (repo / "notes.txt").write_text("Git does not know it.\n", encoding="utf-8")
            self.assertEqual(release_run.tests_tree(repo), "")
            (repo / "notes.txt").unlink()
            self.assertEqual(release_run.tests_tree(repo), head(repo, "HEAD^{tree}"))
            (repo / "CHANGELOG.md").write_text("changed\n", encoding="utf-8")
            self.assertEqual(release_run.tests_tree(repo), "")
            self.assertEqual(release_run.tests_tree(repo / "bin"), "")

    def test_the_workflow_that_starts_the_machine_is_left_out_of_the_files_of_the_tests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-release-") as folder:
            repo = make_fixture_repo(Path(folder))
            workflows = repo / ".github" / "workflows"
            workflows.mkdir(parents=True, exist_ok=True)
            (workflows / "ci.yml").write_text("name: of the commit\n", encoding="utf-8")
            commit_all(repo)
            released = head(repo, "HEAD^{tree}")
            (workflows / "suite.yml").write_text("name: of the machine\n", encoding="utf-8")
            commit_all(repo)
            machine = head(repo, "HEAD^{tree}")

            self.assertEqual(release_run.tests_tree(repo), machine)
            self.assertNotEqual(machine, released)
            index = (repo / ".git" / "index").read_bytes()
            self.assertEqual(release_run.tests_tree(repo, "suite.yml"), released)
            self.assertEqual((repo / ".git" / "index").read_bytes(), index)
            self.assertEqual(head(repo, "HEAD^{tree}"), machine)
            # A file that is not there, and one that is no workflow, give no tree.
            for name in ("other.yml", "", "../../CHANGELOG.md", "ci.yml/../suite.yml", "suite.yml\n"):
                self.assertEqual(release_run.tests_tree(repo, name), "", name)
            # Another change beside the workflow stays in the tree, so no commit has it.
            (repo / "CHANGELOG.md").write_text("changed\n", encoding="utf-8")
            self.assertEqual(release_run.tests_tree(repo, "suite.yml"), "")
            commit_all(repo)
            self.assertNotIn(release_run.tests_tree(repo, "suite.yml"), ("", released, machine))

    def test_only_the_rows_in_the_file_run_and_an_unknown_one_is_named(self) -> None:
        rows = [("One", "a::b", set()), ("Two", "c::d", {"door"}), ("Three", "e::f", set())]
        with tempfile.TemporaryDirectory(prefix="test-release-") as folder:
            named = Path(folder) / "rows"
            named.write_text("Two\n\nOne\n", encoding="utf-8")
            self.assertEqual(release_run.named_rows(rows, named), (rows[:2], []))
            named.write_text("Two\nTw\n", encoding="utf-8")
            self.assertEqual(release_run.named_rows(rows, named), ([rows[1]], ["Tw"]))

    def test_the_sums_come_from_the_archive_itself(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-release-") as folder:
            base = Path(folder)
            for name, text in [("sandyard", PRETEND_SANDYARD), ("sandyard-wall", PRETEND_WALL)]:
                (base / name).write_bytes(text)
            packed = base / "sandyard.tar.gz"
            with tarfile.open(packed, "w:gz") as tar:
                for name in ("sandyard", "sandyard-wall"):
                    tar.add(base / name, name)
            self.assertEqual(release_run.archive_sums(packed), {
                "archive": hashlib.sha256(packed.read_bytes()).hexdigest(),
                "sandyard": SANDYARD_SHA,
                "sandyard-wall": WALL_SHA,
            })

    def test_only_a_regular_file_is_read_as_the_archive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-release-") as folder:
            pipe = Path(folder) / "pipe"
            os.mkfifo(pipe)

            def waited(*_signal: object) -> None:
                raise TimeoutError("it waits for somebody who writes")

            before = signal.signal(signal.SIGALRM, waited)
            self.addCleanup(signal.signal, signal.SIGALRM, before)
            self.addCleanup(signal.alarm, 0)
            signal.alarm(10)
            with self.assertRaises(release_run.measure.Unreadable) as stopped:
                release_run.archive_sums(pipe)
            self.assertIn("is no regular file", str(stopped.exception))

    def test_a_watcher_that_ends_gives_no_answer_any_more(self) -> None:
        sizes = [1]
        for script, error in [
            ("echo '{\"error\": \"no root\"}'", "no root"),
            ("exit 1", "does not answer"),
            ("echo '{\"ready\": true}'; read -r line", "does not answer"),
        ]:
            with self.subTest(script=script):
                starts = release_run.Starts([], ["/bin/sh", "-c", script])
                starts.begin(sizes)
                self.assertIsNone(starts.end())
                self.assertIn(error, starts.error)
                starts.close()

    def test_a_lost_start_spoils_only_its_own_test(self) -> None:
        answers = ['{"ready": true}', '{"begun": true}', '{"error": "lost"}', '{"begun": true}', "[]"]
        script = "\n".join(f"echo '{answer}'; read -r line" for answer in answers)
        starts = release_run.Starts([], ["/bin/sh", "-c", script])
        starts.begin([1])
        with redirect_stdout(io.StringIO()) as shown:
            self.assertIsNone(starts.end())
        self.assertIn("lost", shown.getvalue())
        starts.begin([1])
        self.assertEqual(starts.end(), [])
        starts.close()

    def test_the_watcher_must_see_the_temporary_folders(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-release-") as folder:
            with mock.patch.object(tempfile, "gettempdir", return_value=folder):
                places = release_run.places_of_programs(ROOT / "target")
        for place in [ROOT / "target", Path.home(), Path("/usr/lib"), Path(folder), Path("/tmp"), Path("/var/tmp")]:
            self.assertIn(place, places)

    def test_mount_points_name_each_file_system_once(self) -> None:
        self.assertEqual(release_starts.mount_points(
            "22 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n"
            "23 22 0:5 / /with\\040space rw - tmpfs tmpfs rw\n"
            "24 22 8:1 /x /again rw - ext4 /dev/sda1 rw\n"
            "25 22 0:9 / /auto rw - autofs systemd-1 rw\n"), ["/again", "/with space"])


class WatcherOfStartsTests(unittest.TestCase):
    """The real watcher. It needs root, so it runs only on a throwaway machine."""

    def test_the_kernel_names_every_program_that_really_ran(self) -> None:
        if os.environ.get("GITHUB_ACTIONS") != "true":
            print("SKIPPED the watcher of started programs needs root on a throwaway machine")
            return
        (ROOT / "target").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="starts-", dir=ROOT / "target") as folder:
            base = Path(folder)
            program = base / "program"
            shutil.copy2("/usr/bin/true", program)
            size, digest = program.stat().st_size, release_run.sha256(program)
            failing = base / "sandyard"
            failing.write_text(release_run.FAILING_PROGRAM, encoding="utf-8")
            failing.chmod(0o755)
            starts = release_run.Starts([base])
            self.addCleanup(starts.close)
            self.assertIsNone(starts.error)
            # A place that cannot be watched is an error and not only a gap.
            gone = release_run.Starts([base, base / "gone"])
            self.addCleanup(gone.close)
            self.assertIn("gone", str(gone.error))

            # What ran before does not count, nor what is only read.
            subprocess.run([program], check=True)
            starts.begin([size])
            program.read_bytes()
            self.assertEqual(starts.end(), [])

            # Under another name, already deleted, and in the shell of another program.
            starts.begin([size])
            other = base / "other"
            other.hardlink_to(program)
            subprocess.run([other], check=True)
            other.unlink()
            subprocess.run(["/bin/sh", "-c", f"{program}; {program}; exit 0"], check=True)
            self.assertEqual(starts.end(), [start("other", digest), start("program", digest, 2)])

            # A script is seen with its own name, although the shell runs it. The name is enough here.
            starts.begin([])
            self.assertEqual(subprocess.run([failing], capture_output=True).returncode, 97)
            subprocess.run([program], check=True)
            self.assertEqual(starts.end(), [start("sandyard", release_run.sha256(failing))])


class ReleaseRunResultTests(unittest.TestCase):
    """A whole run with invented tests: shell scripts that start the program in the place of Sandyard or do not."""

    TESTS = {
        "starts": '"$PLACE/sandyard" || exit 1',
        "ignores": '"$PLACE/sandyard" || :',
        "source": ":",
        "plays": 'cp "$0" "$PLACE/played"; PLAYED=1 "$PLACE/played"',
        "breaks": "exit 1",
        "skips": "echo SKIPPED",
        "stands": 'mkdir -p "$PLACE/other" && cp "$PLACE/../stand-in" "$PLACE/other/sandyard" && "$PLACE/other/sandyard"',
        # As the test of two ends says it, which it may only with the switch of run.py.
        "misses": '[ -z "$SANDYARD_TEST_SAME_TENTH_MAY_MISS" ] || '
                  "echo 'NOT SHOWN: same tenth not reached, smallest gap 173 ms'",
        "fraction": "echo 'NOT SHOWN: same tenth not reached, smallest gap 100.5 ms'",
        "oomd": "echo 'NOT SHOWN: unguarded turn skipped because systemd-oomd is active for this user'",
        "oomd_unknown": "echo 'NOT SHOWN: unguarded turn skipped because systemd-oomd state could not be read'",
        "other_not_shown": "echo 'NOT SHOWN: something else'",
    }

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="test-release-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.place = self.base / "place"
        self.log = self.base / "log"
        self.helper: Path | None = None
        for folder in ("place", "installed", "originals"):
            (self.base / folder).mkdir()
        self.installed = tuple(self.script(f"installed/{name}", f"# archive {name}")
                               for name in ("sandyard", "sandyard-wall", "nono", "pixi"))
        self.built = [self.script(f"originals/{name}", f"# built {name}") for name in ("sandyard", "sandyard-wall")]
        cases = "\n".join(f"{name}) {body} ;;" for name, body in self.TESTS.items())
        text = (f'[ -z "$PLAYED" ] || exit 0\nPLACE="{self.place}"\ncase "$2" in\n{cases}\nesac\n'
                "echo 'test result: ok. 1 passed; 0 failed; 0 ignored;'")
        self.bins = {crate: self.script(f"{crate}-123", f"# {crate}\n{text}") for crate in ("a", "keyroute")}

    # In the place of the kernel, each script says itself that it was started.
    NOTE = 'echo "${0##*/} $(sha256sum <"$0")" >>'

    def script(self, name: str, text: str) -> Path:
        path = self.base / name
        path.write_text(f'#!/bin/sh\n{self.NOTE}"{self.log}"\n{text}\n', encoding="utf-8")
        path.chmod(0o755)
        return path

    def check(self, tests: str, repeat: list[str] | None = None, sees: bool = True) -> tuple[int, dict[str, object]]:
        log = self.log

        class Seen:
            error = None

            def begin(self, _sizes: list[int]) -> None:
                log.write_text("", encoding="utf-8")

            def end(self) -> list[dict[str, object]] | None:
                lines = [line.split() for line in log.read_text(encoding="utf-8").splitlines()]
                return [start(line[0], line[1]) for line in lines] if sees else None

        rows = [("Row", tests, {"door"})]
        if repeat is not None:
            rows, missing = release_run.rows_to_repeat(rows, repeat)
            self.assertEqual(missing, [])
        real_run = release_run.run
        note = self.NOTE + f'"{log}"\n'
        failing = release_run.FAILING_PROGRAM.replace("#!/bin/sh\n", "#!/bin/sh\n" + note)

        def run(cmd: list[str], **words: object) -> subprocess.CompletedProcess[str]:
            # Nothing here may change this computer.
            if cmd[0] in ("sudo", "bash", "ip") or cmd[-1] == "setup":
                return subprocess.CompletedProcess(cmd, 0, "")
            return real_run(cmd, **words)

        out = self.base / "results.json"
        with (mock.patch.multiple(release_run, run=run, FAILING_PROGRAM=failing,
                                  door_helper_for_system=lambda _os_id, wall: self.helper or wall,
                                  detect_system=lambda: ("Test", "ubuntu", "24.04", "7", "x86_64"),
                                  read_sandyard_version=lambda _sandyard: (VERSION, "0123456789ab"),
                                  verify_test_launcher_matches_archive=lambda *_a, **_k: None,
                                  has_active_graphical_session=lambda _uid: False,
                                  start_user_session=lambda: None, stop_user_session=lambda _handle: None),
              mock.patch.object(release_run.time, "sleep"), redirect_stdout(io.StringIO()) as printed):
            code = release_run.check_installed(
                release_run.argparse.Namespace(out=out, rows=None, added_workflow=None, repeat_without_sandyard=repeat), rows, self.bins, self.place,
                self.base / "originals", self.installed, "the sum of the archive", Seen(), tree=release_run.tests_tree())
        # A setup failure can stop the run before either the table or the results file exists.
        self.table = printed.getvalue().partition("\nRequirement")[2]
        return code, json.loads(out.read_text(encoding="utf-8"))

    def test_a_failure_after_a_skip_names_both_tests_in_the_final_table(self) -> None:
        code, said = self.check("a::skips,a::breaks")
        [row] = said["results"]
        self.assertEqual((code, row["result"]), (1, "failed"))
        self.assertEqual(row["detail"], "a::skips: SKIPPED; a::breaks: exit 1")
        self.assertIn(row["detail"], self.table)

    def test_the_results_say_for_each_test_what_it_started(self) -> None:
        archive, built = release_run.sha256(self.installed[0]), release_run.sha256(self.built[0])
        code, said = self.check("a::starts,a::source,a::plays,keyroute::starts,a::breaks,a::ignores")
        self.assertEqual(code, 1)
        self.assertEqual((said["sandyard_sha256"], said["archive_sha256"]), (archive, "the sum of the archive"))
        [row] = said["results"]
        self.assertEqual((row["requirement"], row["result"], row["detail"]), ("Row", "failed", "exit 1"))
        self.assertEqual([(run["test"], run["result"], run.get("started")) for run in row["runs"]], [
            ("a::starts", "passed", "archive"),
            ("a::source", "passed", "none"),
            ("a::plays", "passed", "test_program"),
            ("keyroute::starts", "passed", "debug_build"),
            ("a::breaks", "failed", "none"),
            ("a::ignores", "passed", "archive"),  # after the red one, so it is not hidden
        ])
        # `plays` starts its own program, but does not say that it is in the place of the installed one.
        self.assertEqual(row["test_build"], ["keyroute::starts"])
        self.assertEqual(row["runs"][0]["programs"],
                         [{"kind": "archive", "name": "sandyard", "sha256": archive, "starts": 1}])
        self.assertEqual(row["runs"][3]["programs"],
                         [{"kind": "debug_build", "name": "sandyard", "sha256": built, "starts": 1}])
        self.assertEqual([run["in_place_sha256"] for run in row["runs"][:4]], [archive, archive, archive, built])
        self.assertEqual(said["tests_by_program"], {"archive": 2, "debug_build": 1, "none": 2, "test_program": 1})
        # The installed program is back in its place.
        self.assertEqual(release_run.sha256(self.place / "sandyard"), archive)

    def test_a_case_that_this_computer_cannot_show_is_in_the_results(self) -> None:
        code, said = self.check("a::misses,a::source")
        [row] = said["results"]
        self.assertEqual((code, row["result"]), (0, "passed"))
        self.assertEqual(row["not_shown"], ["same tenth not reached, smallest gap 173 ms"])
        line = "not shown on this system: " + row["not_shown"][0]
        self.assertIn(line, self.table)
        self.assertIn("passed", self.table.split(line)[0])
        self.assertNotIn("not_shown", self.check("a::source")[1]["results"][0])
        self.assertNotIn("not shown on this system:", self.table)

    def test_a_fraction_of_a_millisecond_survives_the_table_and_json(self) -> None:
        code, said = self.check("a::fraction")
        [row] = said["results"]
        self.assertEqual((code, row["result"]), (0, "passed"))
        gap = "same tenth not reached, smallest gap 100.5 ms"
        self.assertEqual(row.get("not_shown"), [gap])
        self.assertIn(gap, self.table)

    def test_an_active_oomd_not_shown_line_survives_and_unknown_ones_are_ignored(self) -> None:
        for test_name, reason in (
            ("a::oomd", "unguarded turn skipped because systemd-oomd is active for this user"),
            ("a::oomd_unknown", "unguarded turn skipped because systemd-oomd state could not be read"),
        ):
            code, said = self.check(test_name)
            [row] = said["results"]
            self.assertEqual((code, row["result"]), (0, "passed"))
            self.assertEqual(row.get("not_shown"), [reason])
            self.assertIn(f"not shown on this system: {reason}", self.table)

        code2, said2 = self.check("a::other_not_shown")
        [row2] = said2["results"]
        self.assertEqual((code2, row2["result"]), (0, "passed"))
        self.assertNotIn("not_shown", row2)
        self.assertNotIn("not shown on this system:", self.table)

    def test_a_run_that_nobody_watched_is_no_success(self) -> None:
        code, said = self.check("a::starts", sees=False)
        self.assertEqual((code, said["results"][0]["result"]), (1, "passed"))
        self.assertEqual(said["results"][0]["runs"][0]["started"], "unknown")
        self.assertEqual(self.check("a::starts")[0], 0)

    def test_the_page_counts_a_test_only_when_its_start_was_seen(self) -> None:
        archive, wall = (release_run.sha256(path) for path in self.installed[:2])
        built = release.BuiltArchive("0123456789ab" + "0" * 28, b"", b"", "the sum of the archive", archive, wall,
                                     "", "", "", "", "0123456789ab" + "1" * 28)
        table = [release.Requirement("Row", ("a::starts",), False, "")]
        nobody = release.PersonResults("tested", {})
        results = self.base / "results.json"
        self.assertEqual(self.check("a::starts")[0], 0)
        self.assertEqual(release.validate_results(table, built, release.parse_auto_results(results), nobody), [])
        self.assertEqual(self.check("a::starts", sees=False)[0], 1)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.validate_results(table, built, release.parse_auto_results(results), nobody)
        self.assertEqual(ctx.exception.problems, [
            "automated result: nobody saw which program a::starts started "
            "(run tests/release/run.py again on Test): Row"])
        # As a results file without the runs, or with a run that says nothing.
        for runs in (None, [], [{"test": "a::starts"}], [{"test": "a::other", "started": "archive"}]):
            said = json.loads(results.read_text(encoding="utf-8"))
            said["results"][0]["runs"] = runs
            results.write_text(json.dumps(said), encoding="utf-8")
            with self.subTest(runs=runs), self.assertRaises(release.ReleaseError) as ctx:
                release.validate_results(table, built, release.parse_auto_results(results), nobody)
            self.assertEqual(ctx.exception.problems, [
                "automated result does not say which program a::starts started "
                "(run tests/release/run.py again on Test): Row"])

        # An empty results list is refused.
        empty = json.loads(results.read_text(encoding="utf-8"))
        empty["results"] = []
        results.write_text(json.dumps(empty), encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as ctx:
            release.parse_auto_results(results)
        self.assertIn("automated results: 'results' must be a non-empty list", ctx.exception.problems)

    def test_the_page_counts_only_the_starts_of_a_good_run(self) -> None:
        archive, wall = (release_run.sha256(path) for path in self.installed[:2])
        built = release.BuiltArchive("0123456789ab" + "0" * 28, b"", b"", "the sum of the archive", archive, wall,
                                     "", "", "", "", "0123456789ab" + "1" * 28)
        table = [release.Requirement("Row", ("a::starts",), False, "")]
        nobody = release.PersonResults("tested", {})
        results = self.base / "results.json"
        self.assertEqual(self.check("a::starts")[0], 0)
        written = json.loads(results.read_text(encoding="utf-8"))
        again = "(run tests/release/run.py again on Test): Row"

        def page(started: list[str], test_build: list[str]) -> list[str]:
            said = json.loads(json.dumps(written))
            row = said["results"][0]
            row["runs"] = [row["runs"][0] | {"started": word} for word in started]
            row["test_build"] = test_build
            results.write_text(json.dumps(said), encoding="utf-8")
            try:
                release.validate_results(table, built, release.parse_auto_results(results), nobody)
            except release.ReleaseError as e:
                return e.problems
            return []

        for started, test_build in [(["archive"], []), (["none"], []), (["wall_only"], []),
                                    (["test_program"], []), (["debug_build"], ["a::starts"]),
                                    (["archive"], ["a::starts"])]:
            with self.subTest(started=started, test_build=test_build):
                self.assertEqual(page(started, test_build), [])
        for started, test_build in [(["debug_build"], []), (["mixed"], []), (["mixed"], ["a::starts"]),
                                    (["other"], []), (["failing_program"], []), (["failing_program"], ["a::starts"]),
                                    (["archive_wall"], []), (["anything"], [])]:
            with self.subTest(started=started, test_build=test_build):
                self.assertEqual(page(started, test_build), [
                    f"automated result: a::starts started {started[0]!r}, which a release does not count {again}"])
        # A second entry of the same test hides nothing.
        for started in (["unknown", "archive"], ["archive", "unknown"], ["archive", "archive"]):
            with self.subTest(started=started):
                self.assertEqual(page(started, []), [f"automated result names a::starts more than once in its runs {again}"])

    def test_only_the_named_stand_in_of_a_test_is_no_other_sandyard(self) -> None:
        archive, wall = (release_run.sha256(path) for path in self.installed[:2])
        built = release.BuiltArchive("0123456789ab" + "0" * 28, b"", b"", "the sum of the archive", archive, wall,
                                     "", "", "", "", "0123456789ab" + "1" * 28)
        table = [release.Requirement("Row", ("a::stands",), False, "")]
        nobody = release.PersonResults("tested", {})
        stand_in = self.script("stand-in", "# no Sandyard")
        another = self.script("another", "# another program")

        def page(named: dict[str, tuple[tuple[str, Path | bytes], ...]]) -> tuple[str, list[str]]:
            with mock.patch.dict(release_run.STAND_INS, named, clear=True):
                said = self.check("a::stands")[1]
            started = said["results"][0]["runs"][0]["started"]
            try:
                release.validate_results(table, built, release.parse_auto_results(self.base / "results.json"), nobody)
            except release.ReleaseError as e:
                return started, e.problems
            return started, []

        for named in ({"a::stands": (("sandyard", stand_in),)}, {"a::stands": (("sandyard", stand_in.read_bytes()),)}):
            with self.subTest(named=named):
                self.assertEqual(page(named), ("none", []))
        refused = ["automated result: a::stands started 'other', which a release does not count "
                   "(run tests/release/run.py again on Test): Row"]
        for named in ({}, {"a::starts": (("sandyard", stand_in),)}, {"a::stands": (("sandyard", another),)},
                      {"a::stands": (("sandyard-0.2", stand_in),)}):
            with self.subTest(named=named):
                self.assertEqual(page(named), ("other", refused))

    def test_every_stand_in_of_the_table_counts_and_no_other_start(self) -> None:
        """Each start under the name of Sandyard that the tests of the table make with something else, as the
        watcher sees it, and the page of the results with them."""
        fake = lambda version: release_run.installer_fake("sandyard", version)  # noqa: E731
        bash = Path("/usr/bin/bash")
        seen = {
            "install::a_changed_byte_is_refused_before_anything_is_started": [("sandyard", fake("new"))],
            "install::nothing_changes_while_a_yard_runs": [("sandyard", bash), ("sandyard", fake("new"))],
            "upgrade::nothing_older_may_still_work": [("sandyard-0.2", bash)],
        }
        starter = b'#!/bin/sh\nshift\nexec "$@"\n'
        ask = b'#!/bin/sh\n[ "$1" = ls ] && exec cat "${0%/bin/*}/listed"\nexec cat "${0%/bin/*}/said"\n'
        gone = b'#!/bin/sh\nrm "$0"\nexec cat "${0%/bin/*}/said"\n'
        seen.update({f"doorway::{test}": [("sandyard", starter)] for test in (
            "the_keys_of_the_owner_are_out_of_reach", "the_names_of_the_keys_are_out_of_reach",
            "the_files_of_a_preset_are_protected_in_a_whole_yard", "exactly_the_files_of_the_plan_stay_open",
            "an_empty_list_lets_no_packet_out", "one_allowed_name_opens_one_port_and_not_the_address",
            "the_port_dies_with_the_filter", "yards_at_the_same_time_keep_their_own_filter")})
        seen["orca_script::an_unknown_name_inside_a_fact_does_not_reach_the_report"] = [("sandyard", ask), ("sandyard", gone)]
        seen["orca_script::an_end_without_a_known_result_is_still_an_end"] = [("sandyard", ask)]
        self.assertEqual(set(release_run.STAND_INS), set(seen))
        # The text of each stand-in matches what the Rust test writes.
        install = (ROOT / "tests/install.rs").read_text(encoding="utf-8")
        self.assertIn(
            '"#!/bin/sh\\necho {name} of {version} >>\\"$HOME/started\\"\\n\\\n'
            '         [ \\"$1\\" != delete ] || . \\"$HOME/answers\\"\\n# GLIBC_2.34\\n"', install)
        self.assertEqual(fake("new"), b'#!/bin/sh\necho sandyard of new >>"$HOME/started"\n'
                                      b'[ "$1" != delete ] || . "$HOME/answers"\n# GLIBC_2.34\n')
        doorway = (ROOT / "tests/doorway.rs").read_text(encoding="utf-8")
        self.assertIn('helpers::write(&starter, "#!/bin/sh\\nshift\\nexec \\"$@\\"\\n", 0o700);', doorway)
        orca = (ROOT / "tests/orca_script.rs").read_text(encoding="utf-8")
        self.assertIn(
            'let pretend = "#!/bin/sh\\n[ \\"$1\\" = ls ] && exec cat \\"${0%/bin/*}/listed\\"\\n'
            'exec cat \\"${0%/bin/*}/said\\"\\n";',
            orca,
        )
        self.assertIn(
            'let gone = "#!/bin/sh\\nrm \\"$0\\"\\nexec cat \\"${0%/bin/*}/said\\"\\n";',
            orca,
        )
        upgrade = (ROOT / "tests/upgrade.rs").read_text(encoding="utf-8")
        self.assertIn("cp /usr/bin/bash sandyard-0.2", upgrade)
        tests = {t.strip() for _req, cell, _tags in release_run.load_table(release_run.TABLE) for t in cell.split(",")}
        archive, wall = "a" * 64, "b" * 64
        built = release.BuiltArchive("0123456789ab" + "0" * 28, b"", b"", "c" * 64, archive, wall, "", "", "", "",
                                     release.source_of(ROOT, "HEAD"))
        nobody = release.PersonResults("tested", {})

        def page(test: str, starts: list[tuple[str, Path | bytes]]) -> tuple[str, list[str]]:
            found = [start("run-123", "t"), start("sandyard", archive)]
            for name, made in starts:
                digest = release_run.sha256(made) if isinstance(made, Path) else hashlib.sha256(made).hexdigest()
                found.append(start(name, digest))
            programs = release_run.name_programs(found, {archive: "archive"}, "run-123", "t",
                                                 release_run.stand_ins_of(test))
            started = release_run.what_started(programs)
            row = {"requirement": "Row", "result": "passed", "tests": [test], "test_build": [], "detail": "passed",
                   "runs": [{"test": test, "result": "passed", "started": started, "programs": programs}]}
            results = Path(self.tmp.name) / "page.json"
            write_auto(results, sandyard_sha=archive, wall_sha=wall, rows=[row], archive_sha="c" * 64, repo=ROOT)
            try:
                release.validate_results([release.Requirement("Row", (test,), False, "")], built,
                                         release.parse_auto_results(results), nobody)
            except release.ReleaseError as e:
                return started, e.problems
            return started, []

        for test, starts in seen.items():
            with self.subTest(test=test):
                self.assertIn(test, tests)
                self.assertEqual(page(test, starts), ("archive", []))
                # One more start under the name of Sandyard that nobody has named.
                for more in [("sandyard", b"another program"), ("sandyard", fake("old")),
                             ("sandyard-0.2", fake("new")), ("sandyard", Path("/usr/bin/env"))]:
                    started, problems = page(test, [*starts, more])
                    self.assertEqual(started, "mixed", more)
                    self.assertEqual(problems, [f"automated result: {test} started 'mixed', which a release does not "
                                                "count (run tests/release/run.py again on Ubuntu 24.04.2 LTS): Row"])

    def test_no_table_test_writes_an_unlisted_sandyard_stand_in(self) -> None:
        """Scan every integration test in requirements.tsv and its file-local helpers so any test
        that writes, copies, or mounts a stand-in named sandyard* fails here before a release."""
        def mask_strings_and_comments(text: str) -> str:
            out: list[str] = []
            i, n = 0, len(text)
            while i < n:
                c = text[i]
                if c == "/" and i + 1 < n and text[i + 1] == "/":
                    while i < n and text[i] != "\n":
                        out.append(" ")
                        i += 1
                elif c == "/" and i + 1 < n and text[i + 1] == "*":
                    depth = 1
                    out.append("  ")
                    i += 2
                    while i < n and depth > 0:
                        if text[i:i + 2] == "/*":
                            depth += 1
                            out.append("  ")
                            i += 2
                        elif text[i:i + 2] == "*/":
                            depth -= 1
                            out.append("  ")
                            i += 2
                        else:
                            out.append("\n" if text[i] == "\n" else " ")
                            i += 1
                elif (c == "r" or (c == "b" and i + 1 < n and text[i + 1] == "r")) and (
                    i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
                ):
                    j = i + (2 if c == "b" else 1)
                    hashes = 0
                    while j < n and text[j] == "#":
                        hashes += 1
                        j += 1
                    if j < n and text[j] == '"':
                        out.append(" " * (j - i + 1))
                        i = j + 1
                        end_tok = '"' + "#" * hashes
                        while i < n and not text.startswith(end_tok, i):
                            out.append("\n" if text[i] == "\n" else " ")
                            i += 1
                        if i < n:
                            out.append(" " * len(end_tok))
                            i += len(end_tok)
                    else:
                        out.append(c)
                        i += 1
                elif c == '"':
                    out.append(" ")
                    i += 1
                    while i < n and text[i] != '"':
                        if text[i] == "\\" and i + 1 < n:
                            out.append("\n" if text[i + 1] == "\n" else "  ")
                            i += 2
                        else:
                            out.append("\n" if text[i] == "\n" else " ")
                            i += 1
                    if i < n:
                        out.append(" ")
                        i += 1
                elif c == "'" and i + 2 < n and (text[i + 1] == "\\" or text[i + 2] == "'"):
                    out.append(" ")
                    i += 1
                    if i < n and text[i] == "\\":
                        out.append(" ")
                        i += 1
                    while i < n and text[i] != "'" and text[i] != "\n":
                        out.append(" ")
                        i += 1
                    if i < n and text[i] == "'":
                        out.append(" ")
                        i += 1
                else:
                    out.append(c)
                    i += 1
            return "".join(out)

        def parse_fns(text: str) -> dict[str, str]:
            masked = mask_strings_and_comments(text)
            fns: dict[str, str] = {}
            pat = re.compile(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\b")
            for m in pat.finditer(masked):
                name = m.group(1)
                brace = masked.find("{", m.end())
                semi = masked.find(";", m.end())
                if brace == -1 or (semi != -1 and semi < brace):
                    continue
                depth, i = 0, brace
                while i < len(masked):
                    if masked[i] == "{":
                        depth += 1
                    elif masked[i] == "}":
                        depth -= 1
                        if depth == 0:
                            body = text[m.start():i + 1]
                            fns[name] = fns.get(name, "") + "\n" + body
                            break
                    i += 1
            return fns

        def stand_in_reasons(mod: str, body: str) -> list[str]:
            code = re.sub(r"(?m)^\s*//.*$", "", body)
            reasons: list[str] = []
            if re.search(r"\.program\([^)]*sandyard", code):
                reasons.append("program(*sandyard*)")
            if re.search(r"\bexecutable\([^)]*sandyard", code):
                reasons.append("executable(*sandyard*)")
            if ("STARTER[0]" in code or '"/run/sandyard/sandyard"' in code) and "helpers::write" in code:
                reasons.append("starter script at STARTER[0]")
            if re.search(r"cp\s+/usr/bin/\S+\s+sandyard", code):
                reasons.append("cp /usr/bin/* sandyard*")
            if re.search(r'(?:fs::copy|helpers::install)\(\s*(?:Path::new\()?"/usr/bin/', code) and "sandyard" in code:
                reasons.append("copy/install /usr/bin/* -> sandyard*")
            # Catch direct or variable-bound writes/creates of a file named sandyard*
            # (e.g. `std::fs::write(dir.join("sandyard"), "#!/bin/sh\n...")` or
            # `let p = dir.join("sandyard"); fs::write(&p, ...)`), excluding known non-executable
            # paths (apparmor rule, directories, wall/data files) and install.rs archive fixtures.
            non_exec = re.compile(
                r"(?:^|/)(?:\.config/sandyard|apparmor(?:\.d)?/sandyard|(?:config|share|state|runtime)/sandyard|"
                r"sandyard-(?:wall|import|orders|prove|review|test|calls|arm|setup|offline|model|round|secret|"
                r"f\d+|marked|no-|key-|x86_64|aarch64|run|held|probe|foreign|new)|"
                r"sandyard\.(?:slice|service|toml|json|out|err|lock|new))$"
            )
            path_lit = r'"((?:[^"\n]*/)?sandyard(?:-[a-zA-Z0-9._-]+)?)"'
            write_call = r"\b(?:(?:std::)?fs::write|helpers::write|File::create)\s*\("
            skip_install_fixture = mod == "install" and "fn fake(" not in code and "release(" in code
            if not skip_install_fixture:
                for m in re.finditer(rf"{write_call}[^;]*?{path_lit}", code):
                    if not non_exec.search(m.group(1)):
                        reasons.append(f"writes stand-in {m.group(1)}")
                        break
                else:
                    for m in re.finditer(
                        rf"\blet\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^;]*?"
                        rf"(?:\.join|Path::new|PathBuf::from)\s*\(\s*{path_lit}",
                        code,
                    ):
                        var, name = m.group(1), m.group(2)
                        if non_exec.search(name) or "ensure_private_dir" in m.group(0):
                            continue
                        if re.search(rf"{write_call}\s*&?\s*{re.escape(var)}\b", code):
                            reasons.append(f"writes stand-in {name}")
                            break
            if mod == "install" and "release(" in code and ("home.command(home.link())" in code or "home.remove()" in code):
                reasons.append("runs installed fake sandyard")
            return reasons

        # Also scan tests/helpers/*.rs so a stand-in hidden in a shared helper is caught too.
        helper_fns: dict[str, str] = {}
        for helper_path in sorted((ROOT / "tests/helpers").glob("*.rs")):
            for fn, body in parse_fns(helper_path.read_text(encoding="utf-8")).items():
                helper_fns[fn] = helper_fns.get(fn, "") + "\n" + body
        helper_creators = {fn: r for fn, body in helper_fns.items() if (r := stand_in_reasons("helpers", body))}

        by_mod: dict[str, set[str]] = {}
        for _req, cell, _tags in release_run.load_table(release_run.TABLE):
            if cell.startswith("needs a person:"):
                continue
            for item in (t.strip() for t in cell.split(",") if t.strip()):
                if not item.startswith("lib::"):
                    mod, fn = item.split("::", 1)
                    by_mod.setdefault(mod, set()).add(fn.removesuffix("[ignored]"))

        found: dict[str, dict[str, list[str]]] = {}
        for mod, tests in sorted(by_mod.items()):
            path = ROOT / "tests" / f"{mod}.rs"
            if not path.exists():
                path = ROOT / "tests" / mod / "main.rs"
            self.assertTrue(path.exists(), f"missing test file for {mod}")
            fns = parse_fns(path.read_text(encoding="utf-8"))
            creators = {**helper_creators, **{fn: r for fn, body in fns.items() if (r := stand_in_reasons(mod, body))}}
            if not creators:
                continue
            all_fns = {**helper_fns, **fns}
            calls = {fn: set(re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", body)) & set(all_fns) - {fn}
                     for fn, body in all_fns.items()}
            for t in sorted(tests):
                fn_name = t.split("::")[-1]
                self.assertIn(fn_name, fns, f"{mod}::{t} not found in {path}")
                seen_fns: set[str] = set()
                stack = [fn_name]
                hit: dict[str, list[str]] = {}
                while stack:
                    cur = stack.pop()
                    if cur in seen_fns:
                        continue
                    seen_fns.add(cur)
                    if cur in creators:
                        hit[cur] = creators[cur]
                    stack.extend(calls.get(cur, ()))
                if hit:
                    found[f"{mod}::{t}"] = hit

        missing = sorted(set(found) - set(release_run.STAND_INS))
        extra = sorted(set(release_run.STAND_INS) - set(found))
        self.assertEqual(missing, [], f"table tests create stand-in sandyard* not listed in STAND_INS: "
                                      f"{ {k: found[k] for k in missing} }")
        self.assertEqual(extra, [], f"STAND_INS lists tests not detected as stand-in creators: {extra}")

    def test_timeout_overrides_stay_honest(self) -> None:
        self.assertEqual(release_run.test_timeout("prove-0123", "a_broken_control_or_a_missing_wall_is_never_held"), 600)
        self.assertEqual(release_run.test_timeout("prove-0123", "a_user_sees_what_holds_today_and_nothing_of_theirs_changes"), 300)
        self.assertEqual(release_run.test_timeout("prove_ten-0123", "as_long_as_for_a_user"), 660)
        self.assertEqual(release_run.test_timeout("four_yards-0123", "ten_yards_together_isolated_and_clean"), 900)
        self.assertEqual(release_run.test_timeout("live-0123", "other_test"), 300)

    def test_net_lock_lives_in_var_tmp_for_arch(self) -> None:
        # /run/lock is root-owned (0755) on Arch; /var/tmp is writable by non-root on Arch, Debian and Ubuntu.
        self.assertEqual(DEFAULT_NET_LOCK, Path("/var/tmp/sandyard-release-net.lock"))

    def test_a_test_that_started_sandyard_and_passes_without_it_is_no_success(self) -> None:
        for tests, code in [("a::ignores", 1), ("keyroute::ignores", 1), ("a::starts", 0), ("a::source,a::plays", 0)]:
            with self.subTest(tests=tests):
                done, said = self.check(tests, repeat=["all"])
                self.assertEqual({run["result"] for run in said["repeated_without_sandyard"]}, {"passed"})
                self.assertEqual(done, code)

    def test_another_wall_helper_after_the_setup_stops_the_run(self) -> None:
        self.helper = self.script("sandyard-wall", "# older")
        # It ends before any result is written, so there is no file to read.
        with redirect_stderr(io.StringIO()) as said, self.assertRaises(FileNotFoundError):
            self.check("a::starts")
        self.assertIn("is not the wall helper of the archive", said.getvalue())
        self.helper = self.installed[1]
        self.assertEqual(self.check("a::starts")[0], 0)

    def test_tests_that_use_up_a_limit_run_on_every_computer_that_may_be_changed(self) -> None:
        test = self.script("limit-123", '[ "$GITHUB_ACTIONS" = true ] || echo "SKIPPED it uses up a limit"\n'
                                        "echo 'test result: ok. 1 passed; 0 failed; 0 ignored;'")
        place = self.base / "installed"
        sums = [release_run.sha256(path) for path in self.installed[:2]]
        with mock.patch.dict(os.environ):
            os.environ.pop("GITHUB_ACTIONS", None)
            self.assertIn("SKIPPED", subprocess.run([test], capture_output=True, text=True).stdout)
            self.assertEqual(release_run.run_one_test(test, "limit", False, set(), place, *sums),
                             (True, "passed", False))

    def test_repeated_tests_say_whether_they_needed_sandyard(self) -> None:
        tests = "a::starts,a::ignores,a::source,a::plays,keyroute::starts,a::breaks"
        code, said = self.check(tests, repeat=["all"])
        self.assertEqual(code, 1)
        # Nobody can take these for the results of a release.
        self.assertNotIn("results", said)
        self.assertEqual(
            [(run["test"], run["result"], run["started"], run["needed_sandyard"],
              (run["without_sandyard"] or {}).get("result"), (run["without_sandyard"] or {}).get("started"))
             for run in said["repeated_without_sandyard"]], [
                ("a::starts", "passed", "archive", True, "failed", "failing_program"),
                ("a::ignores", "passed", "archive", False, "passed", "failing_program"),
                ("a::source", "passed", "none", False, "passed", "none"),
                ("a::plays", "passed", "test_program", False, "passed", "test_program"),
                ("keyroute::starts", "passed", "debug_build", True, "failed", "failing_program"),
                ("a::breaks", "failed", "none", None, None, None),
            ])
        self.assertEqual(release_run.sha256(self.place / "sandyard"), release_run.sha256(self.installed[0]))
        code, said = self.check(tests, repeat=["a::starts,a::source"])
        self.assertEqual((code, len(said["repeated_without_sandyard"])), (0, 2))


# Pretend tools for the C library of the Arm64 archive. FAULT makes one of them fail or give the wrong thing. It stands in
# the file `fault` beside them, because archive.sh lets no variable of the caller reach a compiler.
ARM64_LIBRARY_TOOLS = {
    # As the real one: it looks into the folders after -B, and says only the name when it finds nothing.
    "aarch64-linux-gnu-gcc": """
        case "$*" in
        -dumpversion) [ "${FAULT:-}" = gcc-14 ] && echo 14 || echo 13; exit ;;
        --version) echo 'aarch64-linux-gnu-gcc (Ubuntu 13.3.0) 13.3.0'; exit ;;
        esac
        for arg in "$@"; do case $arg in -print-file-name=*) name=${arg#*=} ;; esac; done
        for arg in "$@"; do case $arg in -B*) [ ! -e "${arg#-B}$name" ] || { echo "${arg#-B}$name"; exit; } ;; esac; done
        echo "$name"
        """,
    "apt-get": """
        echo "$*" >>"$TOOLS/apt-calls"; cp "$APT_CONFIG" "$TOOLS/apt.conf"
        cp "$(sed -n 's/^Dir::Etc::sourcelist "\\(.*\\)";$/\\1/p' "$APT_CONFIG")" "$TOOLS/sources.list"
        case "$2:${FAULT:-}" in
        update:unsigned) echo 'E: The repository is not signed.' >&2; exit 100 ;;
        update:*) exit 0 ;;
        download:no-package) echo 'E: Unable to locate package libc6-dev' >&2; exit 100 ;;
        esac
        version=2.39-0ubuntu8.14
        [ "${FAULT:-}" != old ] || version=2.39-0ubuntu8
        [ "${FAULT:-}" != cross ] || version=2.39-0ubuntu8cross1
        shift 2
        for package in "$@"; do echo "$version" >"${package}_${version}_arm64.deb"; done
        [ "${FAULT:-}" != nothing ] || rm libc6-dev_*
        [ "${FAULT:-}" != two ] || echo "$version" >libc6-dev_1_arm64.deb
        """,
    "dpkg-deb": """
        [ "$1" != --field ] || { cat "$2"; exit; }
        dir=$(mktemp -d); lib=$dir/usr/lib/aarch64-linux-gnu; gcc=$dir/usr/lib/gcc/aarch64-linux-gnu/13; mkdir -p "$lib" "$gcc"
        case $2 in
        */libc6-dev_*) (cd "$lib" && touch libc.a libm.a rcrt1.o Scrt1.o crti.o crtn.o libc.so libm.so) ;;
        */libc6_*) touch "$lib/ld-linux-aarch64.so.1" ;;
        */libgcc-13-dev_*) (cd "$gcc" && touch libgcc.a libgcc_eh.a crtbeginS.o crtendS.o libgcc_s.so) ;;
        */libgcc-s1_*) touch "$lib/libgcc_s.so.1" ;;
        esac
        [ "${FAULT:-}" != "${2##*/}" ] || rm -r "$dir/usr"/*
        tar -c -C "$dir" .; rm -r "$dir"
        """,
}


def write_arm64_library_tools(tools: Path) -> None:
    for name, text in ARM64_LIBRARY_TOOLS.items():
        (tools / name).write_text(f"#!/bin/sh\nset -eu\nTOOLS={shlex.quote(str(tools))}\n"
                                  f'[ ! -f "$TOOLS/fault" ] || FAULT=$(cat "$TOOLS/fault")\n{textwrap.dedent(text)}', encoding="utf-8")
        (tools / name).chmod(0o755)


def make_archive_source(work: Path) -> None:
    """A repository that is as small as the real packaging/archive.sh allows."""
    for name in ("packaging/archive.sh", "packaging/install.sh", "src/nono.rs", "src/conda.rs"):
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, work / name)
    names = ("LICENSE", "packaging/archive.sh", "packaging/install.sh", release.evidence.LIST, "src")
    (work / release.evidence.LIST).write_text("".join(f"{name}\n" for name in names), encoding="utf-8")
    (work / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (work / "README.md").write_text("# Sandyard\n", encoding="utf-8")
    (work / ".gitignore").write_text("target\n", encoding="utf-8")
    git(work, "init", "-q", "-b", "main")
    commit_all(work)


class Arm64TrialArchiveTests(unittest.TestCase):
    """Tests for Arm64 trial archives, release.py Arm64-switch refusal, and Arm64 agent pins."""

    def setUp(self) -> None:
        few_systems(self)
        few_sessions(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="test-arm64-trial-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = make_fixture_repo(self.base)
        self.table = self.repo / "tests" / "release" / "requirements.tsv"
        self.ubuntu = write_os_release(self.base / "ubuntu-release")

    def _pack_custom(
        self,
        *,
        sandyard: bytes = PRETEND_SANDYARD,
        wall: bytes = PRETEND_WALL,
        nono: str = f"0.83.0 {PRETEND_NONO_SHA}\n",
        pixi: str = f"0.87.0 {PRETEND_PIXI_SHA}\n",
        licences: str = "Third-party licences for Sandyard (x86_64-unknown-linux-gnu)\n\nMIT\n",
        archive_name: str = release.ARCHIVE_NAME,
    ) -> tuple[bytes, bytes]:
        buf = io.BytesIO()
        files = {
            "LICENSE": b"Apache-2.0\n",
            "README.md": b"# Sandyard\n",
            "THIRD-PARTY-LICENSES.txt": licences.encode("utf-8"),
            "nono-needed": nono.encode("utf-8"),
            "pixi-needed": pixi.encode("utf-8"),
            "sandyard": sandyard,
            "sandyard-wall": wall,
        }
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name in sorted(files):
                data = files[name]
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = 1700000000
                tf.addfile(info, io.BytesIO(data))
        arc_bytes = buf.getvalue()
        sum_bytes = f"{hashlib.sha256(arc_bytes).hexdigest()}  {archive_name}\n".encode("utf-8")
        return arc_bytes, sum_bytes

    def test_release_refuses_arm64_switch_in_env_and_in_archive(self) -> None:
        commit = head(self.repo)
        # Positive control: clean x86_64 archive passes inspect_archive.
        good_arc, good_sum = self._pack_custom()
        built = release.inspect_archive(good_arc, good_sum, commit)
        self.assertEqual(built.commit, commit)

        # Positive control: clean x86_64 ELF binary with off-state mark passes inspect_archive.
        x86_elf_base = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + (62).to_bytes(2, "little") + b"\x00" * 44
        x86_elf = x86_elf_base + release.ARM64_SWITCH_OFF_MARK
        x86_elf_on = x86_elf_base + release.ARM64_SWITCH_ON_MARK
        arm_elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + (183).to_bytes(2, "little") + b"\x00" * 44 + release.ARM64_SWITCH_ON_MARK
        good_elf_arc, good_elf_sum = self._pack_custom(sandyard=x86_elf, wall=x86_elf_base)
        release.inspect_archive(good_elf_arc, good_elf_sum, commit)

        # Red check without any sidecar .build-info file: an x86_64 archive whose binary carries
        # ARM64_SWITCH_ON_MARK (or omits ARM64_SWITCH_OFF_MARK) is refused from the binary itself.
        on_elf_arc, on_elf_sum = self._pack_custom(sandyard=x86_elf_on, wall=x86_elf_base)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.inspect_archive(on_elf_arc, on_elf_sum, commit)
        self.assertIn("SANDYARD_ARM64_SUPPORTED=1", str(ctx.exception))

        unmarked_arc, unmarked_sum = self._pack_custom(sandyard=x86_elf_base, wall=x86_elf_base)
        with self.assertRaises(release.ReleaseError) as ctx:
            release.inspect_archive(unmarked_arc, unmarked_sum, commit)
        self.assertIn("off-state Arm64 build switch mark", str(ctx.exception))

        # 1. Environment variable SANDYARD_ARM64_SUPPORTED=1 refused before any build.
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())
        with mock.patch.dict(os.environ, {"SANDYARD_ARM64_SUPPORTED": "1"}):
            with self.assertRaises(release.ReleaseError) as ctx:
                release.run_release(
                    repo=self.repo,
                    expected_commit=commit,
                    table_path=self.table,
                    auto_path=auto,
                    person_path=person,
                    out_dir=self.base / "out-env",
                    rehearsal=False,
                    os_release=self.ubuntu,
                )
            self.assertIn("SANDYARD_ARM64_SUPPORTED", str(ctx.exception))
            self.assertFalse((self.base / "out-env").exists())

        # 2. Binary built with the Arm64 switch (both fixed binary mark and explicit marker).
        for marker in release.ARM64_SWITCH_MARKERS:
            bad_arc, bad_sum = self._pack_custom(sandyard=PRETEND_SANDYARD + b"\n" + marker + b"\n")
            with self.assertRaises(release.ReleaseError) as ctx:
                release.inspect_archive(bad_arc, bad_sum, commit)
            self.assertIn("SANDYARD_ARM64_SUPPORTED=1", str(ctx.exception))

        # 3. Arm64 ELF binary, Arm64 nono/pixi pins, and Arm64 licences all refused.
        for label, kwargs, expected_msg in (
            ("aarch64 elf", {"sandyard": arm_elf, "wall": arm_elf}, "built for aarch64, not x86_64"),
            ("arm64 nono", {"nono": f"0.83.0 {release.ARM64_NONO_SHA256}\n"}, "Arm64 nono"),
            ("arm64 pixi", {"pixi": f"0.87.0 {release.ARM64_PIXI_SHA256}\n"}, "Arm64 pixi"),
            (
                "arm64 licences",
                {"licences": "Third-party licences for Sandyard (aarch64-unknown-linux-gnu)\n\nMIT\n"},
                "generated for Arm64",
            ),
        ):
            with self.subTest(case=label):
                bad_arc, bad_sum = self._pack_custom(**kwargs)
                with self.assertRaises(release.ReleaseError) as ctx:
                    release.inspect_archive(bad_arc, bad_sum, commit)
                self.assertIn(expected_msg, str(ctx.exception))

        # 4. Installer refusal runs install.sh on a pretended Arm64 machine and reads from the commit
        # via `git show COMMIT:packaging/install.sh` (not the working tree).
        good_installer = (ROOT / "packaging" / "install.sh").read_bytes()
        trial_installer = good_installer.replace(b"\narm64_supported=0\n", b"\narm64_supported=1\n", 1)
        indented_installer = good_installer.replace(
            b"\narm64_supported=0\n", b"\narm64_supported=0\n    arm64_supported=1\n", 1
        )
        export_installer = good_installer.replace(
            b"\narm64_supported=0\n", b"\narm64_supported=0\nexport arm64_supported=1\n", 1
        )
        renamed_installer = good_installer.replace(b"arm64_supported", b"other_switch").replace(
            b"\nother_switch=0\n", b"\nother_switch=1\n", 1
        )
        self.assertNotEqual(good_installer, trial_installer)
        release.inspect_archive(good_elf_arc, good_elf_sum, commit, installer_bytes=good_installer)
        for bad_label, bad_installer in (
            ("direct=1", trial_installer),
            ("indented-second-line", indented_installer),
            ("export", export_installer),
            ("renamed-variable", renamed_installer),
        ):
            with self.subTest(bad_installer=bad_label):
                with self.assertRaises(release.ReleaseError) as ctx:
                    release.inspect_archive(good_elf_arc, good_elf_sum, commit, installer_bytes=bad_installer)
                self.assertIn("did not refuse Arm64 Linux", str(ctx.exception))

        # run_release refuses a committed installer with indented/export/renamed Arm64 enablement.
        for bad_label, bad_installer in (
            ("indented-second-line", indented_installer),
            ("export", export_installer),
            ("renamed-variable", renamed_installer),
        ):
            with self.subTest(run_release_bad_installer=bad_label):
                (self.repo / "packaging" / "install.sh").write_bytes(bad_installer)
                commit_all(self.repo)
                auto = write_auto(self.base / "auto.json")
                out_inst = self.base / f"out-installer-{bad_label}"
                with self.assertRaises(release.ReleaseError) as ctx:
                    release.run_release(
                        repo=self.repo,
                        expected_commit=head(self.repo),
                        table_path=self.table,
                        auto_path=auto,
                        person_path=person,
                        out_dir=out_inst,
                        rehearsal=False,
                        os_release=self.ubuntu,
                    )
                self.assertIn("did not refuse Arm64 Linux", str(ctx.exception))
                self.assertFalse(out_inst.exists())
        (self.repo / "packaging" / "install.sh").write_bytes(good_installer)
        commit_all(self.repo)

        # Even if a working-tree edit is hidden with assume-unchanged, run_release reads and
        # publishes the exact install.sh bytes from `git show COMMIT:packaging/install.sh`.
        good_commit = head(self.repo)
        good_auto = write_auto(self.base / "auto-good.json")
        (self.repo / "packaging" / "install.sh").write_bytes(trial_installer)
        git(self.repo, "update-index", "--assume-unchanged", "packaging/install.sh")
        try:
            self.assertEqual(release.read_commit_installer(self.repo, good_commit), good_installer)
            out_assume = self.base / "out-assume-unchanged"
            code = release.run_release(
                repo=self.repo,
                expected_commit=good_commit,
                table_path=self.table,
                auto_path=good_auto,
                person_path=person,
                out_dir=out_assume,
                rehearsal=False,
                os_release=self.ubuntu,
            )
            self.assertEqual(code, release.EXIT_OK)
            self.assertEqual((out_assume / "install.sh").read_bytes(), good_installer)
        finally:
            git(self.repo, "update-index", "--no-assume-unchanged", "packaging/install.sh")
            (self.repo / "packaging" / "install.sh").write_bytes(good_installer)

        # 5. End-to-end run_release refuses a fixture repo whose binary carries the Arm64 switch.
        (self.repo / "bin" / "sandyard").write_bytes(
            PRETEND_SANDYARD + b"\n# SANDYARD_ARM64_SUPPORTED=1\n"
        )
        commit_all(self.repo)
        bad_sha = hashlib.sha256((self.repo / "bin" / "sandyard").read_bytes()).hexdigest()
        bad_auto = write_auto(self.base / "auto-arm64.json", sandyard_sha=bad_sha)
        p_rows = default_person_rows()
        for row in p_rows:
            row["checksum"] = bad_sha
        bad_person = write_person(self.base / "person-arm64.toml", p_rows)
        out_arm64 = self.base / "out-arm64"
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                expected_commit=head(self.repo),
                table_path=self.table,
                auto_path=bad_auto,
                person_path=bad_person,
                out_dir=out_arm64,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("SANDYARD_ARM64_SUPPORTED=1", str(ctx.exception))
        self.assertFalse(out_arm64.exists())

    def test_the_arm64_archive_takes_only_the_updated_c_library(self) -> None:
        work, tools = self.base / "library work", self.base / "library-tools"
        tools.mkdir()
        make_archive_source(work)
        write_arm64_library_tools(tools)
        for name, text in (("rustc", "echo 'rustc 1.100.1 (fixture)'"), ("uname", 'echo "$MACHINE"'), ("cargo", (
            'echo "$1" >>"$TOOLS/cargo-calls"; [ "$1" = build ] || exit 0\n'
            'echo "$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER|$CC_aarch64_unknown_linux_gnu|$*" >"$TOOLS/built"; exit 1'))):
            (tools / name).write_text(f"#!/bin/sh\nTOOLS={shlex.quote(str(tools))}\n{text}\n", encoding="utf-8")
            (tools / name).chmod(0o755)

        def build(fault: str, machine: str = "x86_64", how: tuple[str, ...] = ("--arm64",)) -> subprocess.CompletedProcess[str]:
            for name in ("cargo-calls", "apt-calls", "built"):
                (tools / name).unlink(missing_ok=True)
            (tools / "fault").write_text(fault, encoding="utf-8")
            env = {**os.environ, "PATH": f"{tools}:/usr/bin:/bin", "MACHINE": machine}
            out = self.base / "library-out"
            done = subprocess.run(["sh", str(work / "packaging/archive.sh"), *how, str(out)],
                                  env=env, capture_output=True, text=True)
            self.assertEqual(done.returncode, 1, done.stderr)      # the pretend cargo builds nothing
            self.assertEqual(list(out.iterdir()), [])
            return done

        # Green: cargo is asked to build, with the compiler that has only this library, the same on both kinds of computer.
        library = re.search(r"^arm64_library_day=(\d{8}T\d{6}Z)$", (work / "packaging/archive.sh").read_text(), re.M)[1]
        # The name decides the linker: rustc takes GNU ld with a name that ends in -gcc, and its own LLD with `cc`.
        compiler = f"{work}/target/arm64-library-{library}/aarch64-linux-gnu-gcc"
        for machine in ("x86_64", "aarch64"):
            with self.subTest(machine=machine):
                build("", machine)
                linker, c_compiler, words = (tools / "built").read_text().strip().split("|")
                self.assertEqual((linker, c_compiler), (compiler, compiler))
                self.assertIn("--target aarch64-unknown-linux-gnu", words)
        self.assertEqual((tools / "sources.list").read_text().splitlines(), [
            "deb [arch=arm64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
            f"https://snapshot.ubuntu.com/ubuntu/{library} {part} main" for part in ("noble-updates", "noble-security")])
        settings = (tools / "apt.conf").read_text()
        for line in ('APT::Get::AllowUnauthenticated "false";', 'Acquire::AllowInsecureRepositories "false";',
                     'APT::Update::Error-Mode "any";', 'Dir::Etc::main "/dev/null";'):
            self.assertIn(line, settings)

        # Red: nothing is built.
        for fault, says in (
            ("old", "The C library for Arm64 is 2.39-0ubuntu8, without the security updates"),
            ("cross", "The C library for Arm64 is 2.39-0ubuntu8cross1, without the security updates"),
            ("nothing", "The C library for Arm64 is missing"),
            ("two", "The C library for Arm64 is missing"),
            ("unsigned", "could not be fetched and checked"),
            ("no-package", "could not be fetched and checked"),
            ("gcc-14", "needs GCC 13"),
            ("libc6-dev_2.39-0ubuntu8.14_arm64.deb", "The compiler would take libc.a from libc.a"),
            ("libgcc-13-dev_2.39-0ubuntu8.14_arm64.deb", "The compiler would take libgcc.a from libgcc.a"),
        ):
            with self.subTest(fault=fault):
                self.assertIn(says, build(fault).stderr)
                self.assertFalse((tools / "built").exists())
        # A build for PCs asks for none of it.
        build("", how=())
        self.assertEqual((tools / "built").read_text(), f"||build --release --locked --bins --target-dir {work}/target/dist\n")
        self.assertFalse((tools / "apt-calls").exists())

    def test_archive_sh_unsets_arm64_switch_on_pc_and_builds_arm64_trial(self) -> None:
        def make_elf(machine: int, payload: bytes) -> bytes:
            return b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + machine.to_bytes(2, "little") + b"\x00" * 44 + payload

        work = self.base / "arch-work"
        make_archive_source(work)
        work_source = release.source_of(work, "HEAD")

        tools = self.base / "tools"
        tools.mkdir()
        # Stub cargo writes real 64-bit LE ELF headers, ARM64 switch mark, and 40-digit source mark;
        # the file `mode` beside it lets each negative test inject a specific defect without prebuilt routes.
        fake_cargo = tools / "cargo"
        fake_cargo.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = fetch ]; then exit 0; fi\n"
            "[ \"$1\" = build ] || exit 1\n"
            "base= sub=release\n"
            "target=x86_64-unknown-linux-gnu\n"
            "prev=\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$prev\" = --target ]; then target=$arg; sub=\"$arg/release\"; fi\n"
            "  if [ \"$prev\" = --target-dir ]; then base=$arg; fi\n"
            "  prev=$arg\n"
            "done\n"
            "dest=$base/$sub\n"
            "mkdir -p \"$dest\"\n"
            "/usr/bin/python3 - \"$dest\" \"$target\" \"${SANDYARD_ARM64_SUPPORTED:-unset}\" "
            "\"${SANDYARD_SOURCE_FULL:-unknown}\" \"$(cat \"${0%/*}/mode\" 2>/dev/null || echo good)\" <<'PY'\n"
            "import os, pathlib, sys\n"
            "dest, target, sw, source, mode = sys.argv[1:]\n"
            "def elf(machine, body):\n"
            "    return b'\\x7fELF\\x02\\x01\\x01' + b'\\x00'*11 + machine.to_bytes(2, 'little') + b'\\x00'*44 + body\n"
            "mach = 183 if (target.startswith('aarch64') or sw == '1') else 62\n"
            "mark = b'SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1\\x00' if sw == '1' else b'SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=0\\x00'\n"
            "cmark = f'SANDYARD_BUILD_SOURCE:{source}\\x00'.encode()\n"
            "s_body = b'GLIBC_2.39\\x00ARM64=' + sw.encode() + b'\\x00' + mark + cmark\n"
            "w_body = b'GLIBC_2.39\\x00' + cmark\n"
            "s_bytes = elf(mach, s_body)\n"
            "w_bytes = elf(mach, w_body)\n"
            "if mode == 'non-elf':\n"
            "    s_bytes = b'#!/bin/sh\\n# GLIBC_2.39\\n' + mark + cmark\n"
            "elif mode == 'wrong-arch-wall':\n"
            "    w_bytes = elf(62, w_body)\n"
            "elif mode == 'switch-off':\n"
            "    s_bytes = elf(mach, b'GLIBC_2.39\\x00SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=0\\x00' + cmark)\n"
            "elif mode == 'double-mark':\n"
            "    s_bytes = elf(mach, b'GLIBC_2.39\\x00SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1\\x00SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=0\\x00' + cmark)\n"
            "elif mode == 'stale-wall-source':\n"
            "    w_bytes = elf(mach, b'GLIBC_2.39\\x00SANDYARD_BUILD_SOURCE:' + b'0'*40 + b'\\x00')\n"
            "elif mode == 'stale-sandyard-source':\n"
            "    s_bytes = elf(mach, b'GLIBC_2.39\\x00' + mark + b'SANDYARD_BUILD_SOURCE:' + b'0'*40 + b'\\x00')\n"
            "pathlib.Path(dest, 'sandyard').write_bytes(s_bytes)\n"
            "pathlib.Path(dest, 'sandyard-wall').write_bytes(w_bytes)\n"
            "PY\n",
            encoding="utf-8",
        )
        fake_cargo.chmod(0o755)
        fake_py = tools / "python3"
        fake_py.write_text(
            "#!/bin/sh\n"
            "out=$2\n"
            "target=x86_64-unknown-linux-gnu\n"
            "prev=\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$prev\" = --target ]; then target=$arg; fi\n"
            "  prev=$arg\n"
            "done\n"
            "printf 'Third-party licences for Sandyard (%s)\\n\\nMIT\\n' \"$target\" >\"$out\"\n",
            encoding="utf-8",
        )
        fake_py.chmod(0o755)
        write_arm64_library_tools(tools)
        fake_rustc = tools / "rustc"
        fake_rustc.write_text("#!/bin/sh\necho 'rustc 1.100.1 (fixture)'\n", encoding="utf-8")
        fake_rustc.chmod(0o755)

        env = {
            **os.environ,
            "PATH": f"{tools}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "SANDYARD_ARM64_SUPPORTED": "1",
        }
        # PC build must ignore ambient SANDYARD_ARM64_SUPPORTED=1.
        pc_out = self.base / "pc-out"
        pc_proc = subprocess.run(
            ["sh", str(work / "packaging/archive.sh"), str(pc_out)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(pc_proc.returncode, 0, pc_proc.stderr)
        pc_arc = pc_out / "sandyard-x86_64-linux.tar.gz"
        self.assertTrue(pc_arc.is_file())
        self.assertFalse((pc_out / "sandyard-x86_64-linux.tar.gz.build-info").exists())
        with tarfile.open(pc_arc, "r:gz") as tf:
            self.assertIn(b"ARM64=unset", tf.extractfile("sandyard").read())
            self.assertNotIn(release.ARM64_NONO_SHA256.encode(), tf.extractfile("nono-needed").read())
            self.assertIn(b"(x86_64-unknown-linux-gnu)", tf.extractfile("THIRD-PARTY-LICENSES.txt").read())

        # Arm64 trial build explicitly enables SANDYARD_ARM64_SUPPORTED=1, passes the 40-digit source,
        # verifies ELF/mark/source on both binaries, and writes archive + build-info + trial install.sh.
        arm_out = self.base / "arm-out"
        arm_proc = subprocess.run(
            ["sh", str(work / "packaging/archive.sh"), "--arm64-trial", str(arm_out)],
            env={**env, "SANDYARD_ARM64_SUPPORTED": "0"},
            capture_output=True,
            text=True,
        )
        self.assertEqual(arm_proc.returncode, 0, arm_proc.stderr)
        arm_arc = arm_out / "sandyard-aarch64-linux.tar.gz"
        self.assertTrue(arm_arc.is_file())
        self.assertTrue((arm_out / "sandyard-aarch64-linux.tar.gz.sha256").is_file())
        trial_inst = arm_out / "install.sh"
        self.assertTrue(trial_inst.is_file())
        self.assertTrue((arm_out / "install.sh.sha256").is_file())
        trial_inst_text = trial_inst.read_text(encoding="utf-8")
        self.assertIn("\narm64_supported=1\n", trial_inst_text)
        self.assertNotIn("\narm64_supported=0\n", trial_inst_text)
        arm_sha = hashlib.sha256(arm_arc.read_bytes()).hexdigest()
        inst_sha = hashlib.sha256(trial_inst.read_bytes()).hexdigest()
        build_info_path = arm_out / "sandyard-aarch64-linux.tar.gz.build-info"
        build_info = build_info_path.read_text(encoding="utf-8")
        self.assertIn(f"archive_sha256={arm_sha}\n", build_info)
        self.assertIn(f"install_sha256={inst_sha}\n", build_info)
        self.assertIn(f"source={work_source}\n", build_info)
        self.assertIn("target=aarch64-unknown-linux-gnu\n", build_info)
        self.assertIn("rustc=rustc 1.100.1 (fixture)\n", build_info)
        self.assertIn("linker=aarch64-linux-gnu-gcc (Ubuntu 13.3.0) 13.3.0\n", build_info)
        day = re.search(r"^arm64_library_day=(\d{8}T\d{6}Z)$", (ROOT / "packaging/archive.sh").read_text(), re.M)[1]
        self.assertIn(f"library=libc6-dev 2.39-0ubuntu8.14, archive of {day}\n", build_info)
        self.assertIn("arm64_supported=1\n", build_info)
        self.assertIn("trial=1\n", build_info)

        # --arm64 gives the same archive and installer, byte for byte, without the file about the trial build.
        public_out = self.base / "arm-public-out"
        archive_sh = ["sh", str(work / "packaging/archive.sh")]
        public = subprocess.run([*archive_sh, "--arm64", str(public_out)], env=env, capture_output=True, text=True)
        self.assertEqual(public.returncode, 0, public.stderr)
        kept = [arm_arc.name, f"{arm_arc.name}.sha256", "install.sh", "install.sh.sha256"]
        self.assertEqual(sorted(p.name for p in public_out.iterdir()), sorted(kept))
        for name in kept:
            self.assertEqual((public_out / name).read_bytes(), (arm_out / name).read_bytes(), name)

        # A public checkout has another commit, and other files beside the source. It gives the same bytes.
        published = self.base / "published"
        git(self.base, "clone", "-q", str(work), str(published))
        (published / "docs").mkdir()
        (published / "docs/public.md").write_text("Only here.\n", encoding="utf-8")
        commit_all(published)
        tree = head(published, "HEAD^{tree}")
        for label, digest, more, code, says in (
            ("whole", work_source, [], 0, ""),
            ("more words", work_source, ["f" * 40], 2, "Usage: "),
            ("another source", "f" * 40, [], 1, "Check out the published release commit"),
        ):
            with self.subTest(reproduce=label):
                git(published, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-q",
                    "--allow-empty", "-m", f"Sandyard\n\nSandyard-source: {'a' * 12} {digest} {tree}")
                again = self.base / f"arm-again-{label}"
                got = subprocess.run(
                    ["sh", str(published / "packaging/archive.sh"), "--arm64", str(again), "--reproduce", *more],
                    env=env, capture_output=True, text=True,
                )
                self.assertEqual(got.returncode, code, got.stderr)
                self.assertIn(says, got.stderr)
                if code == 0:
                    self.assertEqual((again / arm_arc.name).read_bytes(), arm_arc.read_bytes())
                else:
                    self.assertFalse(list(again.iterdir()) if again.exists() else [])

        # A release from an ordinary commit has no such line. The tag of its own version must lead to it.
        ordinary = self.base / "ordinary"
        git(self.base, "clone", "-q", str(work), str(ordinary))
        settings = ordinary / "Cargo.toml"
        author = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid")

        def rebuild(label: str) -> tuple[int, str, Path]:
            again = self.base / f"arm-ordinary-{label}"
            got = subprocess.run(["sh", str(ordinary / "packaging/archive.sh"), "--arm64", str(again), "--reproduce"],
                                 env=env, capture_output=True, text=True)
            if got.returncode:
                self.assertFalse(list(again.iterdir()) if again.exists() else [], label)
            return got.returncode, got.stderr, again

        def set_version(version: str) -> None:
            settings.write_text(f'[package]\nname = "sandyard"\nversion = "{version}"\n\n[dependencies]\nversion = "7.7.7"\n',
                                encoding="utf-8")
            commit_all(ordinary)

        elsewhere = "The tag v9.1.0 does not lead to this commit. Fetch the tags and check out v9.1.0, as docs/install.md says.\n"
        set_version("9.1.0")
        self.assertEqual(rebuild("no-tag")[:2], (1, elsewhere))
        # The tag of another version, and a branch with the name of the tag, say nothing about this commit.
        git(ordinary, "tag", "v7.7.7")
        git(ordinary, "branch", "v9.1.0")
        self.assertEqual(rebuild("other-names")[:2], (1, elsewhere))
        git(ordinary, "branch", "-D", "v9.1.0")
        for kind, words in (("light", ()), ("annotated", ("-m", "Sandyard 9.1.0"))):
            with self.subTest(tag=kind):
                git(ordinary, *author, "tag", "-f", *words, "v9.1.0")
                code, says, again = rebuild(kind)
                self.assertEqual(code, 0, says)
                straight = self.base / f"arm-straight-{kind}"
                subprocess.run(["sh", str(ordinary / "packaging/archive.sh"), "--arm64", str(straight)],
                               env=env, capture_output=True, check=True)
                self.assertEqual((again / arm_arc.name).read_bytes(), (straight / arm_arc.name).read_bytes())
        # As a stranger gets it: only the tag, without the history before it.
        shallow = self.base / "shallow"
        git(self.base, "init", "-q", str(shallow))
        git(shallow, "fetch", "-q", "--depth", "1", f"file://{ordinary}", "refs/tags/v9.1.0:refs/tags/v9.1.0")
        git(shallow, "checkout", "-q", "v9.1.0")
        got = subprocess.run(["sh", str(shallow / "packaging/archive.sh"), "--arm64", str(self.base / "arm-shallow"), "--reproduce"],
                             env=env, capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)
        # A later commit with other pages is not the release, also with the same program.
        (ordinary / "README.md").write_text("Later.\n", encoding="utf-8")
        commit_all(ordinary)
        self.assertEqual(rebuild("later")[:2], (1, elsewhere))
        # A wrong record stays wrong, whatever tag leads to it.
        for number, record in enumerate((f"Sandyard-source: {'a' * 12} {'f' * 40} {head(ordinary, 'HEAD^{tree}')}",
                                         " sandyard-source: of another form")):
            with self.subTest(record=record):
                git(ordinary, *author, "commit", "-q", "--allow-empty", "-m", f"Sandyard\n\nWords.\n{record}")
                git(ordinary, "tag", "-f", "v9.1.0")
                self.assertEqual(rebuild(f"wrong-record-{number}")[:2],
                                 (1, "Check out the published release commit to reproduce its archive.\n"))
        set_version("9.2.0-dev")
        git(ordinary, "tag", "v9.2.0-dev")
        self.assertEqual(rebuild("dev")[:2],
                         (1, "This commit has the version 9.2.0-dev, which is no release. Check out the tag of a release.\n"))

        # --arm64-trial refuses prebuilt PROGRAMS and --reproduce without writing anything to OUT.
        for label, extra_arg in (("prebuilt", str(self.base / "some-progs")), ("reproduce", "--reproduce")):
            with self.subTest(rejected_arg=label):
                out_rej = self.base / f"arm-rej-{label}"
                rej = subprocess.run(
                    ["sh", str(work / "packaging/archive.sh"), "--arm64-trial", str(out_rej), extra_arg],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rej.returncode, 2)
                self.assertIn("takes only OUT", rej.stderr)
                self.assertFalse(out_rej.exists())

        # --arm64-trial refuses a source export without a Git commit at the start.
        export_dir = self.base / "source-export"
        shutil.copytree(work, export_dir, ignore=shutil.ignore_patterns(".git", "target"))
        out_export = self.base / "arm-export-out"
        exp_proc = subprocess.run(
            ["sh", str(export_dir / "packaging/archive.sh"), "--arm64-trial", str(out_export)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(exp_proc.returncode, 1)
        self.assertIn("requires a Git checkout", exp_proc.stderr)
        self.assertFalse(out_export.exists())

        # --arm64-trial refuses a dirty Git checkout with uncommitted changes (writing nothing to OUT).
        orig_readme = (work / "README.md").read_text(encoding="utf-8")
        try:
            (work / "README.md").write_text(orig_readme + "dirty\n", encoding="utf-8")
            out_dirty = self.base / "arm-dirty-out"
            dirty_proc = subprocess.run(
                ["sh", str(work / "packaging/archive.sh"), "--arm64-trial", str(out_dirty)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(dirty_proc.returncode, 1)
            self.assertIn("needs a clean Git checkout", dirty_proc.stderr)
            self.assertFalse(out_dirty.exists())
        finally:
            (work / "README.md").write_text(orig_readme, encoding="utf-8")

        # Guard the first check in the sed step: packaging/install.sh must contain exactly one
        # `arm64_supported=0` line (0 lines or 2 lines must fail and leave OUT empty).
        orig_inst_text = (work / "packaging/install.sh").read_text(encoding="utf-8")
        for bad_inst_label, bad_inst_text in (
            ("missing-line", orig_inst_text.replace("\narm64_supported=0\n", "\n")),
            ("two-lines", orig_inst_text.replace("\narm64_supported=0\n", "\narm64_supported=0\narm64_supported=0\n")),
        ):
            with self.subTest(bad_sed_input=bad_inst_label):
                sed_work = self.base / f"sed-work-{bad_inst_label}"
                shutil.copytree(work, sed_work, ignore=shutil.ignore_patterns("target"))
                (sed_work / "packaging/install.sh").write_text(bad_inst_text, encoding="utf-8")
                git(sed_work, "add", "packaging/install.sh")
                git(
                    sed_work,
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "commit",
                    "-qm",
                    f"bad sed {bad_inst_label}",
                )
                bad_sed_out = self.base / f"arm-bad-sed-{bad_inst_label}"
                bad_sed_proc = subprocess.run(
                    ["sh", str(sed_work / "packaging/archive.sh"), "--arm64-trial", str(bad_sed_out)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(bad_sed_proc.returncode, 1)
                self.assertIn("Expected exactly one arm64_supported=0 line", bad_sed_proc.stderr)
                self.assertEqual(list(bad_sed_out.iterdir()) if bad_sed_out.exists() else [], [])

        # PC mode refuses packing a PC ELF sandyard that carries SANDYARD_ARM64_SUPPORTED=1.
        bad_pc_progs = self.base / "bad-pc-progs"
        bad_pc_progs.mkdir()
        (bad_pc_progs / "sandyard").write_bytes(make_elf(62, b"GLIBC_2.39\0" + release.ARM64_SWITCH_ON_MARK))
        (bad_pc_progs / "sandyard-wall").write_bytes(make_elf(62, b"GLIBC_2.39\0"))
        bad_pc_out = self.base / "bad-pc-out"
        bad_pc_proc = subprocess.run(
            ["sh", str(work / "packaging/archive.sh"), str(bad_pc_out), str(bad_pc_progs)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad_pc_proc.returncode, 1)
        self.assertIn("cannot be packed as a PC release", bad_pc_proc.stderr)
        self.assertEqual(list(bad_pc_out.iterdir()) if bad_pc_out.exists() else [], [])

        # A header that could not be read is not the one of a script, for which these questions do not count.
        od_out, od = self.base / "od-out", tools / "od"
        od.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
        od.chmod(0o755)
        od_proc = subprocess.run(["sh", str(work / "packaging/archive.sh"), str(od_out), str(bad_pc_progs)], env=env, capture_output=True, text=True)
        od.unlink()
        self.assertNotEqual(od_proc.returncode, 0)
        self.assertEqual(list(od_out.iterdir()) if od_out.exists() else [], [])

        # Before anything is written to OUT, --arm64-trial refuses non-ELF, wrong-arch wall, OFF switch,
        # duplicate switch marks, and a stale source in either sandyard or sandyard-wall.
        for bad_mode, expected_err in (
            ("non-elf", "is not an ELF binary"),
            ("wrong-arch-wall", "is not built for aarch64-unknown-linux-gnu"),
            ("switch-off", "exactly one Arm64 build-switch mark and it must be ON"),
            ("double-mark", "exactly one Arm64 build-switch mark and it must be ON"),
            ("stale-wall-source", f"does not carry its source {work_source}"),
            ("stale-sandyard-source", f"does not carry its source {work_source}"),
        ):
            with self.subTest(bad_trial_build=bad_mode):
                bad_out = self.base / f"arm-bad-{bad_mode}"
                (tools / "mode").write_text(bad_mode, encoding="utf-8")
                bad_proc = subprocess.run(
                    ["sh", str(work / "packaging/archive.sh"), "--arm64-trial", str(bad_out)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(bad_proc.returncode, 1, bad_proc.stderr)
                self.assertIn(expected_err, bad_proc.stderr)
                self.assertEqual(list(bad_out.iterdir()) if bad_out.exists() else [], [])

        # Runner build-info & installer_for_archive verification accept the matching sidecar/installer
        # (with both 40-digit and 12-digit expected_source) and refuse every mismatch.
        parsed_info = release_run.verify_arm64_build_info(
            arm_arc, arm_sha, expected_source=work_source, base_installer=work / "packaging/install.sh"
        )
        self.assertEqual(parsed_info["source"], work_source)
        release_run.verify_arm64_build_info(
            arm_arc, arm_sha, expected_source=work_source[:12], base_installer=work / "packaging/install.sh"
        )
        self.assertEqual(
            release_run.installer_for_archive(arm_arc, arch="aarch64", base_installer=work / "packaging/install.sh"),
            trial_inst,
        )
        self.assertEqual(
            release_run.installer_for_archive(pc_arc, arch="x86_64", base_installer=work / "packaging/install.sh"),
            work / "packaging/install.sh",
        )
        # Changing only the 40th digit of expected_source must fail (full 40-digit comparison).
        wrong_last = work_source[:-1] + ("0" if work_source[-1] != "0" else "1")
        with self.assertRaisesRegex(ValueError, "expected source"):
            release_run.verify_arm64_build_info(
                arm_arc, arm_sha, expected_source=wrong_last, base_installer=work / "packaging/install.sh"
            )
        with self.assertRaisesRegex(ValueError, "archive_sha256"):
            release_run.verify_arm64_build_info(arm_arc, "0" * 64, expected_source=work_source[:12])
        with self.assertRaisesRegex(ValueError, "source"):
            release_run.verify_arm64_build_info(arm_arc, arm_sha, expected_source="0" * 12)
        orig_info = build_info
        for bad_name, bad_text, pattern in (
            ("short-source", orig_info.replace(f"source={work_source}", f"source={work_source[:12]}"), "40 digits"),
            ("prebuilt-mode", orig_info.replace("cross-x86_64-to-aarch64", "prebuilt-aarch64").replace("native-aarch64", "prebuilt-aarch64"), "not supported"),
            ("wrong-rustc", orig_info.replace("rustc=rustc 1.100.1 (fixture)", "rustc=not-rustc"), "rustc"),
            ("missing-linker", orig_info.replace("linker=", "other="), "keys mismatch"),
            ("missing-library", orig_info.replace("library=", "other="), "keys mismatch"),
            ("old-library", orig_info.replace("2.39-0ubuntu8.14,", "2.39-0ubuntu8,"), "does not name an updated C library"),
            ("cross-library", orig_info.replace("2.39-0ubuntu8.14,", "2.39-0ubuntu8cross1,"), "does not name an updated C library"),
            ("wrong-target", orig_info.replace("aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"), "target"),
            ("wrong-install-sha", orig_info.replace(inst_sha, "0" * 64), "install_sha256"),
        ):
            with self.subTest(bad=bad_name):
                build_info_path.write_text(bad_text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, pattern):
                    release_run.verify_arm64_build_info(arm_arc, arm_sha, expected_source=work_source[:12])
        build_info_path.write_text(orig_info, encoding="utf-8")

        # verify_arm64_build_info compares target, arm64_supported, and 40-digit source against BOTH
        # binaries inside the archive (catching a valid .build-info paired with mismatched binaries).
        def repack_arm(sandyard_bytes: bytes, wall_bytes: bytes) -> tuple[Path, str]:
            out_dir = self.base / f"repack-{hashlib.sha256(sandyard_bytes + wall_bytes).hexdigest()[:8]}"
            out_dir.mkdir(exist_ok=True)
            arc_p = out_dir / "sandyard-aarch64-linux.tar.gz"
            with tarfile.open(arm_arc, "r:gz") as src_tf, tarfile.open(arc_p, "w:gz") as dst_tf:
                for member in src_tf.getmembers():
                    data = sandyard_bytes if member.name == "sandyard" else (
                        wall_bytes if member.name == "sandyard-wall" else src_tf.extractfile(member).read()
                    )
                    ti = tarfile.TarInfo(member.name)
                    ti.size = len(data)
                    dst_tf.addfile(ti, io.BytesIO(data))
            arc_digest = hashlib.sha256(arc_p.read_bytes()).hexdigest()
            shutil.copy2(trial_inst, out_dir / "install.sh")
            (out_dir / "sandyard-aarch64-linux.tar.gz.build-info").write_text(
                orig_info.replace(arm_sha, arc_digest), encoding="utf-8"
            )
            return arc_p, arc_digest

        good_cmark = f"SANDYARD_BUILD_SOURCE:{work_source}\0".encode()
        bad_cmark = f"SANDYARD_BUILD_SOURCE:{'f' * 40}\0".encode()
        good_arm_s = make_elf(183, b"GLIBC_2.39\0" + release.ARM64_SWITCH_ON_MARK + good_cmark)
        good_arm_w = make_elf(183, b"GLIBC_2.39\0" + good_cmark)
        for bad_label, s_b, w_b, pattern in (
            ("off-launcher", make_elf(183, b"GLIBC_2.39\0" + release.ARM64_SWITCH_OFF_MARK + good_cmark), good_arm_w, "contradicts arm64_supported"),
            ("x86-wall", good_arm_s, make_elf(62, b"GLIBC_2.39\0" + good_cmark), "does not match target"),
            ("stale-wall-source", good_arm_s, make_elf(183, b"GLIBC_2.39\0" + bad_cmark), "carries source"),
        ):
            with self.subTest(bad_archive_binary=bad_label):
                bad_p, bad_digest = repack_arm(s_b, w_b)
                with self.assertRaisesRegex(ValueError, pattern):
                    release_run.verify_arm64_build_info(
                        bad_p, bad_digest, expected_source=work_source, base_installer=work / "packaging/install.sh"
                    )

        # Tampered trial install.sh (even if install_sha256 is updated) is refused against packaging/install.sh.
        tampered_inst = trial_inst.read_bytes() + b"\n# extra\n"
        trial_inst.write_bytes(tampered_inst)
        build_info_path.write_text(
            orig_info.replace(inst_sha, hashlib.sha256(tampered_inst).hexdigest()),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "with only arm64_supported=1"):
            release_run.verify_arm64_build_info(arm_arc, arm_sha, expected_source=work_source[:12])
        build_info_path.unlink()
        with self.assertRaisesRegex(ValueError, "Missing Arm64 build-info"):
            release_run.verify_arm64_build_info(arm_arc, arm_sha, expected_source=work_source[:12])

        with tarfile.open(arm_arc, "r:gz") as tf:
            self.assertEqual(sorted(tf.getnames()), list(release.EXPECTED_ARCHIVE_MEMBERS))
            self.assertIn(b"ARM64=1", tf.extractfile("sandyard").read())
            self.assertIn(release.ARM64_NONO_SHA256.encode(), tf.extractfile("nono-needed").read())
            self.assertIn(release.ARM64_PIXI_SHA256.encode(), tf.extractfile("pixi-needed").read())
            self.assertIn(b"(aarch64-unknown-linux-gnu)", tf.extractfile("THIRD-PARTY-LICENSES.txt").read())

    def test_release_run_sets_cargo_switch_once_and_checks_test_launcher_before_scoring(self) -> None:
        def make_elf(machine: int, mark: bytes) -> bytes:
            return b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + machine.to_bytes(2, "little") + b"\x00" * 44 + mark

        # 1. cargo_build_env sets SANDYARD_ARM64_SUPPORTED=1 on aarch64 and removes it on PCs,
        # regardless of whether the parent variable is absent or holds the opposite value.
        for parent_env in ({}, {"SANDYARD_ARM64_SUPPORTED": "0"}, {"SANDYARD_ARM64_SUPPORTED": "1"}):
            arm_env = release_run.cargo_build_env("aarch64", parent_env)
            self.assertEqual(arm_env.get("SANDYARD_ARM64_SUPPORTED"), "1")
            pc_env = release_run.cargo_build_env("x86_64", parent_env)
            self.assertNotIn("SANDYARD_ARM64_SUPPORTED", pc_env)

        # 2. build_tests(arch=...) forwards cargo_build_env to cargo test --no-run.
        seen_envs: list[dict[str, str]] = []

        def fake_run(cmd: list[str], *, env: dict[str, str] | None = None, **_kw) -> subprocess.CompletedProcess[str]:
            seen_envs.append(dict(env or {}))
            return subprocess.CompletedProcess(cmd, 0, "")

        with mock.patch.object(release_run, "run", side_effect=fake_run):
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SANDYARD_ARM64_SUPPORTED", None)
                release_run.build_tests(arch="aarch64")
            with mock.patch.dict(os.environ, {"SANDYARD_ARM64_SUPPORTED": "0"}):
                release_run.build_tests(arch="aarch64")
            with mock.patch.dict(os.environ, {"SANDYARD_ARM64_SUPPORTED": "1"}):
                release_run.build_tests(arch="x86_64")
        self.assertEqual(seen_envs[0].get("SANDYARD_ARM64_SUPPORTED"), "1")
        self.assertEqual(seen_envs[1].get("SANDYARD_ARM64_SUPPORTED"), "1")
        self.assertNotIn("SANDYARD_ARM64_SUPPORTED", seen_envs[2])

        # 3. check_installed verifies Cargo's test launcher against the archive launcher BEFORE scoring
        # any row (both matching positive control and mismatched negative controls).
        arm_on = make_elf(183, release.ARM64_SWITCH_ON_MARK)
        arm_off = make_elf(183, release.ARM64_SWITCH_OFF_MARK)
        x86_off = make_elf(62, release.ARM64_SWITCH_OFF_MARK)
        x86_on = make_elf(62, release.ARM64_SWITCH_ON_MARK)
        arm_dup = make_elf(183, release.ARM64_SWITCH_ON_MARK + release.ARM64_SWITCH_OFF_MARK)

        def run_check_installed(
            arch: str,
            archive_bytes: bytes,
            test_bytes: bytes,
        ) -> tuple[int, str, list[str]]:
            box = self.base / f"chk-{arch}-{len(archive_bytes)}-{hashlib.sha256(archive_bytes + test_bytes).hexdigest()[:8]}"
            debug_dir = box / "debug"
            originals = box / "originals"
            installed = box / "installed"
            for d in (debug_dir, originals, installed):
                d.mkdir(parents=True)
            (originals / "sandyard").write_bytes(test_bytes)
            (originals / "sandyard-wall").write_bytes(test_bytes)
            (installed / "sandyard").write_bytes(archive_bytes)
            (installed / "sandyard-wall").write_bytes(archive_bytes)
            (installed / "nono").write_bytes(b"nono")
            (installed / "pixi").write_bytes(b"pixi")
            programs = tuple(installed / n for n in ("sandyard", "sandyard-wall", "nono", "pixi"))
            exe = box / "foo-test"
            exe.write_bytes(b"exe")
            bins = {"foo": exe}
            rows = [("A row", "foo::t", set())]
            events: list[str] = []
            err = io.StringIO()
            out_json = box / "results.json"
            args = argparse.Namespace(out=out_json, rows=None, added_workflow=None, repeat_without_sandyard=None, expect_desktop=False)
            with (
                mock.patch.object(release_run, "run", side_effect=lambda *a, **k: events.append("run") or subprocess.CompletedProcess([], 0, "")),
                mock.patch.object(release_run, "start_user_session", side_effect=lambda: events.append("session") or None),
                mock.patch.object(release_run, "stop_user_session"),
                mock.patch.object(release_run, "has_active_graphical_session", return_value=False),
                mock.patch.object(release_run, "read_sandyard_version", return_value=(VERSION, "0123456789ab")),
                mock.patch.object(release_run, "tests_tree", return_value="7" * 40),
                mock.patch.object(release_run, "run_one_test", side_effect=lambda *a, **k: events.append("test") or (True, "passed", False)),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err),
            ):
                code = release_run.check_installed(
                    args, rows, bins, debug_dir, originals, programs, "arc-sum",
                    SeesOnlyTheTest(bins), tree="7" * 40, system_info=("Debian", "debian", "13", "6.12", arch),
                )
            return code, err.getvalue(), events

        # Positive controls: matching Arm64 ON pair and matching x86_64 OFF pair both reach scoring.
        ok_arm_code, ok_arm_err, ok_arm_events = run_check_installed("aarch64", arm_on, arm_on)
        self.assertEqual(ok_arm_code, 0, ok_arm_err)
        self.assertIn("test", ok_arm_events)

        ok_pc_code, ok_pc_err, ok_pc_events = run_check_installed("x86_64", x86_off, x86_off)
        self.assertEqual(ok_pc_code, 0, ok_pc_err)
        self.assertIn("test", ok_pc_events)

        # Negative controls: mismatched test launcher switch, wrong processor, or duplicate mark
        # MUST stop before running setup or scoring any row.
        for label, arch, arc_b, tst_b, expected_text in (
            ("arm64-off-test-launcher", "aarch64", arm_on, arm_off, "does not fit the archive launcher"),
            ("x86-on-test-launcher", "x86_64", x86_off, x86_on, "does not fit the archive launcher"),
            ("arm64-x86-test-launcher", "aarch64", arm_on, x86_on, "built for x86_64, not aarch64"),
            ("arm64-dup-mark", "aarch64", arm_on, arm_dup, "exactly one Arm64 build-switch mark"),
        ):
            with self.subTest(case=label):
                bad_code, bad_err, bad_events = run_check_installed(arch, arc_b, tst_b)
                self.assertEqual(bad_code, 1)
                self.assertIn(expected_text, bad_err)
                self.assertEqual(bad_events, [])

    def test_release_run_uses_shared_agent_pins_for_x86_64_and_aarch64(self) -> None:
        def make_elf(machine: int, tag: bytes) -> bytes:
            return b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + machine.to_bytes(2, "little") + b"\x00" * 44 + tag

        pins = release_run.load_agent_pins()
        self.assertEqual(set(pins), {"claude", "codex", "grok", "omp"})
        x86_paths = release_run.agent_binary_paths("x86_64")
        arm_paths = release_run.agent_binary_paths("aarch64")
        self.assertEqual(
            x86_paths["codex"],
            ROOT / "target/codex/package/vendor/x86_64-unknown-linux-musl/bin/codex",
        )
        # Arm64 agents lie in their own per-processor folder under target/agents/aarch64/.
        self.assertEqual(
            arm_paths["codex"],
            ROOT / "target/agents/aarch64/codex/package/vendor/aarch64-unknown-linux-musl/bin/codex",
        )
        self.assertEqual(arm_paths["claude"], ROOT / "target/agents/aarch64/claude-code/package/claude")
        self.assertEqual(arm_paths["grok"], ROOT / "target/agents/aarch64/grok/bin/grok")
        self.assertEqual(arm_paths["omp"], ROOT / "target/agents/aarch64/omp/bin/omp")
        for agent in ("claude", "codex", "grok", "omp"):
            self.assertNotEqual(x86_paths[agent], arm_paths[agent])
        with self.assertRaises(ValueError):
            release_run.agent_binary_paths("riscv64")

        # Verify run_one_test exports arch-specific SANDYARD_TEST_CODEX and verifies prepared agent files at use.
        place = self.base / "place"
        place.mkdir()
        s_bin = place / "sandyard"
        w_bin = place / "sandyard-wall"
        s_bin.write_bytes(PRETEND_SANDYARD)
        w_bin.write_bytes(PRETEND_WALL)
        seen_env = self.base / "seen-codex"
        codex_exe = self.base / "codex-123"
        codex_exe.write_text(
            f"#!/bin/sh\nprintf '%s' \"$SANDYARD_TEST_CODEX\" > \"{seen_env}\"\n"
            "echo 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
            encoding="utf-8",
        )
        codex_exe.chmod(0o755)
        for arch, expected in (("x86_64", x86_paths["codex"]), ("aarch64", arm_paths["codex"])):
            with mock.patch.object(release_run, "verify_agent_binary"):
                ok, msg, _ = release_run.run_one_test(
                    codex_exe, "dummy", False, set(), place, SANDYARD_SHA, WALL_SHA, arch=arch
                )
            self.assertTrue(ok, msg)
            self.assertEqual(seen_env.read_text(encoding="utf-8"), str(expected))

        # Verify run_one_test exports SANDYARD_TEST_INSTALLER on aarch64 and clears it on x86_64.
        seen_inst = self.base / "seen-installer"
        inst_exe = self.base / "install-123"
        inst_exe.write_text(
            f"#!/bin/sh\nprintf '%s' \"${{SANDYARD_TEST_INSTALLER:-UNSET}}\" > \"{seen_inst}\"\n"
            "echo 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
            encoding="utf-8",
        )
        inst_exe.chmod(0o755)
        trial_inst_path = self.base / "trial-install.sh"
        trial_inst_path.write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"SANDYARD_TEST_INSTALLER": "/ambient/wrong.sh"}):
            ok_arm, msg_arm, _ = release_run.run_one_test(
                inst_exe, "dummy", False, set(), place, SANDYARD_SHA, WALL_SHA,
                arch="aarch64", installer=trial_inst_path,
            )
            self.assertTrue(ok_arm, msg_arm)
            self.assertEqual(seen_inst.read_text(encoding="utf-8"), str(trial_inst_path))
            ok_pc, msg_pc, _ = release_run.run_one_test(
                inst_exe, "dummy", False, set(), place, SANDYARD_SHA, WALL_SHA,
                arch="x86_64", installer=trial_inst_path,
            )
            self.assertTrue(ok_pc, msg_pc)
            self.assertEqual(seen_inst.read_text(encoding="utf-8"), "UNSET")

        # Verify prepare_agents unpacks all three formats, verifies ELF arch, and refuses a tampered byte.
        def make_tgz(member_name: str, payload: bytes) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                info = tarfile.TarInfo(member_name)
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            return buf.getvalue()

        claude_bin = make_elf(183, b"fake-claude-arm64")
        codex_bin = make_elf(183, b"fake-codex-arm64")
        grok_bin = make_elf(183, b"fake-grok-arm64")
        omp_bin = make_elf(183, b"fake-omp-arm64")
        claude_tgz = make_tgz("package/claude", claude_bin)
        codex_tgz = make_tgz("package/vendor/aarch64-unknown-linux-musl/bin/codex", codex_bin)
        grok_tgz = make_tgz("package/bin/grok.br", b"BR:" + grok_bin)
        custom_pins = self.base / "agents.json"
        custom_pins.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "agents": {
                        "claude": {
                            "version": "1.0.0",
                            "aarch64": {
                                "url": "https://example.invalid/claude.tgz",
                                "format": "tgz",
                                "archive_sha512_base64": base64.b64encode(hashlib.sha512(claude_tgz).digest()).decode(),
                                "archive_sha256": hashlib.sha256(claude_tgz).hexdigest(),
                                "binary_in_archive": "package/claude",
                            },
                        },
                        "codex": {
                            "version": "1.0.0",
                            "aarch64": {
                                "url": "https://example.invalid/codex.tgz",
                                "format": "tgz",
                                "archive_sha256": hashlib.sha256(codex_tgz).hexdigest(),
                                "binary_in_archive": "package/vendor/aarch64-unknown-linux-musl/bin/codex",
                            },
                        },
                        "grok": {
                            "version": "1.0.0",
                            "aarch64": {
                                "url": "https://example.invalid/grok.tgz",
                                "format": "tgz_brotli",
                                "archive_sha256": hashlib.sha256(grok_tgz).hexdigest(),
                                "brotli_in_archive": "package/bin/grok.br",
                                "binary_sha256": hashlib.sha256(grok_bin).hexdigest(),
                            },
                        },
                        "omp": {
                            "version": "1.0.0",
                            "aarch64": {
                                "url": "https://example.invalid/omp",
                                "format": "raw",
                                "binary_sha256": hashlib.sha256(omp_bin).hexdigest(),
                            },
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        blobs = {
            "https://example.invalid/claude.tgz": claude_tgz,
            "https://example.invalid/codex.tgz": codex_tgz,
            "https://example.invalid/grok.tgz": grok_tgz,
            "https://example.invalid/omp": omp_bin,
        }
        fake_root = self.base / "fake-root"
        prepared = release_run.prepare_agents(
            "aarch64",
            root=fake_root,
            pins_path=custom_pins,
            downloader=blobs.__getitem__,
            brotli_decompress=lambda b: b.removeprefix(b"BR:"),
        )
        self.assertEqual(prepared["claude"].read_bytes(), claude_bin)
        self.assertEqual(prepared["codex"].read_bytes(), codex_bin)
        self.assertEqual(prepared["grok"].read_bytes(), grok_bin)
        self.assertEqual(prepared["omp"].read_bytes(), omp_bin)

        # At-use verification accepts a valid Arm64 binary and refuses wrong-processor or tampered files.
        omp_exe = self.base / "omp-123"
        omp_exe.write_text("#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n", encoding="utf-8")
        omp_exe.chmod(0o755)
        with (
            mock.patch.object(release_run, "ROOT", fake_root),
            mock.patch.object(release_run, "AGENTS_JSON", custom_pins),
        ):
            ok, msg, _ = release_run.run_one_test(
                omp_exe, "real_omp", False, set(), place, SANDYARD_SHA, WALL_SHA, arch="aarch64"
            )
            self.assertTrue(ok, msg)

            # Replacing the prepared Arm64 OMP binary with an x86_64 binary is refused at use.
            prepared["omp"].write_bytes(make_elf(62, b"wrong-arch-omp"))
            bad_ok, bad_msg, _ = release_run.run_one_test(
                omp_exe, "real_omp", False, set(), place, SANDYARD_SHA, WALL_SHA, arch="aarch64"
            )
            self.assertFalse(bad_ok)
            self.assertIn("built for x86_64, not aarch64", bad_msg)

            # Replacing with an Arm64 binary whose checksum does not match is refused at use.
            prepared["omp"].write_bytes(make_elf(183, b"tampered-arm64-omp"))
            bad_sha_ok, bad_sha_msg, _ = release_run.run_one_test(
                omp_exe, "real_omp", False, set(), place, SANDYARD_SHA, WALL_SHA, arch="aarch64"
            )
            self.assertFalse(bad_sha_ok)
            self.assertIn("SHA-256 mismatch", bad_sha_msg)

        # Tampering with a single byte must refuse before writing (both SHA-256 and SHA-512-only pins).
        bad_blobs = {**blobs, "https://example.invalid/omp": b"tampered"}
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            release_run.prepare_agents(
                "aarch64",
                root=self.base / "fake-root-bad",
                pins_path=custom_pins,
                downloader=bad_blobs.__getitem__,
                brotli_decompress=lambda b: b.removeprefix(b"BR:"),
            )

        sha512_only_pins = self.base / "agents-sha512-only.json"
        sha512_data = json.loads(custom_pins.read_text(encoding="utf-8"))
        del sha512_data["agents"]["claude"]["aarch64"]["archive_sha256"]
        sha512_only_pins.write_text(json.dumps(sha512_data), encoding="utf-8")
        # Positive control: valid SHA-512-only archive succeeds.
        ok_sha512 = release_run.prepare_agents(
            "aarch64",
            root=self.base / "fake-root-sha512-ok",
            pins_path=sha512_only_pins,
            downloader=blobs.__getitem__,
            brotli_decompress=lambda b: b.removeprefix(b"BR:"),
        )
        self.assertEqual(ok_sha512["claude"].read_bytes(), claude_bin)
        # Negative check: 1-byte tamper in SHA-512-only archive is refused.
        bad_claude = bytearray(claude_tgz)
        bad_claude[-1] ^= 0xFF
        bad_sha512_blobs = {**blobs, "https://example.invalid/claude.tgz": bytes(bad_claude)}
        with self.assertRaisesRegex(ValueError, "SHA-512 mismatch"):
            release_run.prepare_agents(
                "aarch64",
                root=self.base / "fake-root-sha512-bad",
                pins_path=sha512_only_pins,
                downloader=bad_sha512_blobs.__getitem__,
                brotli_decompress=lambda b: b.removeprefix(b"BR:"),
            )

    def test_licences_py_passes_target_to_cargo_tree_and_metadata(self) -> None:
        lic_spec = importlib.util.spec_from_file_location("sandyard_licences", ROOT / "packaging" / "licences.py")
        assert lic_spec is not None and lic_spec.loader is not None
        lic_mod = importlib.util.module_from_spec(lic_spec)
        lic_spec.loader.exec_module(lic_mod)

        seen_cmds: list[tuple[str, ...]] = []

        def fake_run(*cmd: str, cwd=None) -> str:
            seen_cmds.append(cmd)
            if cmd[:2] == ("cargo", "tree"):
                return ""
            if cmd[:2] == ("cargo", "metadata"):
                return json.dumps({"workspace_members": [], "packages": []})
            raise AssertionError(f"Unexpected command: {cmd}")

        with mock.patch.object(lic_mod, "run", side_effect=fake_run):
            lic_mod.crate_entries(ROOT, target="aarch64-unknown-linux-gnu")
            lic_mod.crate_entries(ROOT)

        self.assertEqual(len(seen_cmds), 4)
        self.assertIn("--target", seen_cmds[0])
        self.assertEqual(seen_cmds[0][seen_cmds[0].index("--target") + 1], "aarch64-unknown-linux-gnu")
        self.assertIn("--filter-platform", seen_cmds[1])
        self.assertEqual(seen_cmds[1][seen_cmds[1].index("--filter-platform") + 1], "aarch64-unknown-linux-gnu")
        self.assertEqual(seen_cmds[2][seen_cmds[2].index("--target") + 1], "x86_64-unknown-linux-gnu")
        self.assertEqual(seen_cmds[3][seen_cmds[3].index("--filter-platform") + 1], "x86_64-unknown-linux-gnu")


class TrialBuildReleaseRefusalTests(unittest.TestCase):
    """packaging/release.py must refuse any private trial build (both binary marker and Cargo.toml)."""

    def _make_archive(self, sandyard_bytes: bytes) -> tuple[bytes, bytes]:
        buf = io.BytesIO()
        files = {
            "LICENSE": b"Apache-2.0\n",
            "README.md": b"# Sandyard\n",
            "THIRD-PARTY-LICENSES.txt": b"none\n",
            "nono-needed": b"0.83.0 " + b"0" * 64 + b"\n",
            "pixi-needed": b"0.87.0 " + b"1" * 64 + b"\n",
            "sandyard": sandyard_bytes,
            "sandyard-wall": b"ELF-wall",
        }
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name in sorted(files):
                data = files[name]
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        archive_bytes = buf.getvalue()
        checksum = f"{hashlib.sha256(archive_bytes).hexdigest()}  {release.ARCHIVE_NAME}\n".encode()
        return archive_bytes, checksum

    def test_inspect_archive_refuses_trial_marker_and_accepts_normal_binary(self) -> None:
        normal_arc, normal_sum = self._make_archive(b"ELF-sandyard-release")
        built = release.inspect_archive(normal_arc, normal_sum, "a" * 40)
        self.assertEqual(built.commit, "a" * 40)

        trial_arc, trial_sum = self._make_archive(b"ELF-prefix-" + release.TRIAL_BUILD_MARKER + b"-suffix")
        with self.assertRaises(release.ReleaseError) as ctx:
            release.inspect_archive(trial_arc, trial_sum, "a" * 40)
        self.assertIn("trial build", str(ctx.exception))
        self.assertIn(release.TRIAL_FEATURE, str(ctx.exception))

    def test_check_no_trial_build_config_refuses_default_trial_feature(self) -> None:
        def fake_git(_repo: Path, *args: str) -> str:
            if args == ("show", f"{'a' * 40}:Cargo.toml"):
                return '[package]\nname = "sandyard"\nversion = "0.5.0"\n[features]\ndefault = ["model-trial"]\nmodel-trial = []\n'
            return "#!/bin/sh\n"

        with mock.patch.object(release, "run_git", side_effect=fake_git):
            with self.assertRaises(release.ReleaseError) as ctx:
                release.check_no_trial_build_config(Path("/tmp"), "a" * 40)
        self.assertIn("model-trial", str(ctx.exception))

        # Control: current repository commit passes.
        commit = release.run_git(ROOT, "rev-parse", "HEAD").strip()
        release.check_no_trial_build_config(ROOT, commit)

    def test_build_archive_twice_strips_cargo_profile_and_feature_env_vars(self) -> None:
        captured_envs: list[dict[str, str]] = []

        def fake_run(cmd, *, cwd, env, **_kwargs):
            captured_envs.append(dict(env))
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="stop-early")

        dirty = {
            "CARGO_FEATURES": "model-trial",
            "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS": "true",
            "CARGO_BUILD_RUSTFLAGS": "--cfg debug_assertions",
            "RUSTFLAGS": "--cfg feature=\"model-trial\"",
        }
        with (
            mock.patch.dict(os.environ, dirty),
            mock.patch.object(release, "run_git", return_value=""),
            mock.patch.object(release, "source_of", return_value="b" * 40),
            mock.patch.object(release.subprocess, "run", side_effect=fake_run),
        ):
            with self.assertRaises(release.ReleaseError):
                release.build_archive_twice(ROOT, "a" * 40)
        self.assertTrue(captured_envs)
        for key in dirty:
            self.assertNotIn(key, captured_envs[0])


# As FAKE_ARCHIVE_SH, and with --arm64 pretend programs for Arm64 as the real script makes them.
FAKE_BOTH_ARCHIVE_SH = FAKE_ARCHIVE_SH.replace(
    'set -eu\n',
    textwrap.dedent(
        """\
        set -eu
        if [ "$1" = --arm64 ]; then
            mkdir -p "$2"
            exec /usr/bin/python3 -B bin/arm64.py "$2"
        fi
        """
    ),
    1,
)
FAKE_ARM64_PY = textwrap.dedent(
    """\
    import gzip, hashlib, io, pathlib, subprocess, sys, tarfile
    out = pathlib.Path(sys.argv[1])
    # As packaging/evidence.py counts it.
    names = pathlib.Path("packaging/program-files.txt").read_text().split()
    listed = subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "ls-tree", "-r", "-z", "HEAD", "--", *names],
                            check=True, capture_output=True).stdout
    MACHINE, SWITCH, SOURCE, NONO, TARGET, EXTRA = 183, "1", hashlib.sha256(listed).hexdigest()[:40], "NONO_SUM", "aarch64-unknown-linux-gnu", b""
    # FAULT
    elf = b"\\x7fELF\\x02\\x01\\x01" + bytes(11) + MACHINE.to_bytes(2, "little") + bytes(44)
    mark = f"SANDYARD_BUILD_SOURCE:{SOURCE}\\0".encode()
    files = {
        "LICENSE": pathlib.Path("LICENSE").read_bytes(),
        "README.md": pathlib.Path("README.md").read_bytes(),
        "THIRD-PARTY-LICENSES.txt": f"Third-party licences for Sandyard ({TARGET})\\n".encode(),
        "nono-needed": f"0.83.0 {NONO}\\n".encode(),
        "pixi-needed": b"0.87.0 PIXI_SUM\\n",
        "sandyard": elf + f"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED={SWITCH}\\0".encode() + mark + EXTRA,
        "sandyard-wall": elf + mark,
    }
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    archive = gzip.compress(packed.getvalue(), mtime=0)
    name = "sandyard-aarch64-linux.tar.gz"
    (out / name).write_bytes(archive)
    (out / f"{name}.sha256").write_text(f"{hashlib.sha256(archive).hexdigest()}  {name}\\n")
    installer = pathlib.Path("packaging/install.sh").read_bytes().replace(b"\\narm64_supported=0\\n", b"\\narm64_supported=1\\n")
    (out / "install.sh").write_bytes(installer)
    (out / "install.sh.sha256").write_text(f"{hashlib.sha256(installer).hexdigest()}  install.sh\\n")
    """
).replace("NONO_SUM", release.ARM64_NONO_SHA256).replace("PIXI_SUM", release.ARM64_PIXI_SHA256)
OFFER = f"# Install\n\n{release.ARM64_HEADING}\n\nIt runs there.\n"


class Arm64ReleaseTests(unittest.TestCase):
    """The public archive for Arm64: only with every result of the server, and with no open place on a page."""

    def setUp(self) -> None:
        few_systems(self)
        few_sessions(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="test-arm64-release-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = make_fixture_repo(self.base, archive_sh=FAKE_BOTH_ARCHIVE_SH)
        (self.repo / "bin/arm64.py").write_text(FAKE_ARM64_PY, encoding="utf-8")
        self.page("docs/install.md", OFFER)
        self.ubuntu = write_os_release(self.base / "ubuntu-release")

    def page(self, name: str, text: str) -> None:
        (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / name).write_text(text, encoding="utf-8")
        commit_all(self.repo)

    def day(self, made_up: str = "") -> Path:
        """The folder of a day on which everything was green, for the commit that is there now."""
        built = self.base / "built"
        shutil.rmtree(built, ignore_errors=True)
        subprocess.run(["sh", "packaging/archive.sh", "--arm64", str(built)], cwd=self.repo, check=True)
        archive = built / release.ARM64_ARCHIVE_NAME
        with tarfile.open(archive) as tar:
            self.sums = [hashlib.sha256(tar.extractfile(n).read()).hexdigest() for n in ("sandyard", "sandyard-wall")]
        folder = self.base / "day"
        shutil.rmtree(folder, ignore_errors=True)
        for step in release.ARM64_STEPS:
            (folder / step / "files").mkdir(parents=True)
            self.end(folder, step, commit=head(self.repo), rehearsal=made_up)
        results = folder / "09-table/files/release-results.json"
        packed = hashlib.sha256(archive.read_bytes()).hexdigest()
        write_auto(results, sandyard_sha=self.sums[0], wall_sha=self.sums[1], archive_sha=packed, repo=self.repo)
        self.change(results, lambda found: found.update(arch="aarch64"))
        installer = hashlib.sha256((built / "install.sh").read_bytes()).hexdigest()
        (folder / "04-archive/files/build-info").write_text(
            f"archive_sha256={packed}\ntrial=1\ninstall_sha256={installer}\n")
        (folder / "11-measure/files/numbers.txt").write_text("start: 100\nNumbers inside the limits, no verdict.\n")
        return folder

    def end(self, folder: Path, name: str, **change: str) -> None:
        path = folder / name / "end.json"
        end = json.loads(path.read_text()) if path.exists() else {
            "step": name, "result": "success", "code": "0", "began": 1, "ended": 2, "rehearsal": ""}
        path.write_text(json.dumps(end | change))

    def change(self, path: Path, how: object) -> None:
        found = json.loads(path.read_text())
        how(found)  # type: ignore[operator]
        path.write_text(json.dumps(found))

    def rewrite(self, path: Path, old: str, new: str) -> None:
        text, changed = re.subn(old, new, path.read_text())
        self.assertEqual(changed, 1)
        path.write_text(text)

    def go(self, day: Path | None, *, rehearsal: bool = False, name: str = "out", code: int = release.EXIT_OK,
           missing: tuple[str, ...] = (), renewal: tuple[str, str] = ("tested", "tested"), systems: int = 1,
           again: Path | None = None) -> Path:
        """Makes the release and gives its folder, or raises ReleaseError and has written nothing.

        `missing` names the computers, "pc" or "arm64", on which a person did not make the first check.
        """
        out = self.base / name
        shutil.rmtree(out, ignore_errors=True)
        rows = default_person_rows()
        there = [row | {"checksum": self.sums[0], "machine": "The Arm64 server"} for row in rows] if day else []
        for where, made in (("pc", rows), ("arm64", there)):
            if where in missing:
                made[0] = {"requirement": made[0]["requirement"], "result": "not tested", "reason": "No time."}
        autos = [write_auto(self.base / "auto.json"), *([again] if again else [])]
        if systems == 2:
            autos.append(write_auto(self.base / "auto-26.json", system="Ubuntu 26.04 LTS"))
            for path, number in zip(autos, ("24.04", "26.04"), strict=True):
                self.change(path, lambda found: found.update(
                    os_version_id=number, version=VERSION, desktop_check="desktop checked"))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                ended = release.run_release(
                    repo=self.repo,
                    expected_commit=head(self.repo),
                    table_path=self.repo / "tests/release/requirements.tsv",
                    auto_paths=autos,
                    person_path=write_person(self.base / "person.toml", rows, sign_in_renewal=renewal[0]),
                    out_dir=out,
                    rehearsal=rehearsal,
                    os_release=self.ubuntu,
                    arm64_day=day,
                    arm64_person=write_person(self.base / "there.toml", there, sign_in_renewal=renewal[1]) if day else None,
                )
            except release.ReleaseError:
                self.assertFalse(out.exists())
                raise
        self.assertEqual(ended, code)
        return out

    def refused(self, says: str, day: Path | None, **how: object) -> None:
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go(day, **how)
        self.assertIn(says, str(stopped.exception))

    def test_a_whole_day_releases_both_archives_and_the_one_for_pcs_is_unchanged(self) -> None:
        out = self.go(self.day())
        page = (out / PAGE_NAME).read_text(encoding="utf-8")
        for name in (release.ARCHIVE_NAME, release.ARM64_ARCHIVE_NAME):
            digest = hashlib.sha256((out / name).read_bytes()).hexdigest()
            self.assertEqual((out / f"{name}.sha256").read_text(), f"{digest}  {name}\n")
            self.assertIn(f"| `{name}` | `{digest}` |", page)
        self.assertIn("\n## Arm64\n", page)
        self.assertIn("2 of 2 automated requirements passed, 0 not on this system", page)
        self.assertIn("Numbers inside the limits, no verdict.", page)
        self.assertIn("Person req one: passed (2026-12-14, The Arm64 server)", page)
        self.assertNotIn("made up", page)
        self.assertNotIn("64-bit x86_64 Linux only", page)
        self.assertIn(b"\narm64_supported=1\n", (out / "install.sh").read_bytes())
        self.assertIn(b"\narm64_supported=0\n", (self.repo / "packaging/install.sh").read_bytes())
        # The same source without Arm64 on its page: the release for PCs has the same archive, and nothing for Arm64.
        with mock.patch.object(release, "ARM64_HEADING", "## Nothing"):
            pc = self.go(None, name="pc")
        for name in (release.ARCHIVE_NAME, release.CHECKSUM_NAME, release.SOURCE_NAME):
            self.assertEqual((pc / name).read_bytes(), (out / name).read_bytes(), name)
        self.assertEqual(sorted({p.name for p in out.iterdir()} - {p.name for p in pc.iterdir()}),
                         [release.ARM64_ARCHIVE_NAME, release.ARM64_CHECKSUM_NAME])
        self.assertEqual((pc / "install.sh").read_bytes(), (self.repo / "packaging/install.sh").read_bytes())
        self.assertNotIn("Arm64", (pc / PAGE_NAME).read_text(encoding="utf-8"))

    def test_the_summary_and_the_sign_in_say_which_computer_they_mean(self) -> None:
        day = self.day()
        good = "2 of 2 automated requirements passed, 0 not on this system; "
        for systems, all_pc, some_pc in (
            (1, "All 4 requirements passed.", "3 of 4 requirements passed; 1 person check(s) are not tested yet."),
            (2, "listed above, and all 2 person checks passed.", "listed above; 1 person check(s) are not tested yet."),
        ):
            for missing, renewal in (((), ("tested", "tested")), (("arm64",), ("tested", "not tested")),
                                     (("pc",), ("not tested", "tested"))):
                with self.subTest(systems=systems, missing=missing):
                    out = self.go(day, systems=systems, missing=missing, renewal=renewal,
                                  code=release.EXIT_INCOMPLETE if missing else release.EXIT_OK)
                    page = (out / PAGE_NAME).read_text(encoding="utf-8")
                    results = page[page.index("\n## Verification results\n"):page.index("\n## Checksums")].splitlines()
                    self.assertTrue(results[3].startswith("- **On PCs (`x86_64`):** "), results[3])
                    self.assertTrue(results[3].endswith(some_pc if "pc" in missing else all_pc), results[3])
                    there = "1 of 2 person checks passed, 1 not tested yet." if "arm64" in missing else "2 of 2 person checks passed, 0 not tested yet."
                    self.assertEqual(results[4], f"- **On Arm64 (`aarch64`):** {good}{there}")
                    self.assertIn(f"**Sign-in:** renewal of the sign-in: on PCs: {renewal[0]}; on Arm64: {renewal[1]}.", results)
                    table = next(n for n, line in enumerate(results) if line.startswith("| No. "))
                    self.assertEqual(results[table - 2], f"{release.ARM64_ONLY_PCS} What the Arm64 server has shown stands under [Arm64](#arm64).")
                    self.assertIn(f"\n## How each requirement was shown\n\n{release.ARM64_ONLY_PCS}\n\n1. ", page)

    def test_made_up_results_pass_only_a_rehearsal_and_the_page_says_so(self) -> None:
        day = self.day("made up")
        page = (self.go(day, rehearsal=True) / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("These Arm64 results prove nothing.** They are made up or from a rehearsal: made up.", page)
        self.refused("step 01-machine is made up or from a rehearsal ('made up')", day)
        # One made-up step among real ones is enough.
        day = self.day()
        self.end(day, "14-night", rehearsal="made up")
        self.refused("step 14-night is made up", day)

    def test_an_open_place_stops_every_release_until_it_is_closed(self) -> None:
        for text, says in (
            ("One [OPEN arm64 07-yard: yard went to `land`.]", "docs/limits.md:3: open until the Arm64 server has shown it (step 07-yard, one yard"),
            ("[OPEN arm64 all: See [this](install.md)\nand that.]", "(every step of the day): See [this](install.md) and that."),
            ("[OPEN arm64 77-moon: A yard.]", "NO SUCH STEP: 77-moon"),
            ("[OPEN arm64 07-yard A yard.]", "not written as it must be"),
            ("[open Arm64 07-yard: A yard.]", "not written as it must be"),
            ("OPEN  arm64: a yard", "not written as it must be"),
        ):
            with self.subTest(text=text):
                self.page("docs/limits.md", f"# Limits\n\n{text}\n")
                self.refused(says, self.day())
                self.refused(says, self.day("made up"), rehearsal=True)
                with mock.patch.object(release, "ARM64_HEADING", "## Nothing"):
                    self.refused(says, None)
        self.page("docs/limits.md", "# Limits\n\nOne yard went to `land`. An open Arm64 server.\n")
        self.go(self.day())

    def test_the_pages_offer_arm64_exactly_when_the_release_has_it(self) -> None:
        self.refused("this release has no archive for it", None)
        self.page("docs/install.md", "# Install\n")
        self.refused("does not offer Arm64", self.day())
        self.go(None)

    def each_refused(self, cases: list) -> Path:  # type: ignore[type-arg]
        """Breaks a copy of a good day in each way, and gives the good one back."""
        good = self.day()
        for label, break_it, says in cases:
            with self.subTest(case=label):
                day = self.base / "broken"
                shutil.rmtree(day, ignore_errors=True)
                shutil.copytree(good, day)
                break_it(day)
                self.refused(says, day)
        return good

    def test_each_missing_step_of_the_day_stops_the_release(self) -> None:
        self.each_refused([
            (step, lambda day, step=step: shutil.rmtree(day / step), f"step {step} has no readable result")
            for step in release.ARM64_STEPS])

    def test_each_red_step_of_the_day_stops_the_release(self) -> None:
        good = self.each_refused([
            (step, lambda day, step=step: self.end(day, step, result="exit-code", code="1"), f"step {step} is not green")
            for step in release.ARM64_STEPS if step != release.ARM64_ONLY_MEASURED])
        # The numbers are only measured: a red step 11 does not stop it. A repeated step is named.
        self.end(good, release.ARM64_ONLY_MEASURED, result="exit-code", code="1")
        (good / "10-presets.before-1").mkdir()
        self.assertIn("- **Run more than once:** 10-presets.", (self.go(good) / PAGE_NAME).read_text(encoding="utf-8"))

    def test_each_wrong_result_of_the_day_stops_the_release(self) -> None:
        table, info, numbers = (f"{p}" for p in (
            "09-table/files/release-results.json", "04-archive/files/build-info", "11-measure/files/numbers.txt"))
        built = r"\barchive_sha256=[0-9a-f]{64}\n"

        def another_archive(day: Path) -> None:
            self.change(day / table, lambda f: f.update(archive_sha256="0" * 64))
            self.rewrite(day / info, built, f"archive_sha256={'0' * 64}\n")

        self.each_refused([
            ("another commit", lambda day: self.end(day, "08-prove", commit="f" * 40), "step 08-prove was made with commit"),
            ("another step", lambda day: self.end(day, "08-prove", step="07-yard"), "step 08-prove holds the result of '07-yard'"),
            ("a PC", lambda day: self.change(day / table, lambda f: f.update(arch="x86_64")), "not Ubuntu 24.04 (aarch64)"),
            ("26.04", lambda day: self.change(day / table, lambda f: f.update(os_version_id="26.04")), "not Ubuntu 24.04 (aarch64)"),
            # Step 04 was repeated and gave other bytes; step 09 and the release have the first archive.
            ("step 04 repeated", lambda day: self.rewrite(day / info, built, f"archive_sha256={'0' * 64}\n"),
             f"04-archive and 09-table are about two archives: 04-archive has {'0' * 64}, 09-table tested "),
            ("step 09 with another archive", lambda day: self.change(day / table, lambda f: f.update(archive_sha256="0" * 64)), f"09-table tested {'0' * 64}"),
            ("step 09 without an archive", lambda day: self.change(day / table, lambda f: f.pop("archive_sha256")), "09-table tested one that it does not name"),
            ("step 04 without an archive", lambda day: self.rewrite(day / info, built, ""), "04-archive does not name the archive"),
            ("step 04 with two archives", lambda day: self.rewrite(day / info, f"({built})", r"\1\1"), "04-archive does not name the archive"),
            ("another archive", another_archive, "Arm64: automated results checksum mismatch for the archive"),
            ("another program", lambda day: self.change(day / table, lambda f: f.update(sandyard_sha256="0" * 64)), "Arm64: automated results checksum mismatch for sandyard:"),
            ("a red row", lambda day: self.change(day / table, lambda f: f["results"][0].update(result="failed")), "Arm64: failed automated requirement"),
            ("a row less", lambda day: self.change(day / table, lambda f: f["results"].pop(0)), "Arm64: missing automated result: Auto req one"),
            ("another installer", lambda day: self.rewrite(day / info, r"\binstall_sha256=[0-9a-f]{64}\n", f"install_sha256={'0' * 64}\n"), "tested with another install.sh"),
            ("no installer", lambda day: self.rewrite(day / info, r"\binstall_sha256=[0-9a-f]{64}\n", ""), "does not name the installer"),
            ("no numbers", lambda day: (day / numbers).unlink(), "Arm64 results are not complete"),
            ("a trial of the tool", lambda day: (day / numbers).write_text("A TRIAL OF THE TOOL, which proves nothing\n"), "which is no result"),
        ])

    def test_a_day_counts_for_a_later_commit_only_when_nothing_but_pages_has_changed(self) -> None:
        day = self.day()
        self.page("docs/new.md", "# New\n")
        self.go(day)
        # Files for the program and its tests, and notes beside the tests, are no pages.
        for name in ("tests/new.rs", "docs/schema/new.json", "tests/folder/orders.md"):
            with self.subTest(name):
                self.page(name, "x\n")
                self.refused("step 08-prove was made with commit", day)
                git(self.repo, "reset", "-q", "--hard", "HEAD~1")
        self.page("tests/new.rs", "")
        self.go(self.day())
        self.page("LICENSE", "Another licence\n")
        self.refused("step 08-prove was made with commit", day)

    def test_repeated_rows_of_the_server_take_the_place_of_those_of_the_day(self) -> None:
        """A page changes the results of the tests that read it, and they can run again there alone."""
        day = self.day()
        table = day / "09-table/files/release-results.json"
        again = self.base / "again.json"
        shutil.copy(table, again)
        self.change(again, lambda found: found.update(
            results=found["results"][:1], some_rows=True, time="2026-12-15T06:00:00Z"))
        self.change(table, lambda found: found["results"][0].update(result="failed"))
        self.refused("Arm64: failed automated requirement", day)
        page = (self.go(day, again=again) / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("- **Ran again alone:** Auto req one (Ubuntu 24.04.2 LTS: failed at `2026-12-14T06:00:00Z`, then "
                      "passed at `2026-12-15T06:00:00Z`).", page)
        self.assertIn("| 1 | Auto req one | passed |", page)
        with mock.patch.object(release.evidence, "PAGE_TESTS", ("foo",)):
            self.page("docs/new.md", "# New\n")
            self.refused("Arm64: automated results (Ubuntu 24.04.2 LTS): 1 row(s) have to run again, because docs/new.md has "
                         "changed: Auto req one", day, again=again)
            self.change(again, lambda found: found.update(tests_tree=head(self.repo, "HEAD^{tree}")))
            self.go(day, again=again)
        # Without the day there is no whole table to which they belong.
        with mock.patch.object(release, "ARM64_HEADING", "## Nothing"):
            self.refused("need the results of the whole table of the same system", None, again=again)

    def test_an_archive_that_is_not_the_right_one_for_arm64_is_refused(self) -> None:
        for fault, says in (
            ("MACHINE = 62", "sandyard-wall is not a 64-bit Arm64 program"),
            ('SWITCH = "0"', "not built with Arm64 support switched on"),
            ('SOURCE = "f" * 40', "sandyard does not carry its source"),
            ('NONO = "1" * 64', "nono-needed does not name the Arm64 program"),
            ('TARGET = "x86_64-unknown-linux-gnu"', "THIRD-PARTY-LICENSES.txt was not made for Arm64"),
            (f"EXTRA = {release.TRIAL_BUILD_MARKER!r}", "trial marker"),
            ('(out / "extra").write_text("")', "archive.sh --arm64 build 1 wrote"),
            ("import os; EXTRA = os.urandom(8)", "Two fresh builds produced different archive bytes"),
        ):
            with self.subTest(fault=fault):
                (self.repo / "bin/arm64.py").write_text(FAKE_ARM64_PY.replace("# FAULT", fault), encoding="utf-8")
                commit_all(self.repo)
                self.refused(says, self.day())

    def test_installer_checks_work_with_spaces_in_the_temporary_folder(self) -> None:
        folder = self.base / "release jobs"
        folder.mkdir()
        both = release.installer_for_both((ROOT / "packaging/install.sh").read_bytes())
        with mock.patch.object(tempfile, "tempdir", str(folder)):
            release.check_installer_for_both(both)
        self.assertEqual(list(folder.iterdir()), [])

    def test_the_installer_of_the_release_takes_both_computers_and_refuses_the_others(self) -> None:
        source = (ROOT / "packaging/install.sh").read_bytes()
        both = release.installer_for_both(source)
        self.assertEqual([(a, b) for a, b in zip(source.split(b"\n"), both.split(b"\n"), strict=True) if a != b],
                         [(b"arm64_supported=0", b"arm64_supported=1")])
        release.check_installer_for_both(both)
        for label, bad, says in (
            ("switch off", source, "does not fetch sandyard-aarch64-linux.tar.gz"),
            ("every version", both.replace(b"\n        ubuntu:24.04)\n", b"\n        ubuntu:*)\n"), "does not refuse ubuntu 26.04 (aarch64)"),
            ("every page size", both.replace(b'&& [ "$pages" = 4096 ]; then', b"; then"), "does not refuse ubuntu 24.04 (aarch64, 64 KiB pages)"),
            ("one archive", both.replace(b"}sandyard-aarch64-linux.tar.gz", b"}sandyard-x86_64-linux.tar.gz"), "does not fetch sandyard-aarch64-linux.tar.gz"),
        ):
            with self.subTest(case=label):
                self.assertNotEqual(bad, both)
                with self.assertRaises(release.ReleaseError) as stopped:
                    release.check_installer_for_both(bad)
                self.assertIn(says, str(stopped.exception))
        for bad in (source.replace(b"\narm64_supported=0\n", b"\n"), source + b"\narm64_supported=0\n", both):
            with self.assertRaisesRegex(release.ReleaseError, "exactly one arm64_supported=0 line"):
                release.installer_for_both(bad)

    def test_the_open_places_of_our_own_pages_are_written_as_they_must_be(self) -> None:
        """They may be open here. This only holds that release.py knows the step of each one."""
        pages = {str(p.relative_to(ROOT)): p.read_text(encoding="utf-8")
                 for p in (*ROOT.glob("*.md"), *ROOT.glob("docs/**/*.md"), *ROOT.glob("docs/**/*.html"))}
        self.assertIn(release.ARM64_PAGE, pages)
        for place in release.open_places(pages):
            self.assertNotIn("NO SUCH STEP", place)
            self.assertNotIn("not written as it must be", place)
        if release.ARM64_HEADING in pages[release.ARM64_PAGE].splitlines():
            self.assertIn("on-arm64", heading_anchors(ROOT / "docs/limits.md"))


class ProgramDigestGateTests(unittest.TestCase):
    """Evidence counts by the program it was made with, and names the first thing that differs."""

    def setUp(self) -> None:
        few_systems(self)
        few_sessions(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="test-digest-gate-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = make_fixture_repo(self.base)
        for name in ("foo", "bar"):
            (self.repo / "tests" / f"{name}.rs").write_text(f"fn {name}() {{}}\n", encoding="utf-8")
        (self.repo / "tests" / "release" / "run.py").write_text("# runner\n", encoding="utf-8")
        (self.repo / "tests" / "release" / "debian_session.py").write_text("# session\n", encoding="utf-8")
        commit_all(self.repo)
        self.first = head(self.repo)
        self.auto = write_auto(self.base / "auto.json")
        self.person = write_person(self.base / "person.toml", default_person_rows())
        self.ubuntu = write_os_release(self.base / "ubuntu-release")

    def go(self) -> Path:
        out = self.base / "out"
        shutil.rmtree(out, ignore_errors=True)
        with redirect_stdout(io.StringIO()):
            code = release.run_release(
                repo=self.repo, expected_commit=head(self.repo), table_path=self.repo / release.evidence.TABLE,
                auto_paths=[self.auto], person_path=self.person, out_dir=out, rehearsal=False, os_release=self.ubuntu)
        self.assertEqual(code, release.EXIT_OK)
        return out

    def test_a_suite_from_an_ancestor_counts_and_the_page_names_that_commit(self) -> None:
        (self.repo / "README.md").write_text("# Later\n", encoding="utf-8")
        commit_all(self.repo)
        page = (self.go() / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn(f"installed suite on Ubuntu 24.04.2 LTS was made for commit `{self.first}`", page)

    def test_the_page_says_whether_everybody_can_see_the_commit(self) -> None:
        def said(published: str) -> str:
            (self.repo / release.LAST_FULL_RELEASE_FILE).write_text(f"# Last\n0.0.1 {'e' * 64} {published}\n", encoding="utf-8")
            commit_all(self.repo)
            self.auto = write_auto(self.base / "auto.json")
            return (self.go() / PAGE_NAME).read_text(encoding="utf-8")

        hidden = "of the development history, which is not published. The public commit names it in its `Sandyard-source` line."
        # The published release is not here, or not before this commit: this history is another one.
        git(self.repo, "checkout", "-q", "--orphan", "public")
        commit_all(self.repo)
        other = head(self.repo)
        git(self.repo, "checkout", "-q", "main")
        for published in ("d" * 40, other):
            page = said(published)
            self.assertIn(f"The release was made at commit `{head(self.repo)}` {hidden}", page)
            self.assertNotIn("The release was made from the public commit", page)
        page = said(self.first)
        self.assertIn(f"\n\nThe release was made from the public commit `{head(self.repo)}`, which has the tag `v{VERSION}`.\n\n", page)
        self.assertNotIn("Sandyard-source", page)
        self.assertNotIn("not published", page)
        # A clone without the history cannot say it, and does not guess.
        git(self.base, "clone", "-q", "--depth", "1", f"file://{self.repo}", str(self.base / "shallow"))
        with self.assertRaisesRegex(release.ReleaseError, "only a part of the history"):
            release.made_in_public(self.base / "shallow", head(self.repo))

    def test_the_same_first_public_parent_lets_a_suite_count(self) -> None:
        (self.repo / "README.md").write_text("# Side A\n", encoding="utf-8")
        commit_all(self.repo)
        git(self.repo, "branch", "side-a")
        side = write_auto(self.base / "side.json")
        git(self.repo, "reset", "-q", "--hard", self.first)
        (self.repo / "README.md").write_text("# Side B\n", encoding="utf-8")
        commit_all(self.repo)
        self.auto = side
        page = (self.go() / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("was made for commit `", page)

    def test_commit_of_tree_prefers_the_related_commit_when_two_share_a_tree(self) -> None:
        (self.repo / "README.md").write_text("# Side M\n", encoding="utf-8")
        commit_all(self.repo)
        made = head(self.repo)
        tree = head(self.repo, "HEAD^{tree}")
        git(self.repo, "branch", "side-m")
        git(self.repo, "reset", "-q", "--hard", self.first)
        (self.repo / "README.md").write_text("# Side N\n", encoding="utf-8")
        commit_all(self.repo)
        later = head(self.repo)
        git(self.repo, "checkout", "-q", made)
        git(self.repo, "checkout", "-q", "--orphan", "unrelated")
        subprocess.run(
            ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=Fixture",
             "-c", "user.email=fixture@example.invalid", "commit", "-qm", "unrelated same tree"],
            cwd=self.repo,
            check=True,
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_DATE": "2099-01-01T00:00:00",
                "GIT_COMMITTER_DATE": "2099-01-01T00:00:00",
            },
        )
        unrelated = head(self.repo)
        git(self.repo, "checkout", "-q", later)
        self.assertEqual(head(self.repo, f"{unrelated}^{{tree}}"), tree)
        self.assertFalse(release.related_commits(self.repo, unrelated, later))
        self.assertTrue(release.related_commits(self.repo, made, later))
        self.assertEqual(release.commit_of_tree(self.repo, tree, later), made)

    def test_a_commit_that_is_not_related_is_refused(self) -> None:
        (self.repo / "README.md").write_text("# Child\n", encoding="utf-8")
        commit_all(self.repo)
        child = head(self.repo)
        (self.repo / "README.md").write_text("# Grandchild\n", encoding="utf-8")
        commit_all(self.repo)
        git(self.repo, "branch", "later")
        later = write_auto(self.base / "later.json")
        git(self.repo, "reset", "-q", "--hard", child)
        self.auto = later
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("is not an ancestor", str(stopped.exception))
        self.assertIn("same first public parent", str(stopped.exception))

    def test_a_different_program_digest_is_refused_before_the_test_files(self) -> None:
        (self.repo / "LICENSE").write_text("other\n", encoding="utf-8")
        commit_all(self.repo)
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("the program digest differs", str(stopped.exception))

    def test_different_archive_bytes_are_refused(self) -> None:
        (self.repo / "README.md").write_text("# Later\n", encoding="utf-8")
        commit_all(self.repo)
        found = json.loads(self.auto.read_text(encoding="utf-8"))
        found["archive_sha256"] = "ab" * 32
        self.auto.write_text(json.dumps(found), encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("the archive bytes differ", str(stopped.exception))

    def test_a_changed_suite_runner_is_refused(self) -> None:
        (self.repo / "tests/release/run.py").write_text("# runner changed\n", encoding="utf-8")
        commit_all(self.repo)
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("the test files differ: tests/release/run.py", str(stopped.exception))

    def test_a_changed_suite_measure_or_agents_file_is_refused(self) -> None:
        (self.repo / "tests/release/measure.py").write_text("# measure\n", encoding="utf-8")
        (self.repo / "tests/next_start_loads").mkdir(parents=True, exist_ok=True)
        (self.repo / "tests/next_start_loads/agents.json").write_text("{}\n", encoding="utf-8")
        commit_all(self.repo)
        self.first = head(self.repo)
        self.auto = write_auto(self.base / "auto.json")
        (self.repo / "tests/release/measure.py").write_text("# measure changed\n", encoding="utf-8")
        commit_all(self.repo)
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("the test files differ: tests/release/measure.py", str(stopped.exception))
        git(self.repo, "reset", "-q", "--hard", self.first)
        (self.repo / "tests/next_start_loads/agents.json").write_text('{"changed": true}\n', encoding="utf-8")
        commit_all(self.repo)
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("the test files differ: tests/next_start_loads/agents.json", str(stopped.exception))

    def test_a_session_counts_when_only_a_cargo_test_changed(self) -> None:
        tree = head(self.repo, "HEAD^{tree}")
        values = {field.name: "" for field in dataclasses.fields(release.SessionResults)}
        session = release.SessionResults(**values | {"kind": "server", "checks": (), "tests_tree": tree})
        (self.repo / "tests/bar.rs").write_text("fn bar() { }\n", encoding="utf-8")
        commit_all(self.repo)
        release.check_still_counts(self.repo, head(self.repo), [], [], [session])

    def test_a_changed_session_file_is_refused(self) -> None:
        tree = head(self.repo, "HEAD^{tree}")
        values = {field.name: "" for field in dataclasses.fields(release.SessionResults)}
        session = release.SessionResults(**values | {"kind": "server", "checks": (), "tests_tree": tree})
        (self.repo / "tests/release/debian_session.py").write_text("# changed\n", encoding="utf-8")
        commit_all(self.repo)
        with self.assertRaisesRegex(release.ReleaseError, "the test files differ: tests/release/debian_session.py"):
            release.check_still_counts(self.repo, head(self.repo), [], [], [session])

    def test_a_changed_helper_refuses_the_whole_suite(self) -> None:
        helpers = self.repo / "tests" / "helpers"
        helpers.mkdir()
        (helpers / "locks.rs").write_text("// helper\n", encoding="utf-8")
        commit_all(self.repo)
        self.auto = write_auto(self.base / "auto.json")
        (helpers / "locks.rs").write_text("// helper changed\n", encoding="utf-8")
        commit_all(self.repo)
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("the test files differ: tests/helpers/locks.rs", str(stopped.exception))

    def test_the_digest_is_taken_from_git_and_not_from_the_record(self) -> None:
        found = json.loads(self.auto.read_text(encoding="utf-8"))
        (self.repo / "LICENSE").write_text("other\n", encoding="utf-8")
        commit_all(self.repo)
        found["source"] = release.source_of(self.repo, "HEAD")[:12]
        self.auto.write_text(json.dumps(found), encoding="utf-8")
        with self.assertRaises(release.ReleaseError) as stopped:
            self.go()
        self.assertIn("the program digest differs", str(stopped.exception))


if __name__ == "__main__":
    unittest.main()
