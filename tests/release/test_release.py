#!/usr/bin/env python3
"""Fast unit and CLI tests for packaging/release.py using pretended programs and results."""

from __future__ import annotations

import argparse
import ast
import base64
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
import shutil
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
    cp LICENSE README.md THIRD-PARTY-LICENSES.txt nono-needed pixi-needed "$stage/"
    cp bin/sandyard bin/sandyard-wall "$stage/"
    chmod 644 "$stage/LICENSE" "$stage/README.md" "$stage/THIRD-PARTY-LICENSES.txt" "$stage/nono-needed" "$stage/pixi-needed"
    chmod 755 "$stage/sandyard" "$stage/sandyard-wall"
    time=$(git -c maintenance.auto=false -c gc.auto=0 --git-dir=.git log -1 --format=%ct)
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
    cp LICENSE README.md THIRD-PARTY-LICENSES.txt nono-needed pixi-needed "$stage/"
    cp bin/sandyard bin/sandyard-wall "$stage/"
    printf '# built-in=%s\\n' "$PWD" >>"$stage/sandyard"
    chmod 644 "$stage/LICENSE" "$stage/README.md" "$stage/THIRD-PARTY-LICENSES.txt" "$stage/nono-needed" "$stage/pixi-needed"
    chmod 755 "$stage/sandyard" "$stage/sandyard-wall"
    time=$(git -c maintenance.auto=false -c gc.auto=0 --git-dir=.git log -1 --format=%ct)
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
    (repo / "packaging" / "install.sh").write_text("#!/bin/sh\necho pretend-install\n", encoding="utf-8")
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
) -> Path:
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
        "results": rows,
    }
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


class ReleaseScriptTests(unittest.TestCase):
    def setUp(self) -> None:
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
        self.assertIn("Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04", systems)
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
        auto = write_auto(self.base / "auto.json")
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
        self.assertIn(f"\n{release.INSTALL_COMMAND}\n", readme)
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


class ReleaseRunCountTests(unittest.TestCase):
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
        self.assertEqual(result, (False, "SKIPPED", why))
        self.assertEqual(ran, items)
        result, _ran = self.counted(["a::one", "a::three"], {"cases:2", "door"})
        self.assertEqual(result, (True, "passed", "kept safe: 2 of 2"))
        # Fewer tests than the row says are no complete count, although each one passed.
        result, _ran = self.counted(["a::one", "a::three"], {"cases:3"})
        self.assertEqual(result, (False, "passed", "kept safe: 2 of 3"))

    def test_other_rows_go_on_after_a_red_test_and_stay_red(self) -> None:
        items = list(self.ANSWERS)
        result, ran = self.counted(items, {"door"})
        self.assertEqual(result, (False, "SKIPPED", "SKIPPED, and 1 more"))
        self.assertEqual(ran, items)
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

    def check_not_on_list(self, table: dict[str, str]) -> None:
        expected = {
            "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on",
        }
        self.assertEqual(set(table.keys()), expected)
        rows = release_run.load_table(release_run.TABLE)
        by_req = {req: tests_str for req, tests_str, _tags in rows}
        for req, reason in table.items():
            self.assertIn(req, by_req)
            self.assertFalse(by_req[req].startswith("needs a person:"))
            self.assertTrue(reason.strip())

    def test_not_on_arch_list_is_short_and_exact(self) -> None:
        self.check_not_on_list(release_run.NOT_ON_ARCH)

    def test_not_on_debian_list_is_short_and_exact(self) -> None:
        self.check_not_on_list(release_run.NOT_ON_DEBIAN)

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
                    whole = item.split("::")[0] not in ("nono", "filter_http") and "_yard_nono_" not in item
                    self.assertEqual("door" in release_run.tags_of(item, tags), whole, item)

    def test_row_resolution_door_and_summary_on_each_system(self) -> None:
        rows = release_run.load_table(release_run.TABLE)
        self.assertEqual(len(rows), 155)

        # On Ubuntu 24.04 and 26.04 nothing changes: 149 automated, 6 needs a person, 0 not_on_system.
        ubuntu_counts = {"run": 0, "needs_person": 0, "not_on_system": 0}
        for req, tests_str, _tags in rows:
            kind, items, _note = release_run.resolve_row_for_system(req, tests_str, "ubuntu")
            ubuntu_counts[kind] += 1
            if kind == "run":
                expected_items = [t.strip() for t in tests_str.split(",") if t.strip()]
                self.assertEqual(items, expected_items)
        self.assertEqual(ubuntu_counts, {"run": 149, "needs_person": 6, "not_on_system": 0})
        self.assertEqual(
            release_run.format_summary(149, 0, 0, 6),
            "Summary: 149 passed, 0 failed, 6 needs a person",
        )
        installed_wall = Path("/home/example/.local/lib/sandyard/current/sandyard-wall")
        self.assertEqual(
            release_run.door_helper_for_system("ubuntu", installed_wall),
            Path("/usr/lib/sandyard/sandyard-wall"),
        )

        # On Arch, Omarchy and Debian, only the listed row is not_on_system, the Ubuntu install
        # test gives way to the counterpart of the system, and SANDYARD_TEST_DOOR points beside
        # the installed binary.
        for os_id, counterpart in (
            ("arch", release_run.ARCH_TEST_COUNTERPARTS),
            ("omarchy", release_run.ARCH_TEST_COUNTERPARTS),
            ("debian", release_run.DEBIAN_TEST_COUNTERPARTS),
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
            self.assertEqual(counts, {"run": 148, "needs_person": 6, "not_on_system": 1})
            self.assertEqual(seen_counterpart, 2)
            self.assertEqual(
                release_run.door_helper_for_system(os_id, installed_wall),
                installed_wall,
            )
        self.assertEqual(
            release_run.format_summary(148, 0, 1, 6),
            "Summary: 148 passed, 0 failed, 1 not on this system, 6 needs a person",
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
        own = self.files.get(f"tests/{crate}.rs", {})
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
                     "sha1sum sha256sum sleep sync tee test timeout touch true truncate unlink",
        "e2fsprogs": "mkfs.ext4",
        "grep, gzip and tar": "grep gzip tar",
        "iproute2": "ip",
        "libc": "getent",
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
        special = {need.name for need in table if need.how != "ensurepip" and need.name != "cargo"}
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
        out = self.base / "results.json"
        out.write_text("earlier", encoding="utf-8")
        (self.base / "debug").mkdir(exist_ok=True)
        for name in ("sandyard", "sandyard-wall"):
            (self.base / "debug" / name).write_bytes(b"built")
        built = {"called": False}

        def build() -> tuple[dict[str, Path], Path]:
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
                ("_install_signal_handlers", lambda: None),
                ("build_tests", build),
                ("check_list", lambda _rows, _bins: 0),
                ("run", lambda cmd, **_options: subprocess.CompletedProcess(cmd, 0, "")),
                ("detect_system", lambda: ("System", os_id, "13", "6.12", "x86_64")),
                ("check_installed", lambda *_args: 0),
                ("program_is_there", self.present),
            ):
                enter(mock.patch.object(release_run, name, value))
            enter(mock.patch.object(release_run, "build_archive", lambda: self.base / "archive"))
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
        for item in (traced, named, landed, full, short, race):
            self.assertIn("strace", self.asked(item))
        self.assertNotIn("strace", self.asked("prove::a_yard_that_still_works_is_ended"))
        strace_free = [row for row in rows if "run_preview::" not in row[1]
                       and not any(item in row[1] for item in (traced, named, landed, full, short, race))]
        self.assertEqual(len(rows) - len(strace_free), len([row for row in rows if "run_preview::" in row[1]]) + 6)
        self.assertNotIn("strace", [entry.name for entry in release_run.programs_needed_on(strace_free, "ubuntu")])
        small = [("A second mount", "yards::a_second_mount_of_a_copy_is_no_project", {"door"})]
        asked_small = [entry.name for entry in release_run.programs_needed_on(small, "ubuntu")]
        self.assertNotIn("mkntfs", asked_small)
        self.assertNotIn("lowntfs-3g", asked_small)
        self.assertIn("apparmor_parser", asked_small)
        person = [("A person looks", f"needs a person: {release_run.NTFS_TEST}", set())]
        asked_person = [entry.name for entry in release_run.programs_needed_on(person, "debian")]
        self.assertEqual(asked_person.count("git"), 1)

    def test_list_asks_for_no_runtime_program(self) -> None:
        self.absent = {"sudo", "openssl", "curl", "git", "strace", "mkntfs", "lowntfs-3g",
                       "tcpdump", "python3-venv", "cc", "apparmor_parser", "aa-exec", "bwrap", "npm"}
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


class SeesOnlyTheTest:
    """In the place of the watcher: each test program was started once, and no other program."""

    error = None

    def __init__(self, bins: dict[str, Path]) -> None:
        self.found = [start(path.name, release_run.sha256(path)) for path in bins.values()]

    def begin(self, _sizes: list[int]) -> None:
        pass

    def end(self) -> list[dict[str, object]]:
        return self.found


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
        self.args = argparse.Namespace(out=base / "results.json")

    def check_installed(self, args: argparse.Namespace, table: Path) -> int:
        args.repeat_without_sandyard = None
        for path in self.bins.values():
            path.write_bytes(path.name.encode())
        # What the setup of Ubuntu installs.
        real = release_run.sha256
        installed = lambda path: WALL_SHA if str(path) == self.SYSTEM_WALL else real(path)
        with mock.patch.object(release_run, "sha256", installed):
            return release_run.check_installed(
                args, release_run.load_table(table), self.bins, self.debug_dir, self.originals, self.programs,
                "the sum of the archive", SeesOnlyTheTest(self.bins),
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
                         login_marker_log: str | None = None) -> tuple[bool, str, bool]:
            events.append(
                f"test {exe.name}::{name}{'[ignored]' if ign else ''} via {door_helper}"
                + (" [desktop]" if expect_desktop else "")
            )
            program = (self.debug_dir / "sandyard").read_bytes()
            self.assertEqual(program, b"test build" if name in replaced else PRETEND_SANDYARD)
            return *results.get(name, (True, "passed")), name in own

        args = argparse.Namespace(out=self.args.out, expect_desktop=expect_desktop_flag)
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
                args = argparse.Namespace(out=self.args.out, expect_desktop=False)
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

        args = argparse.Namespace(out=self.args.out, expect_desktop=False)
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
                "echo 'sandyard 0.4.0 (0123456789ab)'\n",
                encoding="utf-8",
            )
            sandyard.chmod(0o755)
            wall.write_bytes(b"wall-bytes")
            wall.chmod(0o755)
            self.assertEqual(release_run.read_sandyard_version(sandyard), ("0.4.0", "0123456789ab"))
            info = debian_session.installed_binary_info(cur)
            self.assertEqual(info["version"], "0.4.0")
            self.assertEqual(info["commit"], "0123456789ab")
            self.assertEqual(info["sandyard_sha256"], hashlib.sha256(sandyard.read_bytes()).hexdigest())
            self.assertEqual(info["sandyard_wall_sha256"], hashlib.sha256(b"wall-bytes").hexdigest())

            # A program from between two releases says so, and a word that nobody knows is refused.
            good = sandyard.read_text(encoding="utf-8")
            sandyard.write_text(good.replace("0.4.0", "0.4.0-dev"), encoding="utf-8")
            self.assertEqual(release_run.read_sandyard_version(sandyard), ("0.4.0-dev", "0123456789ab"))
            self.assertEqual(debian_session.installed_binary_info(cur)["version"], "0.4.0-dev")
            # Neither release check may count a label or a changed checkout as a clean commit.
            for suffix in ("", " (commit unknown)", " (0123456789ab, changed)", " (0123456789a)", " (gggggggggggg)"):
                sandyard.write_text(good.replace(" (0123456789ab)", suffix), encoding="utf-8")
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
        commit: str | None = None,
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
            "results": rows,
        }
        if commit is not None:
            payload["commit"] = commit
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
        commit: str | None = None,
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
            "commit": self.commit if commit is None else commit,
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
                commit=self.commit,
            ),
            self.write_system_auto(
                "debian-desktop.json",
                system="Debian GNU/Linux 13 (trixie)",
                os_id="debian",
                os_version_id="13",
                desktop_check="desktop checked",
                kernel="6.12.122+deb13-amd64",
                when="2026-12-22T21:10:00Z",
                commit=self.commit,
            ),
            self.write_system_auto(
                "debian-server.json",
                system="Debian GNU/Linux 13 (trixie)",
                os_id="debian",
                os_version_id="13",
                desktop_check="desktop not checked",
                kernel="6.12.122+deb13-amd64",
                when="2026-12-22T21:20:00Z",
                commit=self.commit,
            ),
            self.write_system_auto(
                "ubuntu-24.json",
                system="Ubuntu 24.04.2 LTS",
                os_id="ubuntu",
                os_version_id="24.04",
                desktop_check="desktop not checked",
                kernel="6.8.0-55-generic",
                when="2026-12-22T21:30:00Z",
                commit=self.commit,
            ),
            self.write_system_auto(
                "ubuntu-26.json",
                system="Ubuntu 26.04 LTS",
                os_id="ubuntu",
                os_version_id="26.04",
                desktop_check="desktop not checked",
                kernel="6.14.0-10-generic",
                when="2026-12-22T21:40:00Z",
                commit=self.commit,
            ),
        ]
        sessions = [
            self.write_session("session-desktop.json", kind="desktop", when="2026-12-22T21:15:00Z"),
            self.write_session("session-server.json", kind="server", when="2026-12-22T21:25:00Z"),
        ]
        return autos, sessions

    def test_single_file_page_unchanged_word_for_word(self) -> None:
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
            "if grep -qx 'ID=ubuntu' /etc/os-release; then sandyard setup; fi\n"
            "sandyard check\n```\n\n"
            "In a Git project on a branch with a commit, preview the access Claude Code would get.\n\n"
            "```sh\nsandyard run --dry-run claude\n```\n\n"
            "Unattended use is still being tested. Before you rely on it to protect secrets or isolate untrusted code, "
            f"read the [README]({release.README_URL}), the [Guide]({release.DOCS_URL}guide.md) and the [limits]({release.DOCS_URL}limits.md).\n\n"
            "## Systems\n\n"
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 "
            "(with `bubblewrap`, Git 2.43 or newer, `systemd --user`, pinned `nono` 0.83.0, and pinned `pixi` 0.87.0).\n"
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
            f"Built from commit `{self.commit}`.\n\n"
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
        # With one Ubuntu result, only the row itself can say it.
        ubuntu = self.write_system_auto(
            "auto-ubuntu.json",
            system="Ubuntu 24.04.2 LTS",
            os_id="ubuntu",
            os_version_id="24.04",
            desktop_check="desktop not checked",
            kernel="6.8.0-55-generic",
            when="2026-12-22T21:30:00Z",
            commit=self.commit,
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
            "if grep -qx 'ID=ubuntu' /etc/os-release; then sandyard setup; fi\n"
            "sandyard check\n```\n\n"
            "In a Git project on a branch with a commit, preview the access Claude Code would get.\n\n"
            "```sh\nsandyard run --dry-run claude\n```\n\n"
            "Unattended use is still being tested. Before you rely on it to protect secrets or isolate untrusted code, "
            f"read the [README]({release.README_URL}), the [Guide]({release.DOCS_URL}guide.md) and the [limits]({release.DOCS_URL}limits.md).\n\n"
            "## Systems\n\n"
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04 "
            "(with `bubblewrap`, Git 2.43 or newer, `systemd --user`, pinned `nono` 0.83.0, and pinned `pixi` 0.87.0).\n"
            f"- **Archive built on:** {build_os.pretty} (kernel `{build_os.kernel}`, `{build_os.arch}`), "
            f"reproduced byte-for-byte in two fresh checkouts of commit `{self.commit[:12]}`.\n"
            "- **Automated checks by system:**\n"
            "  - **Arch / Omarchy:** Arch Linux, desktop, kernel `6.12.10-arch1-1`, at `2026-12-22T21:00:00Z` (2 passed, 1 not on this system, 1 not checked automatically).\n"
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
            f"Built from commit `{self.commit}`.\n\n"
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
            "1. Passed on Ubuntu 24.04, Ubuntu 26.04; not on this system on Arch / Omarchy, Debian 13 (desktop), Debian 13 (server). `setup::setup_and_remove`\n"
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
        self.assertIn("- **Arch / Omarchy:** Arch Linux, desktop,", cli_page)
        self.assertIn("- **Debian 13 (desktop):** passed on Debian GNU/Linux 13 (trixie),", cli_page)

    def test_missing_supported_systems_are_listed_not_left_out(self) -> None:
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
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (out / PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("  - **Arch / Omarchy:** not checked automatically for this release.", page)
        self.assertIn("  - **Debian 13 (desktop):** not checked automatically for this release.", page)
        self.assertIn("  - **Ubuntu 26.04:** not checked automatically for this release.", page)
        self.assertIn(
            "  - **Debian 13 (desktop):** not checked by `tests/release/debian_session.py` for this release.",
            page,
        )
        self.assertIn("  - **Debian 13 (server):** Debian GNU/Linux 13 (trixie), server,", page)
        self.assertIn("  - **Ubuntu 24.04:** Ubuntu 24.04.2 LTS, server,", page)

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

        # Control: Debian 13 desktop + Debian 13 server + Ubuntu 24.04 + both sessions pass.
        control_out = run([debian_desktop, debian_server, ubuntu24], sessions, "control-ok")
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

        # 5. Commit mismatch (different commit, dirty `, changed`, missing on one, or missing on all).
        for label, bad_commit in (("other", "a" * 40), ("dirty", f"{self.commit[:12]}, changed"), ("missing", None)):
            bad_c = self.write_system_auto(
                f"bad-commit-{label}.json",
                system="Debian GNU/Linux 13 (trixie)",
                os_id="debian",
                os_version_id="13",
                desktop_check="desktop not checked",
                kernel="6.12.122+deb13-amd64",
                when="2026-12-22T21:20:00Z",
                commit=bad_commit,
            )
            out_name = f"refuse-commit-{label}"
            with self.assertRaises(release.ReleaseError) as ctx:
                run([ubuntu24, bad_c], (), out_name)
            self.assertIn("commit", str(ctx.exception))
            self.assertFalse((self.base / out_name).exists())

        no_commit_u = self.write_system_auto(
            "no-commit-u.json",
            system="Ubuntu 24.04.2 LTS",
            os_id="ubuntu",
            os_version_id="24.04",
            desktop_check="desktop not checked",
            kernel="6.8.0-55-generic",
            when="2026-12-22T21:30:00Z",
            commit=None,
        )
        no_commit_d = self.write_system_auto(
            "no-commit-d.json",
            system="Debian GNU/Linux 13 (trixie)",
            os_id="debian",
            os_version_id="13",
            desktop_check="desktop not checked",
            kernel="6.12.122+deb13-amd64",
            when="2026-12-22T21:20:00Z",
            commit=None,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([no_commit_u, no_commit_d], (), "refuse-commit-all-missing")
        self.assertIn("missing commit", str(ctx.exception))
        self.assertFalse((self.base / "refuse-commit-all-missing").exists())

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
                commit=self.commit,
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
            commit=self.commit,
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
            commit=self.commit,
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
            commit=self.commit,
            sandyard_sha=OTHER_SHA,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, bad_sha], (), "refuse-sha")
        self.assertIn("checksum mismatch", str(ctx.exception))
        self.assertFalse((self.base / "refuse-sha").exists())

        # 8. Duplicate system and kind (two Debian 13 server files, and Arch + Omarchy desktop).
        dup_debian_server = self.write_system_auto(
            "dup-debian-server.json",
            system="Debian GNU/Linux 13 (trixie)",
            os_id="debian",
            os_version_id="13",
            desktop_check="desktop not checked",
            kernel="6.12.122+deb13-amd64",
            when="2026-12-22T21:21:00Z",
            commit=self.commit,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, debian_server, dup_debian_server], (), "refuse-dup-debian")
        self.assertIn("duplicate automated results", str(ctx.exception))
        self.assertFalse((self.base / "refuse-dup-debian").exists())

        omarchy = self.write_system_auto(
            "omarchy.json",
            system="Omarchy",
            os_id="omarchy",
            os_version_id="",
            desktop_check="desktop checked",
            kernel="6.12.10-arch1-1",
            when="2026-12-22T21:05:00Z",
            commit=self.commit,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, autos[0], omarchy], (), "refuse-dup-arch")
        self.assertIn("duplicate automated results", str(ctx.exception))
        self.assertFalse((self.base / "refuse-dup-arch").exists())

        # 9. Unsupported system and invalid desktop_check.
        fedora = self.write_system_auto(
            "fedora.json",
            system="Fedora 43",
            os_id="fedora",
            os_version_id="43",
            desktop_check="desktop not checked",
            kernel="6.12.0",
            when="2026-12-22T21:00:00Z",
            commit=self.commit,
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
            commit=self.commit,
        )
        with self.assertRaises(release.ReleaseError) as ctx:
            run([ubuntu24, bad_desktop], (), "refuse-bad-desktop")
        self.assertIn("desktop_check", str(ctx.exception))
        self.assertFalse((self.base / "refuse-bad-desktop").exists())

        # 10. Session refusals: failed result, wrong script, wrong commit, wrong version,
        # wrong checksum, missing check, and duplicate kind.
        bad_sessions = (
            ("failed", self.write_session("s-fail.json", kind="server", when="2026-12-22T21:25:00Z", result="failed"), "not 'passed'"),
            ("script", self.write_session("s-script.json", kind="server", when="2026-12-22T21:25:00Z", script="other.py"), "unexpected script"),
            ("commit", self.write_session("s-commit.json", kind="server", when="2026-12-22T21:25:00Z", commit="b" * 40), "commit mismatch"),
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
    STAND_IN = re.compile(r"Lab::new\(|with_patience\(|current_exe\(|\btest_build\(")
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
        if not path.is_file():
            return None
        files = [path]
        if with_helpers:
            # STARTS and STAND_IN know the ways into these two files by their names.
            known = {"owner.rs", "failpoints.rs"}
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

    # They reach a door and pass with the installed program too, each with its reason.
    WITHOUT_THE_DOOR = {
        "check::whole_command": "the probe that hangs is extra: the held wall helper keeps a probe service there",
        "four_yards::four_yards_together_isolated_and_clean": "the test GitHub is written only for ten yards",
        "prove_ten::as_long_as_for_a_user[ignored]": "its plan is empty",
        "keyroute::a_key_without_a_project_never_replaces_the_sign_in_silently": "it ends before any server",
        "keyroute::a_skipped_key_is_neither_in_the_message_nor_in_the_yard": "it ends before any server",
        "keyroute::the_program_refuses_a_key_without_a_project_and_can_skip_it_once": "it ends before any server",
        "push_github::push_on_emits_f77_workflow_warnings_and_push_off_manages_project_and_yard_state":
            "the test GitHub serves the library in the test program; the program refuses before any request",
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
        text = PromiseListTests.source_of(test, with_helpers=True)
        if text is None:
            # source_of cannot cut this one out of its file, so the whole file is searched: too much, never too little.
            file = ROOT / "tests" / f"{release_run.parse_test(test)[0]}.rs"
            text = file.read_text(encoding="utf-8")
        found = []
        own = (ROOT / "tests" / f"{release_run.parse_test(test)[0]}.rs").read_text(encoding="utf-8")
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
            for owner in re.findall(r'(\w+)(?:\.base)?\s*\.(?:fail\(|join\("fail"\))', function):
                made = rf"\b{owner}\b\)*\s*=\s*{stand_in}|\b{owner}: &Lab\b"
                if not re.search(made, function):
                    found.append(f"{owner}: fail")
        return found

    def test_each_test_that_needs_a_door_gets_the_debug_build(self) -> None:
        self.assertTrue({"test-memory", "test-github", "test-routes"} <= self.doors)
        wrong = {
            test: doors
            for test in sorted(self.tests)
            if test not in self.WITHOUT_THE_DOOR and not release_run.uses_debug_build(test)
            and (doors := self.needs_a_door(test))
        }
        self.assertEqual(wrong, {}, "name these in uses_debug_build of run.py, or say here why not")

    def test_each_exception_is_still_one(self) -> None:
        for test in self.WITHOUT_THE_DOOR:
            with self.subTest(test=test):
                self.assertIn(test, self.tests)
                self.assertFalse(release_run.uses_debug_build(test))
                self.assertTrue(self.needs_a_door(test))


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
        # As the test of two ends says it, which it may only with the switch of run.py.
        "misses": '[ -z "$SANDYARD_TEST_SAME_TENTH_MAY_MISS" ] || '
                  "echo 'NOT SHOWN: same tenth not reached, smallest gap 173 ms'",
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
            if cmd[0] in ("sudo", "bash") or cmd[-1] == "setup":
                return subprocess.CompletedProcess(cmd, 0, "")
            return real_run(cmd, **words)

        out = self.base / "results.json"
        with (mock.patch.multiple(release_run, run=run, FAILING_PROGRAM=failing,
                                  door_helper_for_system=lambda _os_id, wall: self.helper or wall,
                                  detect_system=lambda: ("Test", "ubuntu", "24.04", "7", "x86_64"),
                                  read_sandyard_version=lambda _sandyard: (VERSION, "0123456789ab"),
                                  has_active_graphical_session=lambda _uid: False,
                                  start_user_session=lambda: None, stop_user_session=lambda _handle: None),
              mock.patch.object(release_run.time, "sleep"), redirect_stdout(io.StringIO())):
            code = release_run.check_installed(
                release_run.argparse.Namespace(out=out, repeat_without_sandyard=repeat), rows, self.bins, self.place,
                self.base / "originals", self.installed, "the sum of the archive", Seen())
        return code, json.loads(out.read_text(encoding="utf-8"))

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
        self.assertNotIn("not_shown", self.check("a::source")[1]["results"][0])

    def test_a_run_that_nobody_watched_is_no_success(self) -> None:
        code, said = self.check("a::starts", sees=False)
        self.assertEqual((code, said["results"][0]["result"]), (1, "passed"))
        self.assertEqual(said["results"][0]["runs"][0]["started"], "unknown")
        self.assertEqual(self.check("a::starts")[0], 0)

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


if __name__ == "__main__":
    unittest.main()
