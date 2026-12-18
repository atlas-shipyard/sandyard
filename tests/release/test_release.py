#!/usr/bin/env python3
"""Fast unit and CLI tests for packaging/release.py using pretended programs and results."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
RELEASE_SCRIPT = ROOT / "packaging" / "release.py"

SPEC = importlib.util.spec_from_file_location("sandyard_release", RELEASE_SCRIPT)
assert SPEC is not None and SPEC.loader is not None
release = importlib.util.module_from_spec(SPEC)
sys.modules["sandyard_release"] = release
SPEC.loader.exec_module(release)

PRETEND_SANDYARD = b"#!/bin/sh\necho pretend-sandyard\n# GLIBC_2.39\n"
PRETEND_WALL = b"#!/bin/sh\necho pretend-wall\n# GLIBC_2.39\n"
PRETEND_NONO_SHA = "1" * 64
PRETEND_PIXI_SHA = "2" * 64
SANDYARD_SHA = hashlib.sha256(PRETEND_SANDYARD).hexdigest()
WALL_SHA = hashlib.sha256(PRETEND_WALL).hexdigest()
OTHER_SHA = "0" * 64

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
    time=$(git -c maintenance.auto=false -c gc.auto=0 log -1 --format=%ct)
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
    time=$(git -c maintenance.auto=false -c gc.auto=0 log -1 --format=%ct)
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
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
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
                "detail": "passed",
                "seconds": 0.4,
            },
            {
                "requirement": "Auto req two",
                "result": "passed",
                "tests": ["bar::test_three"],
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

    def test_everything_shown_writes_release_and_exits_zero(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())

        code = release.run_release(
            repo=self.repo,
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
        page_path = self.out / release.PAGE_NAME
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
        self.assertIn("# Sandyard 0.2\n", page)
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
        page = (self.out / release.PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("| Person req two | not tested | Not tested: Waiting for overnight run on unshared machine. |", page)
        self.assertIn("renewal of the sign-in: not tested", page)

        # Confirm the CLI subprocess itself returns exit code 3 on "not tested".
        cli_out = self.base / "out-cli-incomplete"
        proc = subprocess.run(
            [
                sys.executable,
                str(RELEASE_SCRIPT),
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
        self.assertTrue((cli_out / release.PAGE_NAME).is_file())

        # Without a reason, "not tested" must be refused.
        rows[1]["seen"] = ""
        person_no_reason = write_person(self.base / "person-no-reason.toml", rows, sign_in_renewal="not tested")
        out2 = self.base / "out-no-reason"
        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                table_path=self.table,
                auto_path=auto,
                person_path=person_no_reason,
                out_dir=out2,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("without a reason", str(ctx.exception))
        self.assertFalse(out2.exists())

    def test_non_ubuntu_refused_unless_rehearsal(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())

        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.arch,
            )
        self.assertIn("Ubuntu 24.04", str(ctx.exception))
        self.assertFalse(self.out.exists())

        code = release.run_release(
            repo=self.repo,
            table_path=self.table,
            auto_path=auto,
            person_path=person,
            out_dir=self.out,
            rehearsal=True,
            os_release=self.arch,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (self.out / release.PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("rehearsal", page.lower())

    def test_dirty_checkout_refused(self) -> None:
        auto = write_auto(self.base / "auto.json")
        person = write_person(self.base / "person.toml", default_person_rows())
        (self.repo / "untracked.txt").write_text("dirty\n", encoding="utf-8")

        with self.assertRaises(release.ReleaseError) as ctx:
            release.run_release(
                repo=self.repo,
                table_path=self.table,
                auto_path=auto,
                person_path=person,
                out_dir=self.out,
                rehearsal=False,
                os_release=self.ubuntu,
            )
        self.assertIn("clean checkout", str(ctx.exception))
        self.assertFalse(self.out.exists())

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
        page = (self.out / release.PAGE_NAME).read_text(encoding="utf-8")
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
                },
                {
                    "requirement": "Auto req two",
                    "result": "passed",
                    "tests": ["bar::test_three[ignored]"],
                },
            ],
        )
        person = write_person(self.base / "person.toml", default_person_rows())
        code = release.run_release(
            repo=self.repo,
            table_path=table,
            auto_path=auto,
            person_path=person,
            out_dir=self.out,
            rehearsal=False,
            os_release=self.ubuntu,
        )
        self.assertEqual(code, release.EXIT_OK)
        page = (self.out / release.PAGE_NAME).read_text(encoding="utf-8")
        self.assertIn("`bar::test_three`", page)
        self.assertNotIn("[ignored]", page)

    def test_known_limits_anchors_and_changelog(self) -> None:
        anchors = heading_anchors(ROOT / "docs" / "limits.md")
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
        self.assertTrue(any("0.1.0 (not released)" in line for line in changelog_lines))

    def test_git_env_disables_auto_maintenance_and_auto_gc(self) -> None:
        env = release.git_env()
        self.assertEqual(env["GIT_CONFIG_COUNT"], "2")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "maintenance.auto")
        self.assertEqual(env["GIT_CONFIG_VALUE_0"], "false")
        self.assertEqual(env["GIT_CONFIG_KEY_1"], "gc.auto")
        self.assertEqual(env["GIT_CONFIG_VALUE_1"], "0")


if __name__ == "__main__":
    unittest.main()
