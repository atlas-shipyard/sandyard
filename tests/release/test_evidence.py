#!/usr/bin/env python3
"""Fast tests of packaging/evidence.py: what the program is built from, and which checks count for a later commit."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("sandyard_evidence_tested", ROOT / "packaging" / "evidence.py")
assert SPEC is not None and SPEC.loader is not None
evidence = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = evidence
SPEC.loader.exec_module(evidence)

TABLE = ("requirement\ttests\tenv\nOne\talone::a\t\nTwo\tuses::a,uses::b\t\nUnit\tlib::a::tests::a\t\n"
         "Page\tdocs::a\t\nBoth\tuses::a,alone::b\tdoor\nPerson\tneeds a person: look\t\n")
FILES = {
    "Cargo.toml": "[package]\n",
    "README.md": "# Read me\n",
    "deny.toml": "",
    "packaging/program-files.txt":
        "# A comment\nCargo.toml\npackaging/archive.sh\npackaging/program-files.txt\nsrc\ntools/orca\n",
    "packaging/other-files.txt": "+ tests/alone.rs\n",
    "src/lib.rs": "mod alone;\n",
    "src/alone.rs": "// The module, and not the test of this name: alone.rs\n",
    "src/a.rs": "// See tests/told.rs.\n",
    "tools/orca": "#!/bin/sh\n",
    "docs/guide.md": "# Guide\n\nAs in tests/alone.rs.\n",
    "docs/index.html": "<p>\n",
    "docs/assets/site.css": "",
    "docs/schema/ls.json": "{}\n",
    "docs/schema/notes.md": "# Notes\n",
    "tests/README.md": "# Tests\n",
    "tests/alone.rs": "#[test]\nfn a() {}\n",
    "tests/uses.rs": "mod helpers;\n#[path = \"part.rs\"]\nmod other;\n",
    "tests/part.rs": "",
    "tests/taken.rs": "",
    "tests/takes.rs": "mod taken;\n",
    "tests/included.rs": "",
    "tests/started.rs": "",
    "tests/told.rs": "",
    "tests/helpers/mod.rs": "include!(\"../included.rs\");\n",
    "tests/folder/main.rs": "mod inner;\n",
    "tests/folder/inner.rs": "",
    "tests/folder/input.txt": "",
    "tests/shared/main.rs": "mod inner;\n",
    "tests/shared/inner.rs": "",
    "tests/borrows.rs": "#[path = \"shared/inner.rs\"]\nmod inner;\n",
    "tests/data/input.txt": "input\n",
    "tests/docs.rs": "const PAGES: &str = \"docs\";\n",
    "tests/release/requirements.tsv": TABLE,
    "tests/release/run.py": "TABLE = 'requirements.tsv'\n",
    "tests/release/timer.py": "RUN = ['cargo', 'test', '--test', 'started']\n",
}


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=Fixture",
         "-c", "user.email=fixture@example.invalid", "--git-dir=.git", *args],
        cwd=cwd, env=env, check=True, capture_output=True, text=True,
    ).stdout.strip()


class Repository(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(prefix="test-evidence-")
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.repo = self.base / "repo"
        for name, text in FILES.items():
            self.write(name, text)
        self.write("packaging/archive.sh", (ROOT / "packaging/archive.sh").read_text(encoding="utf-8"))
        git(self.repo, "init", "-q", "-b", "main")
        self.first = self.commit()

    def write(self, name: str, text: str) -> None:
        (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / name).write_text(text, encoding="utf-8")

    def commit(self) -> str:
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "change")
        return git(self.repo, "rev-parse", "HEAD")

    def after(self, **changes: str) -> "evidence.Again":
        """What has to run again after one commit that adds these lines to these files, and nothing else."""
        git(self.repo, "reset", "-q", "--hard", self.first)
        for name, line in changes.items():
            path = self.repo / name
            self.write(name, (path.read_text(encoding="utf-8") if path.exists() else "") + line)
        return evidence.again(self.repo, self.first, self.commit())


class DigestTests(Repository):
    def by_shell(self, repo: Path, *words: str, **env: str) -> str:
        done = subprocess.run(["sh", str(repo / "packaging/archive.sh"), "--source", *words],
                              env={"PATH": "/usr/bin:/bin", **env}, cwd=self.base, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    def test_only_what_the_program_is_built_from_gives_another_digest(self) -> None:
        first = evidence.source_digest(self.repo, self.first)
        self.assertRegex(first, r"\A[0-9a-f]{40}\Z")
        for name in ("tests/alone.rs", "docs/guide.md", "tests/release/requirements.tsv", "deny.toml", "tests/new.rs"):
            with self.subTest(outside=name):
                self.after(**{name: "x\n"})
                self.assertEqual(evidence.source_digest(self.repo, "HEAD"), first)
                self.assertEqual(self.by_shell(self.repo), first)
        seen = {first}
        for name in ("Cargo.toml", "src/a.rs", "src/new.rs", "packaging/archive.sh", "tools/orca"):
            with self.subTest(inside=name):
                result = self.after(**{name: "#"})
                found = evidence.source_digest(self.repo, "HEAD")
                self.assertNotIn(found, seen)
                seen.add(found)
                self.assertEqual(self.by_shell(self.repo), found)
                self.assertIn("the program is built from other files", result.everything)
        # The same bytes, but now a program.
        git(self.repo, "reset", "-q", "--hard", self.first)
        (self.repo / "tools/orca").chmod(0o755)
        self.commit()
        self.assertNotIn(evidence.source_digest(self.repo, "HEAD"), seen)
        # Another list, although every file is the same.
        self.assertIn("built from other files", self.after(**{evidence.LIST: "docs/guide.md\n"}).everything)

    def test_every_clone_counts_the_same_and_no_setting_of_the_caller_changes_it(self) -> None:
        first = evidence.source_digest(self.repo, self.first)
        # As in the public repository: other commits, and not all of the other files.
        public = self.base / "public"
        shutil.copytree(self.repo, public, ignore=shutil.ignore_patterns(".git", "tests"))
        git(public, "init", "-q", "-b", "main")
        git(public, "add", "-A")
        git(public, "commit", "-q", "-m", "public")
        self.assertNotEqual(git(public, "rev-parse", "HEAD"), self.first)
        self.assertEqual(evidence.source_digest(public, "HEAD"), first)
        self.assertEqual(self.by_shell(public), first)
        # A caller inside another repository, and a list of names that Git would read as patterns.
        self.write("src/a.rs", "other\n")
        self.commit()
        other = {"GIT_DIR": str(self.repo / ".git"), "GIT_WORK_TREE": str(self.repo)}
        self.assertEqual(self.by_shell(public, **other), first)
        with mock.patch.dict(os.environ, other):
            self.assertEqual(evidence.source_digest(public, "HEAD"), first)
        # A commit that is named, and changes that are in no commit.
        self.assertEqual(self.by_shell(self.repo, self.first), first)
        self.assertNotEqual(self.by_shell(self.repo), first)

    def test_a_list_that_does_not_fit_gives_no_digest(self) -> None:
        good = FILES[evidence.LIST]
        for label, text in (("missing file", good + "src/gone.rs\n"), ("empty", "# nothing\n"), ("above", good + "../x\n"),
                            ("whole folder", good + ".\n"), ("pattern", good + "src/*\n"), ("option", good + "--all\n"),
                            ("space", good + "tools/or ca\n")):
            with self.subTest(label):
                self.write(evidence.LIST, text)
                commit = self.commit()
                with self.assertRaises(evidence.Unknown):
                    evidence.source_digest(self.repo, commit)
                done = subprocess.run(["sh", str(self.repo / "packaging/archive.sh"), "--source"],
                                      env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
                self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
        self.write(evidence.LIST, good)
        (self.repo / "src/link.rs").symlink_to("a.rs")
        with self.assertRaisesRegex(evidence.Unknown, "a link or a submodule"):
            evidence.source_digest(self.repo, self.commit())


class RuleTests(Repository):
    def everything(self, says: str, **changes: str) -> None:
        rows = ["One", "Two", "Unit", "Page", "Both", *(["x"] if evidence.TABLE in changes else [])]
        result = self.after(**changes)
        self.assertEqual((result.everything, result.tests), (says, None))
        self.assertEqual(result.why("alone"), says)
        self.assertEqual(result.why(), says)
        self.assertEqual(evidence.rows_again(self.repo, "HEAD", result), rows)

    def test_the_same_files_count(self) -> None:
        same = evidence.again(self.repo, self.first, self.commit())
        self.assertEqual((same.everything, same.tests, same.changed), ("", {}, ()))
        self.assertEqual(evidence.rows_again(self.repo, "HEAD", same), [])

    def test_a_page_runs_the_tests_of_the_pages_again_and_nothing_else(self) -> None:
        for name in ("README.md", "CHANGELOG.md", "SECURITY.md", "docs/guide.md", "docs/new.md", "docs/index.html",
                     "docs/assets/site.css", "docs/assets/new.png", "docs/_layouts/default.html", "docs/_config.yml"):
            with self.subTest(name):
                result = self.after(**{name: "x\n"})
                self.assertEqual((result.everything, result.tests), ("", dict.fromkeys(evidence.PAGE_TESTS, name)))
                self.assertEqual(result.why("docs::a"), f"{name} has changed")
                self.assertEqual(result.why("alone::a", "uses::b"), "")
                self.assertEqual(evidence.rows_again(self.repo, "HEAD", result), ["Unit", "Page"])

    def test_a_test_of_its_own_runs_again_alone(self) -> None:
        # Its name in a page, in a list of files and as the name of a module of the program says nothing.
        result = self.after(**{"tests/alone.rs": "// x\n"})
        self.assertEqual((result.everything, result.tests), ("", {"alone": "tests/alone.rs"}))
        self.assertEqual(result.why("uses::a", "alone::a"), "tests/alone.rs has changed")
        self.assertEqual(result.why("uses::a", "lib::alone::tests::a", "alone_too::a"), "")
        self.assertEqual(evidence.rows_again(self.repo, "HEAD", result), ["One", "Both"])
        result = self.after(**{"tests/folder/inner.rs": "// x\n", "tests/new.rs": "// x\n", "docs/guide.md": "x\n"})
        self.assertEqual(result.everything, "")
        self.assertEqual(set(result.tests), {"folder", "new", *evidence.PAGE_TESTS})

    def test_a_test_that_something_else_names_runs_everything_again(self) -> None:
        for name, other in (
            ("tests/part.rs", "tests/uses.rs"), ("tests/taken.rs", "tests/takes.rs"), ("tests/told.rs", "src/a.rs"),
            ("tests/included.rs", "tests/helpers/mod.rs"), ("tests/started.rs", "tests/release/timer.py"),
            ("tests/shared/inner.rs", "tests/borrows.rs"), ("tests/shared/main.rs", "tests/borrows.rs"),
        ):
            with self.subTest(name):
                self.everything(f"{name} has changed, and {other} names it", **{name: "// x\n"})
        # The one that took it in has lost its name in the same commit, or only now has it.
        git(self.repo, "reset", "-q", "--hard", self.first)
        self.write("tests/takes.rs", "")
        self.write("tests/taken.rs", "// x\n")
        lost = evidence.again(self.repo, self.first, self.commit())
        self.assertEqual(lost.everything, "tests/taken.rs has changed, and tests/takes.rs names it")
        self.everything("tests/alone.rs has changed, and tests/takes.rs names it",
                        **{"tests/alone.rs": "// x\n", "tests/takes.rs": "include!(\"alone.rs\");\n"})

    def test_a_setting_of_git_does_not_hide_who_names_a_test(self) -> None:
        self.write(".gitattributes", "*.rs -diff\n")
        git(self.repo, "config", "color.grep", "always")
        git(self.repo, "config", "color.ui", "always")
        self.first = self.commit()
        self.everything("tests/taken.rs has changed, and tests/takes.rs names it", **{"tests/taken.rs": "// x\n"})

    def test_every_other_change_runs_everything_again(self) -> None:
        for name in ("deny.toml", "AGENTS.md", ".github/workflows/ci.yml", ".gitignore", "docs/schema/ls.json", "docs/schema/notes.md",
                     "docs/folder/new.md", "packaging/other-files.txt", "tests/README.md", "tests/data/input.txt",
                     "tests/folder/input.txt", "tests/folder/new.md", "tests/helpers/mod.rs", "tests/data/new.rs", "tests/release/run.py",
                     "tests/release/test_new.py", "tests/new.sh", evidence.TABLE):
            with self.subTest(name):
                self.everything(f"{name} has changed, and it is neither a page nor a test of its own", **{name: "x\ty::z\n" if name == evidence.TABLE else "x\n"})
        # Also beside what may change.
        self.everything("tests/data/input.txt has changed, and it is neither a page nor a test of its own",
                        **{"docs/guide.md": "x\n", "tests/alone.rs": "// x\n", "tests/data/input.txt": "x\n"})
        # A folder that is a test only in one of the two.
        git(self.repo, "reset", "-q", "--hard", self.first)
        self.write("tests/data/main.rs", "")
        self.assertIn("tests/data/main.rs has changed, and it is neither",
                      evidence.again(self.repo, self.first, self.commit()).everything)

    def test_what_nobody_can_tell_runs_everything_again(self) -> None:
        for name in ("tests/link.rs", "docs/link.md"):
            git(self.repo, "reset", "-q", "--hard", self.first)
            (self.repo / name).symlink_to("alone.rs")
            self.assertEqual(evidence.again(self.repo, self.first, self.commit()).everything, f"{name} is a link or a submodule")
        for old in ("f" * 40, "", "no-such-name", "--help"):
            self.assertIn("it is not known what has changed", evidence.again(self.repo, old, "HEAD").everything)
        git(self.repo, "rm", "-q", evidence.LIST)
        without = self.commit()
        for pair in ((self.first, without), (without, self.first), (without, without)):
            self.assertIn("it is not known what has changed", evidence.again(self.repo, *pair).everything)

    def test_the_command_says_it_and_writes_the_rows(self) -> None:
        def run(*words: str) -> tuple[int, str]:
            said = io.StringIO()
            with mock.patch.object(evidence, "__file__", str(self.repo / "packaging/evidence.py")), \
                    redirect_stdout(said), redirect_stderr(said):
                return evidence.main(list(words)), said.getvalue()

        rows = self.repo / "target/not/there/rows"
        code, said = run(self.first)
        self.assertEqual(code, 0, said)
        self.assertIn("Every check counts.\n", said)
        self.after(**{"tests/alone.rs": "// x\n"})
        code, said = run(self.first, "--rows", str(rows))
        self.assertEqual(code, 3, said)
        self.assertIn("  cargo test --test alone: tests/alone.rs has changed\n", said)
        self.assertIn("  tests/release/run.py: 2 rows of the table on every system, see --rows\n", said)
        self.assertEqual(rows.read_text(encoding="utf-8"), "One\nBoth\n")
        rows = self.base / "rows"
        beside = self.repo / "rows"
        beside.write_text("earlier", encoding="utf-8")
        with self.assertRaises(SystemExit):
            run(self.first, "--rows", str(beside))
        self.assertEqual(beside.read_text(encoding="utf-8"), "earlier")
        beside.unlink()
        # Whatever else comes out, the rows of an earlier call do not stay, and a part has an exit code of its own.
        def with_earlier_rows(*words: str) -> tuple[int, bool]:
            rows.write_text("One\nBoth\n", encoding="utf-8")
            code, said = run(*words, "--rows", str(rows))
            self.assertIn(says, said)
            return code, rows.exists()

        says = "Every check counts."
        self.assertEqual(with_earlier_rows("HEAD"), (0, False))
        says = "Everything runs again: git rev-parse"
        self.assertEqual(with_earlier_rows("f" * 40), (1, False))
        self.after(**{"src/a.rs": "//\n"})
        says = "Everything runs again: the program is built from other files"
        self.assertEqual(with_earlier_rows(self.first), (4, False))
        # A test that is in no row: it runs again, and there is no list for the runner.
        self.after(**{"tests/borrows.rs": "// x\n"})
        says = "0 rows of the table"
        self.assertEqual(with_earlier_rows(self.first), (3, False))
        # A table without rows, or with half a row, is no table with nothing to do.
        for table in ("", "requirement\ttests\tenv\n", TABLE + "Half\n"):
            self.write(evidence.TABLE, table)
            self.commit()
            code, said = run("HEAD")
            self.assertEqual(code, 1, said)
            self.assertIn(f"Everything runs again: {evidence.TABLE} of HEAD cannot be read", said)


class RealRepositoryTests(unittest.TestCase):
    """The lists in evidence.py fit the files that are here."""

    def test_every_test_that_reads_a_page_is_in_the_list(self) -> None:
        # A page as the code names it. Projects that a test makes for itself have a README.md too.
        page = re.compile(r"docs/(?!schema/)[\w*-]*[.*]|docs/(?:assets|_)|(?:\.\./|root(?:\(\))?\.join\(\")(?:docs\"|(?:README|CHANGELOG|SECURITY)\.md)")
        found = set()
        for path in [*(ROOT / "tests").rglob("*.rs"), *(ROOT / "src").rglob("*.rs")]:
            name = path.relative_to(ROOT)
            code = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("//"))
            if page.search(code):
                found.add("lib" if name.parts[0] == "src" else name.parts[1].removesuffix(".rs"))
        # `publish` is private, stands in no row, and goes over every file.
        # `comparison` checks quotes in the pages through its own Python suite, not in Rust.
        self.assertIn("comparison", evidence.PAGE_TESTS)
        self.assertEqual(sorted(found - {"publish"}), sorted(set(evidence.PAGE_TESTS) - {"comparison"}))

    def test_the_lists_name_what_is_there(self) -> None:
        for name in (evidence.LIST, evidence.TABLE, ".github/workflows/ci.yml", *evidence.PAGES):
            self.assertTrue((ROOT / name).is_file(), name)
        for name in evidence.PAGE_FOLDERS:
            self.assertTrue((ROOT / name).is_dir(), name)
        for name in (ROOT / evidence.LIST).read_text(encoding="utf-8").splitlines():
            if name and not name.startswith("#"):
                self.assertTrue((ROOT / name).exists(), name)
                self.assertFalse(evidence.is_page(name), name)


if __name__ == "__main__":
    unittest.main()
