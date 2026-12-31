#!/usr/bin/env python3
"""Say which checks of a release count for a later commit too, and which have to run again.

  python3 packaging/evidence.py OLD [NEW] [--rows FILE]

OLD is the commit (or its tree) for which the checks ran, and NEW the one that is to be released (HEAD).

The program is built from the files that packaging/program-files.txt names, and from nothing else.
`source_digest` makes one number from them. With another number it is another program, and everything runs
again. With the same number the archive is the same, byte for byte, and then this is all that may change:

  - Pages of the documentation and the website (`is_page`): the tests in PAGE_TESTS run again.
  - A test of cargo, tests/NAME.rs or the Rust files in tests/NAME/, when no other file names it: this test
    runs again.

All other results stay. Every other change makes everything run again, also one of a helper, of a file that a
test reads, of a script, of the table of requirements or of a workflow. This rule does not try to find out
what depends on what: a wrong "again" costs hours, and a wrong "stays" releases what nobody has tested.

This is about the results that a release is made from. The workflow with all tests is no part of it, and runs
for the commit that is released in any case.

With --rows, the rows of requirements.tsv that have to run again go into FILE, for `tests/release/run.py --rows FILE`.
A FILE from an earlier call is removed first. It is there afterwards only when a part of the table is enough.

packaging/release.py asks here for each result that it is given, tests/release/measure.py for each measurement
and tests/ten_yards/runs.py for each run. They refuse what does not count.

Exit codes:
  0  Every check of OLD counts for NEW too.
  1  OLD or NEW cannot be read.
  3  Only what is printed has to run again.
  4  Everything has to run again.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

LIST = "packaging/program-files.txt"
TABLE = "tests/release/requirements.tsv"
# As many digits as the mark in the programs has room for.
DIGITS = 40
NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/-]*")
TEST_RE = re.compile(r"tests/([a-z0-9_]+)(?:\.rs|/(?:[a-z0-9_]+/)*[a-z0-9_]+\.rs)")
PAGES = ("README.md", "CHANGELOG.md", "SECURITY.md", "docs/_config.yml", "docs/index.html")
PAGE_FOLDERS = ("docs/_layouts/", "docs/assets/")
# The tests that read a page. `lib` are the unit tests. test_evidence.py finds the ones that are missing here.
PAGE_TESTS = ("check", "comparison", "docs", "env", "guidance", "install", "lib", "orca_script", "pages")
# These name tests, and take nothing from them: pages, lists of files, the table that says which tests run, the
# workflow that starts them, and what tests this rule.
ONLY_NAME_TESTS = re.compile(rf".*\.md|packaging/[a-z]+-files\.txt|{re.escape(TABLE)}|\.github/workflows/ci\.yml|tests/release/test_evidence\.py")


class Unknown(Exception):
    """Something that has to be known is not. Then nothing counts."""


def git_env() -> dict[str, str]:
    """For every call of git by the tools of a release. No variable of the caller may lead to another repository."""
    return {name: value for name, value in os.environ.items() if not name.startswith("GIT_")} | {"LC_ALL": "C"}


def git(repo: Path, *args: str, none: int = 0) -> bytes:
    """The output of git. `none` is the exit code with which this command says that it has found nothing."""
    done = subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--no-optional-locks", "--literal-pathspecs", *args],
        cwd=repo, env=git_env(), capture_output=True, check=False,
    )
    if done.returncode not in (0, none):
        raise Unknown(f"git {' '.join(args)[:200]} failed: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def clean_tree(repo: Path) -> str:
    """The Git tree of the files there, or nothing when they are not exactly those of a commit.

    A file that Git does not know counts too: cargo reads its settings and finds tests without asking Git.
    """
    if not (repo / ".git").exists():
        return ""
    try:
        if git(repo, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none").strip():
            return ""
        return git(repo, "rev-parse", "--verify", "HEAD^{tree}").decode().strip()
    except Unknown:
        return ""


def bad_place(repo: Path, file: Path) -> str | None:
    """Why a tool may not write its result there. It would lie beside the files of the commit and make them others."""
    file, repo = file.resolve(), repo.resolve()
    if file.is_relative_to(repo) and not file.is_relative_to(repo / "target"):
        return f"{file} would lie beside the files of the commit. Put it under target/ or outside of the repository."
    return None


def program_files(repo: Path, commit: str) -> list[str]:
    """The names in packaging/program-files.txt of this commit."""
    text = git(repo, "cat-file", "blob", f"{commit}:{LIST}").decode("utf-8", errors="replace")
    names = [line for line in text.splitlines() if line and not line.startswith("#")]
    if not names or not all(
        NAME_RE.fullmatch(name) and name == str(PurePosixPath(name)) and ".." not in PurePosixPath(name).parts
        for name in names
    ):
        raise Unknown(f"{LIST} of {commit} cannot be read")
    return names


def source_digest(repo: Path, commit: str) -> str:
    """What the program of this commit is built from, as one number. `archive.sh --source` prints the same."""
    names = program_files(repo, commit)
    for name in names:
        git(repo, "cat-file", "-e", f"{commit}:{name}")
    entries = git(repo, "ls-tree", "-r", "-z", "--full-tree", commit, "--", *names)
    if any(not entry.startswith((b"100644 blob ", b"100755 blob ")) for entry in entries.split(b"\0")[:-1]):
        raise Unknown(f"{LIST} of {commit} names a link or a submodule")
    return hashlib.sha256(entries).hexdigest()[:DIGITS]


def tree_of(repo: Path, commit: str) -> str:
    return git(repo, "rev-parse", "--verify", "--end-of-options", f"{commit}^{{tree}}").decode().strip()


@dataclass(frozen=True)
class Again:
    """What has to run again."""

    # Why nothing counts, or nothing.
    everything: str = ""
    # The tests of cargo that have to run again, each with the changed file that is the reason.
    tests: dict[str, str] | None = None
    changed: tuple[str, ...] = ()

    def why(self, *tests: str) -> str:
        """Why a result that comes from these tests of cargo has to be made again, or nothing.

        A test stands here as in requirements.tsv, `NAME::function`, or as NAME alone.
        """
        if self.everything:
            return self.everything
        names = [test.partition("::")[0] for test in tests]
        return next((f"{self.tests[name]} has changed" for name in names if name in (self.tests or {})), "")


def is_page(path: str) -> bool:
    """A page of the documentation or a part of the website. docs/schema/ belongs to the program and its tests."""
    return path in PAGES or path.startswith(PAGE_FOLDERS) or bool(re.fullmatch(r"docs/[^/]+\.md", path))


def entries(repo: Path, tree: str) -> dict[str, bytes]:
    """The mode and the blob of every file."""
    listed = git(repo, "ls-tree", "-r", "-z", "--full-tree", tree).split(b"\0")[:-1]
    return {os.fsdecode(name): what for what, name in (entry.split(b"\t", 1) for entry in listed)}


def own_test(path: str, *trees: dict[str, bytes]) -> str:
    """The test of cargo to which this file belongs, or nothing. A folder is one only with a main.rs in it."""
    found = TEST_RE.fullmatch(path)
    if not found or path.count("/") > 1 and not all(f"tests/{found[1]}/main.rs" in files for files in trees):
        return ""
    return found[1]


def named_by(repo: Path, tree: str, test: str, folder: bool) -> list[str]:
    """The files outside this test that name it: as a file, as a folder, as a module or for `cargo test --test`.

    Also a comment counts. Pages do not, because a test cannot be made from one. src has modules with the names of
    tests, so there only the way out of it counts: tests/NAME.
    """
    end = "([^A-Za-z0-9_-]|$)"

    def files_with(*words: str) -> set[str]:
        found = git(repo, "grep", "--no-color", "-l", "-z", "-E", *(part for word in words for part in ("-e", word)), tree, "--", none=1)
        return {os.fsdecode(name).partition(":")[2] for name in found.split(b"\0")[:-1]}

    short = files_with(rf"(^|[^A-Za-z0-9_/.-]|\./){test}\.rs{end}", rf"mod +{test} *;", rf"--test[^A-Za-z0-9_]+{test}{end}",
                       *([rf"[\"'/]{test}/"] if folder else []))
    names = files_with(f"tests/{test}{end}") | {name for name in short if not name.startswith("src/")}
    return [name for name in names if not ONLY_NAME_TESTS.fullmatch(name)
            and name != f"tests/{test}.rs" and not name.startswith(f"tests/{test}/")]


def again(repo: Path, old: str, new: str) -> Again:
    """What of the checks that ran for `old` has to run again for `new`. Both are commits or trees."""
    try:
        return _again(repo, old, new)
    except Unknown as error:
        return Again(everything=f"it is not known what has changed ({error})")


def _again(repo: Path, old: str, new: str) -> Again:
    trees = [tree_of(repo, one) for one in (old, new)]
    digests = [source_digest(repo, tree) for tree in trees]
    before, after = (entries(repo, tree) for tree in trees)
    changed = tuple(sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name)))
    if digests[0] != digests[1]:
        return Again(f"the program is built from other files ({digests[0][:12]} before, {digests[1][:12]} now)", None, changed)
    tests: dict[str, str] = {}
    for name in changed:
        if any(name in files and not files[name].startswith((b"100644 blob ", b"100755 blob ")) for files in (before, after)):
            return Again(f"{name} is a link or a submodule", None, changed)
        if is_page(name):
            for test in PAGE_TESTS:
                tests.setdefault(test, name)
        elif test := own_test(name, before, after):
            # In both, because either can be the one that takes it in.
            if others := sorted({one for tree in trees for one in named_by(repo, tree, test, name.count("/") > 1)}):
                return Again(f"{name} has changed, and {others[0]} names it", None, changed)
            tests.setdefault(test, name)
        else:
            return Again(f"{name} has changed, and it is neither a page nor a test of its own", None, changed)
    return Again("", tests, changed)


def rows_again(repo: Path, new: str, result: Again) -> list[str]:
    """The rows of requirements.tsv of `new` that have to run again."""
    text = git(repo, "cat-file", "blob", f"{new}:{TABLE}").decode("utf-8")
    lines = [line.split("\t") for line in text.splitlines() if line.strip() and not line.startswith("#")][1:]
    if not lines or any(len(line) < 2 for line in lines):
        raise Unknown(f"{TABLE} of {new} cannot be read")
    return [line[0].strip() for line in lines if not line[1].startswith("needs a person:")
            and result.why(*(test.strip() for test in line[1].split(",")))]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="packaging/evidence.py", description="Say which checks have to run again.")
    ap.add_argument("old", help="The commit for which the checks ran.")
    ap.add_argument("new", nargs="?", default="HEAD", help="The commit that is to be released (HEAD).")
    ap.add_argument("--rows", type=Path, metavar="FILE", help="Write the rows of the table that have to run again.")
    args = ap.parse_args(argv)
    repo = Path(__file__).resolve().parents[1]
    if args.rows:
        if why := bad_place(repo, args.rows):
            ap.error(f"--rows: {why}")
        args.rows.unlink(missing_ok=True)
        args.rows.parent.mkdir(parents=True, exist_ok=True)
    try:
        for name in (args.old, args.new):
            print(f"{name}: tree {tree_of(repo, name)}, built from {source_digest(repo, name)}")
        result = again(repo, args.old, args.new)
        rows = rows_again(repo, args.new, result)
    except Unknown as error:
        print(f"Everything runs again: {error}", file=sys.stderr)
        return 1
    if result.everything:
        print(f"Everything runs again: {result.everything}.")
        return 4
    if args.rows and rows:
        args.rows.write_text("".join(f"{row}\n" for row in rows), encoding="utf-8")
    print(f"The archive is the same. {len(result.changed)} other file(s) changed.")
    if not result.tests:
        print("Every check counts.")
        return 0
    print("Again:")
    for test, why in sorted(result.tests.items()):
        print(f"  cargo test {'--lib' if test == 'lib' else f'--test {test}'}: {why} has changed")
    print(f"  tests/release/run.py: {len(rows)} rows of the table on every system" + (", see --rows" if rows else ""))
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
