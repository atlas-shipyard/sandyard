#!/usr/bin/env python3
"""Check the installed programs on a disposable Ubuntu, Debian or Arch machine.

Prepare the checked nono, pixi, Claude Code, Codex, Grok and OMP files under target as in ci.yml.
The isolated nono and preset tests need the same test profiles as in that job.
The machine needs the packages of that job too. On Debian 13 all of them have the same names.

For each test the results say which `sandyard` it really started (see KINDS), because a test can also pass with
Cargo's test build, or by calling the source code. `starts.py` beside this file watches that.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TABLE = Path(__file__).resolve().with_name("requirements.tsv")
DEFAULT_RESULTS = ROOT / "target" / "release-results.json"
REPEATED_RESULTS = ROOT / "target" / "release-repeated-without-sandyard.json"
WATCHER = Path(__file__).resolve().with_name("starts.py")
PASSED_RE = re.compile(r"test result: ok\. 1 passed; 0 failed; 0 ignored;")
# Tests mark a skip with the exact word SKIPPED, as ci.yml does with grep SKIPPED.
SKIPPED_RE = re.compile(r"\bSKIPPED\b")
# The function `test_build` of tests/helpers/install.rs prints these words when a test puts its own
# program in the place of the installed one.
TEST_BUILD_RE = re.compile(r"\bTEST BUILD\b")
# A test that passed says so when this computer could not show one of its cases.
NOT_SHOWN_RE = re.compile(r"NOT SHOWN: (same tenth not reached, smallest gap \d+ ms)")
NOT_SHOWN = "not shown on this system: "
VERSION_LINE_RE = re.compile(r"^sandyard\s+([0-9]+\.[0-9]+\.[0-9]+(?:-dev)?)\s+\(([0-9a-f]{12})\)$")
# This test makes and mounts an NTFS disk with mkntfs and lowntfs-3g.
NTFS_TEST = "yards::a_copy_in_other_letters_is_no_project"
MEMORY_SURVIVAL_TEST = "four_yards::neighbour_continues_when_one_yard_runs_out_of_memory"

_LOGIN_PATH = Path(__file__).resolve().with_name("user_login.py")
_LOGIN_SPEC = importlib.util.spec_from_file_location("sandyard_release_user_login", _LOGIN_PATH)
assert _LOGIN_SPEC is not None and _LOGIN_SPEC.loader is not None
user_login = importlib.util.module_from_spec(_LOGIN_SPEC)
sys.modules.setdefault("sandyard_release_user_login", user_login)
_LOGIN_SPEC.loader.exec_module(user_login)

# Requirements that have no meaning on Arch or Omarchy, with the reason each does not apply.
# Keep this list short and exact; tests/release/test_release.py checks it.
NOT_ON_ARCH: dict[str, str] = {
    "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on": (
        "Arch does not restrict user namespaces with AppArmor; setup loads no rule"
    ),
}

# The same row has no meaning on Debian 13, with the reason.
NOT_ON_DEBIAN: dict[str, str] = {
    "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on": (
        "only Ubuntu needs setup; Debian 13 starts Bubblewrap without an AppArmor rule"
    ),
}

# Tests in requirements.tsv that expect Ubuntu and have an Arch or a Debian counterpart.
ARCH_TEST_COUNTERPARTS: dict[str, str] = {
    "install::a_fresh_user_installs_runs_a_yard_and_removes": (
        "install::arch_empty_home_without_rust_installs_checks_and_runs_a_yard[ignored]"
    ),
}
DEBIAN_TEST_COUNTERPARTS: dict[str, str] = {
    "install::a_fresh_user_installs_runs_a_yard_and_removes": (
        "install::debian_empty_home_without_rust_installs_checks_and_runs_a_yard[ignored]"
    ),
}


@dataclass(frozen=True)
class Need:
    name: str
    debian: str
    arch: str
    systems: tuple[str, ...] = ()
    tests: tuple[str, ...] = ()
    places: tuple[str, ...] = ()
    how: str = "path"


# Empty tests: every run that is not --list. "*": every run that still has a test.
# A crate name: a helper that every test of that file uses needs the program.
NEEDED_PROGRAMS = (
    Need("cargo", "cargo", "rust"),
    Need("rustc", "rustc", "rust"),
    Need("python3", "python3", "python", places=("/usr/bin/python3",), how="file"),
    Need("sudo", "sudo", "sudo"),
    Need("openssl", "openssl", "openssl"),
    Need("curl", "curl", "curl"),
    # packaging/archive.sh starts git on PATH when --archive is not given.
    # tests/helpers/git.rs starts /usr/bin/git.
    # This only names the program. In one word, a test that looks for unguarded Git calls takes it for one.
    Need(name="git", debian="git", arch="git", tests=("*",), places=("/usr/bin/" + "git",), how="file"),
    # Every test of tests/run_preview.rs starts /usr/bin/strace through traced(), and so do these.
    Need("strace", "strace", "strace", tests=(
        "run_preview", "prove::a_user_sees_what_holds_today_and_nothing_of_theirs_changes",
        "prove::with_a_named_server_four_more_are_tried_and_only_it_is_reached",
        "prove_ten::a_user_sees_ten_yards_and_the_greedy_one_stopped_for_the_others",
        "prove_ten::as_long_as_for_a_user",
        "budget::a_slice_that_ends_while_a_start_looks_at_it_leaves_no_settings",
        "land::what_has_landed_is_on_the_disk_before_the_yard_says_so",
    ), places=("/usr/bin/strace",), how="file"),
    Need("mkntfs", "ntfs-3g", "ntfsprogs", tests=(NTFS_TEST,), places=("/usr/sbin/mkntfs",), how="file"),
    Need("lowntfs-3g", "ntfs-3g", "ntfs-3g", tests=(NTFS_TEST,), places=("/usr/bin/lowntfs-3g",), how="file"),
    Need("tcpdump", "tcpdump", "tcpdump", tests=(
        "doorway::an_empty_list_lets_no_packet_out",
        "routes::a_test_route_works_from_the_yard_and_an_unknown_one_is_refused",
    )),
    Need("python3-venv", "python3-venv", "python", tests=(
        "complete::one_life_of_a_yard_with_claude",
        "complete::one_life_of_a_yard_with_codex",
    ), how="ensurepip"),
    Need("cc", "gcc", "gcc", tests=("doorway::the_keys_of_the_owner_are_out_of_reach",)),
    Need("cc", "gcc", "gcc", tests=(
        "own_folders::delete_does_not_look_where_an_agent_can_change_what_it_sees",)),
    Need("cc", "gcc", "gcc", tests=("keys::key_add_without_a_project_refuses_before_it_reads_the_key",),
         places=("/usr/bin/cc",), how="file"),
    # Yard helpers skip without /usr/bin/bwrap, and a SKIPPED row is a failure here.
    Need("bwrap", "bubblewrap", "bubblewrap", tests=("*",), places=("/usr/bin/bwrap",), how="file"),
    Need("npm", "npm", "npm", tests=(
        "four_yards::package_hook_installer_cannot_change_locked_files_or_run_after_land",
    ), places=("/usr/local/bin/npm", "/usr/bin/npm"), how="file"),
    # On Ubuntu, check_installed always runs sandyard setup, which starts this file.
    Need("apparmor_parser", "apparmor", "", ("ubuntu",), places=("/usr/sbin/apparmor_parser",), how="file"),
    Need("aa-exec", "apparmor", "", ("ubuntu",), tests=("setup::setup_and_remove",),
         places=("/usr/bin/aa-exec",), how="file"),
)


# What a test started in the place of `sandyard`. With several of them its results say "mixed", and without a
# reliable answer "unknown".
KINDS: dict[str, str] = {
    "archive": "the installed program from the archive",
    "debug_build": "the test build that Cargo made",
    "test_program": "the test program itself, under another name",
    "failing_program": "the program that only fails",
    "other": "another program with a name that begins with sandyard",
}
# These are named in the results, but they are no `sandyard`: the wall helper, and the test program under its own
# name, which is mostly a helper of the test. A test that started only a wall helper says "wall_only".
OTHER_KINDS = ("archive_wall", "debug_wall", "other_wall", "test_program_again")

# Ends with a code that nothing else uses, so its end can be told from every other one.
FAILING_PROGRAM = """#!/bin/sh
# archive.sh packs only programs that name a version of the C library: GLIBC_2.39
echo 'This program is in the place of Sandyard and only fails.' >&2
exit 97
"""


def is_arch_system(os_id: str) -> bool:
    return os_id in ("arch", "omarchy")


def is_debian_system(os_id: str) -> bool:
    return os_id == "debian"


def not_on_system(os_id: str) -> dict[str, str]:
    """The requirements that do not apply to os_id, each with its reason."""
    if is_arch_system(os_id):
        return NOT_ON_ARCH
    if is_debian_system(os_id):
        return NOT_ON_DEBIAN
    return {}


def test_counterparts(os_id: str) -> dict[str, str]:
    """The tests that take the place of the Ubuntu tests in requirements.tsv on os_id."""
    if is_arch_system(os_id):
        return ARCH_TEST_COUNTERPARTS
    if is_debian_system(os_id):
        return DEBIAN_TEST_COUNTERPARTS
    return {}


def door_helper_for_system(os_id: str, installed_wall: Path) -> Path:
    """Return the wall helper path to place in SANDYARD_TEST_DOOR for this system.

    Ubuntu's setup installs the helper in /usr/lib/sandyard. Arch and Debian have no setup,
    so the helper beside the installed program counts.
    """
    if is_arch_system(os_id) or is_debian_system(os_id):
        return installed_wall
    return Path("/usr/lib/sandyard/sandyard-wall")


def resolve_row_for_system(
    req: str, tests_str: str, os_id: str
) -> tuple[str, list[str], str | None]:
    """Return (kind, test_items, note) for one table row on os_id.

    kind is "needs_person", "not_on_system", or "run".
    """
    if tests_str.startswith("needs a person:"):
        return "needs_person", [], tests_str
    not_here = not_on_system(os_id)
    if req in not_here:
        return "not_on_system", [], not_here[req]
    items = [t.strip() for t in tests_str.split(",") if t.strip()]
    counterparts = test_counterparts(os_id)
    items = [counterparts.get(item, item) for item in items]
    return "run", items, None


def format_failure_output(out: str, head: int = 15, tail: int = 25) -> str:
    """Return the first `head` and last `tail` non-empty lines of a failed test's output."""
    lines = [line for line in out.splitlines() if line.strip()]
    if len(lines) <= head + tail:
        return "\n".join(lines)
    omitted = len(lines) - head - tail
    word = "line" if omitted == 1 else "lines"
    return "\n".join([*lines[:head], f"... {omitted} {word} left out ...", *lines[-tail:]])


def format_summary(passed: int, failed: int, not_on_system: int, manual: int) -> str:
    if not_on_system:
        return (
            f"Summary: {passed} passed, {failed} failed, "
            f"{not_on_system} not on this system, {manual} needs a person"
        )
    return f"Summary: {passed} passed, {failed} failed, {manual} needs a person"


def with_test_build(count: int, total: int) -> str:
    """How many tests of a row had a test build in the place of the installed program, or nothing."""
    return f"{count} of {total} with a test build" if count else ""


def detect_system(os_release: Path = Path("/etc/os-release")) -> tuple[str, str, str, str, str]:
    """Return (pretty_name, os_id, os_version_id, kernel, arch) with no host or user names."""
    fields: dict[str, str] = {}
    if os_release.is_file():
        for raw in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip().strip('"').strip("'")
    os_id = fields.get("ID", "unknown")
    version_id = fields.get("VERSION_ID", "")
    pretty = fields.get("PRETTY_NAME") or (f"{os_id} {version_id}".strip() or "unknown")
    uname = os.uname()
    return pretty, os_id, version_id, uname.release, uname.machine


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True,
        capture: bool = False, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, cwd=ROOT, env=env, check=check, text=True, timeout=timeout,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )


def programs_needed_on(rows: list[tuple[str, str, set[str]]], os_id: str,
                       archive: Path | None = None) -> list[Need]:
    items = {item[:-9] if item.endswith("[ignored]") else item
             for req, tests, _tags in rows
             for kind, row_items, _note in [resolve_row_for_system(req, tests, os_id)]
             if kind == "run" for item in row_items if "::" in item}
    crates = {item.split("::", 1)[0] for item in items}
    here = {"arch", "omarchy"} if is_arch_system(os_id) else {os_id}
    needed: list[Need] = []
    for need in NEEDED_PROGRAMS:
        if need.systems and here.isdisjoint(need.systems):
            continue
        if need.name == "git":
            if items:
                needed.append(need)
            elif archive is None:
                needed.append(Need(name="git", debian="git", arch="git"))
            continue
        if not need.tests or (need.tests == ("*",) and items) or any(
                test in items or test in crates for test in need.tests):
            needed.append(need)
    return needed


def _executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def program_is_there(program: Need) -> bool:
    if program.how == "ensurepip":
        try:
            return subprocess.run(["/usr/bin/python3", "-c", "import ensurepip"], check=False,
                                  capture_output=True, timeout=10).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
    if program.how == "file":
        return any(_executable(Path(place)) for place in program.places)
    return bool(shutil.which(program.name))


def format_missing_programs(missing: list[Need], os_id: str) -> str:
    lines = ["These programs are missing:"]
    seen: set[str] = set()
    for need in missing:
        if need.name in seen:
            continue
        seen.add(need.name)
        package = (f"Arch: {need.arch}" if need.arch else "Arch: the name was not checked") if is_arch_system(os_id) \
            else f"Debian/Ubuntu: {need.debian}"
        lines.append(f"  {need.name} ({package})")
    return "\n".join(lines)


def missing_needed_programs(rows: list[tuple[str, str, set[str]]], os_id: str,
                            archive: Path | None = None) -> list[Need]:
    return [program for program in programs_needed_on(rows, os_id, archive) if not program_is_there(program)]


def load_table(path: Path) -> list[tuple[str, str, set[str]]]:
    rows: list[tuple[str, str, set[str]]] = []
    with path.open(encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f if line.strip() and not line.startswith("#")]
    for line in lines[1:]:
        parts = line.split("\t")
        req = parts[0].strip()
        tests = parts[1].strip() if len(parts) > 1 else ""
        tags = {t.strip() for t in (parts[2].split(",") if len(parts) > 2 else []) if t.strip()}
        rows.append((req, tests, tags))
    return rows


def build_tests() -> tuple[dict[str, Path], Path]:
    proc = run(
        ["cargo", "test", "--all-targets", "--no-run", "--message-format=json"],
        capture=True,
    )
    bins: dict[str, Path] = {}
    debug_dir: Path | None = None
    for line in proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        exe = msg.get("executable")
        if not exe:
            continue
        p = Path(exe)
        target = msg.get("target", {})
        if "test" in target.get("kind", []):
            bins[target["name"]] = p
        if "lib" in target.get("kind", []) and msg.get("profile", {}).get("test", False):
            bins["lib"] = p
        if ("bin" in target.get("kind", []) and target.get("name") == "sandyard"
                and not msg.get("profile", {}).get("test", False)):
            debug_dir = p.parent
    if debug_dir is None:
        debug_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
    return bins, debug_dir


def list_tests(exe: Path, ignored: bool) -> set[str]:
    cmd = [str(exe), "--list"]
    if ignored:
        cmd.append("--ignored")
    proc = run(cmd, capture=True)
    names: set[str] = set()
    for line in proc.stdout.splitlines():
        if line.endswith(": test"):
            names.add(line[:-6])
    return names


def parse_test(item: str) -> tuple[str, str, bool]:
    ign = item.endswith("[ignored]")
    clean = item[:-9] if ign else item
    crate, name = clean.split("::", 1)
    return crate, name, ign


def case_count(tags: set[str]) -> int | None:
    """The number in the tag `cases:N`, which says how many tests a row must have."""
    for tag in tags:
        if tag.startswith("cases:"):
            return int(tag.removeprefix("cases:"))
    return None


def table_errors(rows: list[tuple[str, str, set[str]]]) -> list[str]:
    """Finds a test that is named twice in a row, and a row without as many tests as it says."""
    errors: list[str] = []
    for req, tests_str, tags in rows:
        if tests_str.startswith("needs a person:"):
            continue
        items = [t.strip() for t in tests_str.split(",") if t.strip()]
        for item in sorted({i for i in items if items.count(i) > 1}):
            errors.append(f"test '{item}' is named twice for: {req}")
        expected = case_count(tags)
        if expected is not None and expected != len(items):
            errors.append(f"the row says {expected} cases and names {len(items)} tests: {req}")
    return errors


def check_list(rows: list[tuple[str, str, set[str]]], bins: dict[str, Path]) -> int:
    cache: dict[tuple[str, bool], set[str]] = {}
    errors = table_errors(rows)

    def check_item(item: str, context: str) -> None:
        if "::" not in item:
            errors.append(f"bad test spec '{item}' for: {context}")
            return
        crate, name, ign = parse_test(item)
        if crate not in bins:
            errors.append(f"missing test binary '{crate}' for: {context}")
            return
        key = (crate, ign)
        if key not in cache:
            cache[key] = list_tests(bins[crate], ign)
        if name not in cache[key]:
            errors.append(f"missing test '{item}' (ignored={ign}) for: {context}")

    req_by_text: dict[str, str] = {}
    all_items: set[str] = set()
    for req, tests_str, _tags in rows:
        req_by_text[req] = tests_str
        if tests_str.startswith("needs a person:"):
            continue
        if not tests_str:
            errors.append(f"no test named for: {req}")
            continue
        for item in [t.strip() for t in tests_str.split(",") if t.strip()]:
            all_items.add(item)
            check_item(item, req)

    for name, table in (("NOT_ON_ARCH", NOT_ON_ARCH), ("NOT_ON_DEBIAN", NOT_ON_DEBIAN)):
        for req, reason in table.items():
            if req not in req_by_text:
                errors.append(f"{name} names unknown requirement: {req}")
            elif req_by_text[req].startswith("needs a person:"):
                errors.append(f"{name} must not name a person requirement: {req}")
            if not reason.strip():
                errors.append(f"{name} has empty reason for: {req}")

    for name, counterparts, system in (
        ("ARCH_TEST_COUNTERPARTS", ARCH_TEST_COUNTERPARTS, "Arch"),
        ("DEBIAN_TEST_COUNTERPARTS", DEBIAN_TEST_COUNTERPARTS, "Debian"),
    ):
        for ubuntu_item, other_item in counterparts.items():
            if ubuntu_item not in all_items:
                errors.append(f"{name} names unused test: {ubuntu_item}")
            check_item(other_item, f"{system} counterpart for {ubuntu_item}")

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"All named tests exist ({len(rows)} requirements checked).")
    return 0


def find_nono() -> Path:
    for cand in [
        ROOT / "target" / "nono" / "nono",
        Path("/usr/lib/sandyard/nono"),
        Path("/usr/bin/nono"),
    ]:
        if cand.is_file():
            return cand
    found = shutil.which("nono")
    if found:
        return Path(found)
    raise RuntimeError("nono 0.83.0 binary not found")


def find_pixi() -> Path:
    for cand in [
        ROOT / "target" / "pixi" / "pixi",
        Path("/usr/lib/sandyard/pixi"),
        Path("/usr/bin/pixi"),
    ]:
        if cand.is_file():
            return cand
    found = shutil.which("pixi")
    if found:
        return Path(found)
    raise RuntimeError("pixi 0.87.0 binary not found")


def build_archive() -> Path:
    archive_dir = ROOT / "target" / "release-archive"
    if archive_dir.exists():
        shutil.rmtree(archive_dir)
    proc = run(["sh", "packaging/archive.sh", str(archive_dir)], capture=True)
    return Path(proc.stdout.strip().splitlines()[-1])


def archive_sums(archive: Path) -> dict[str, str]:
    """The SHA-256 of the archive and of the two programs in it, read before anything is installed."""
    sums = {"archive": sha256(archive)}
    with tarfile.open(archive, "r:gz") as packed:
        for name in ("sandyard", "sandyard-wall"):
            program = packed.extractfile(name)
            if program is None:
                raise RuntimeError(f"{name} in the archive is not a file")
            sums[name] = hashlib.sha256(program.read()).hexdigest()
    return sums


def install_from_archive(archive: Path) -> tuple[Path, Path, Path, Path]:
    run(["sh", "packaging/install.sh", str(archive)])
    current = Path.home() / ".local" / "lib" / "sandyard" / "current"
    sandyard = current / "sandyard"
    wall = current / "sandyard-wall"
    nono_dst = current / "nono"
    pixi_dst = current / "pixi"
    if not nono_dst.exists():
        shutil.copy2(find_nono(), nono_dst)
        nono_dst.chmod(0o755)
    if not pixi_dst.exists():
        shutil.copy2(find_pixi(), pixi_dst)
        pixi_dst.chmod(0o755)
    return sandyard, wall, nono_dst, pixi_dst


def read_sandyard_version(sandyard: Path) -> tuple[str, str]:
    """Return (version, commit) from `sandyard --version`, or ('', '') if unavailable."""
    try:
        proc = subprocess.run(
            [str(sandyard), "--version"],
            env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())},
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "", ""
    if proc.returncode != 0:
        return "", ""
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        return "", ""
    match = VERSION_LINE_RE.fullmatch(lines[0])
    if not match:
        return "", ""
    return match.group(1), match.group(2)


def place_and_verify(src_s: Path, src_w: Path, debug_dir: Path) -> tuple[str, str]:
    dst_s = debug_dir / "sandyard"
    dst_w = debug_dir / "sandyard-wall"
    shutil.copy2(src_s, dst_s)
    shutil.copy2(src_w, dst_w)
    return sha256(src_s), sha256(src_w)


def verify_checksums(debug_dir: Path, sum_s: str, sum_w: str) -> str | None:
    if sha256(debug_dir / "sandyard") != sum_s:
        return "sandyard binary at CARGO_BIN_EXE_sandyard changed"
    if sha256(debug_dir / "sandyard-wall") != sum_w:
        return "sandyard-wall binary at CARGO_BIN_EXE_sandyard-wall changed"
    return None


@contextmanager
def in_its_place(program: Path, debug_dir: Path, originals: Path) -> Iterator[None]:
    """Puts `program` where the tests expect `sandyard`, and the installed one back at the end."""
    installed = debug_dir / "sandyard"
    saved = originals / "installed"
    installed.rename(saved)
    try:
        installed.hardlink_to(program)
        yield
    finally:
        saved.replace(installed)


def places_of_programs(debug_dir: Path) -> list[Path]:
    """Where tests start programs. The watcher must see each file system of these; /tmp is often one of its own."""
    temporary = {Path(tempfile.gettempdir()), Path("/tmp"), Path("/var/tmp")}
    return [debug_dir, Path.home(), Path("/usr/lib"), *sorted(path for path in temporary if path.is_dir())]


class Starts:
    """Asks starts.py which programs a test started. Without a reliable answer it says None."""

    def __init__(self, folders: list[Path], command: list[str] | None = None) -> None:
        command = command or ["sudo", "--", "/usr/bin/python3", "-I", str(WATCHER)]
        self.error: str | None = None
        self.watcher = subprocess.Popen([*command, *map(str, folders)], cwd=ROOT, text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        said = self.answer()
        if isinstance(said, dict) and "error" in said:
            self.error = said["error"]

    def answer(self) -> object:
        assert self.watcher.stdout is not None
        ready, _, _ = select.select([self.watcher.stdout], [], [], 60)
        line = self.watcher.stdout.readline() if ready else ""
        if not line:
            # A late answer would belong to another test, so nothing is asked any more.
            self.error = "the watcher of started programs does not answer"
            return None
        return json.loads(line)

    def order(self, order: dict[str, object]) -> object:
        if self.error:
            return None
        assert self.watcher.stdin is not None
        try:
            print(json.dumps(order), file=self.watcher.stdin, flush=True)
        except OSError as e:
            self.error = f"the watcher of started programs has ended: {e}"
            return None
        return self.answer()

    def begin(self, sizes: list[int]) -> None:
        """Looks for programs of these sizes from now on, and for each one that has the name of Sandyard."""
        self.order({"begin": sizes})

    def end(self) -> list[dict[str, object]] | None:
        found = self.order({"end": True})
        if isinstance(found, dict):
            print(f"    Not known which programs were started: {found.get('error')}", flush=True)
        return found if isinstance(found, list) else None

    def sees(self, program: Path, digest: str) -> bool:
        """The control: a start of this program must be seen."""
        self.begin([program.stat().st_size])
        run([str(program), "--version"], capture=True)
        return any(start["sha256"] == digest for start in self.end() or [])

    def close(self) -> None:
        assert self.watcher.stdin is not None and self.watcher.stdout is not None
        try:
            self.watcher.stdin.close()
        except OSError:
            pass
        self.watcher.wait(timeout=60)
        self.watcher.stdout.close()


def name_programs(found: list[dict[str, object]] | None, known: dict[str, str], exe_name: str,
                  exe_sum: str) -> list[dict[str, object]] | None:
    """Says for each started program what it is. `known` has the kind of each SHA-256.

    The runner itself starts the test program once. When that start was not seen, the watcher was blind, and the
    answer is None.
    """
    own_start = False
    programs: list[dict[str, object]] = []
    for start in found or []:
        name, digest, starts = str(start["name"]), str(start["sha256"]), int(str(start["starts"]))
        if digest == exe_sum:
            kind = "test_program"
            if name == exe_name:
                own_start = True
                kind = "test_program_again"
                starts -= 1
        elif digest in known:
            kind = known[digest]
        elif name.startswith("sandyard-wall"):
            kind = "other_wall"
        elif name.startswith("sandyard"):
            kind = "other"
        else:
            continue
        if starts:
            programs.append({"kind": kind, "name": name, "sha256": digest, "starts": starts})
    return programs if own_start else None


def what_started(programs: list[dict[str, object]] | None) -> str:
    """One word for the results: a word of KINDS, or mixed, wall_only, none or unknown."""
    if programs is None:
        return "unknown"
    kinds = {str(p["kind"]) for p in programs}
    sandyards = kinds & KINDS.keys()
    if len(sandyards) > 1:
        return "mixed"
    if sandyards:
        return sandyards.pop()
    return "wall_only" if any(kind.endswith("_wall") for kind in kinds) else "none"


def count_started(entries: list[dict[str, object]]) -> dict[str, int]:
    """How many tests started what. A test that ran in two settings counts once."""
    by_test: dict[str, set[str]] = {}
    for entry in entries:
        by_test.setdefault(str(entry["test"]), set()).add(str(entry["started"]))
    counts: dict[str, int] = {}
    for words in by_test.values():
        word = "unknown" if "unknown" in words else words.pop() if len(words) == 1 else "mixed"
        counts[word] = counts.get(word, 0) + 1
    return dict(sorted(counts.items()))


def needed_sandyard(first: dict[str, object], again: dict[str, object] | None) -> tuple[bool | None, str]:
    """Whether a test needs Sandyard, from its run with it and the one with the program that only fails.

    None says that the two runs give no answer.
    """
    if first["result"] != "passed" or again is None:
        return None, "it did not pass with Sandyard either"
    programs = again["programs"]
    if not isinstance(programs, list):
        return None, "nobody saw which programs it started"
    kinds = {p["kind"] for p in programs}
    if kinds & {"archive", "debug_build"}:
        return None, "it found a Sandyard in another place"
    started = "failing_program" in kinds
    if again["result"] == "passed":
        return False, ("it passed although the program in this place only failed" if started
                       else "it passed and never started the program in this place")
    if again["result"] != "failed":
        return None, f"the second run gave no answer: {again['detail']}"
    if not started:
        return None, "it failed, but never started the program in this place"
    return True, "it failed with the program that only fails"


def rows_to_repeat(rows: list[tuple[str, str, set[str]]], names: list[str],
                   ) -> tuple[list[tuple[str, str, set[str]]], list[str]]:
    """One row for each named test in each of its settings, and the names that the table does not have.

    `all` names every test.
    """
    wanted = {name.strip() for text in names for name in text.split(",") if name.strip()}
    found: dict[tuple[str, frozenset[str]], str] = {}
    for req, tests_str, tags in rows:
        if tests_str.startswith("needs a person:"):
            continue
        setting = frozenset(tag for tag in tags if not tag.startswith("cases:"))
        for item in [t.strip() for t in tests_str.split(",") if t.strip()]:
            if item in wanted or "all" in wanted:
                found.setdefault((item, setting), req)
    missing = sorted(wanted - {"all"} - {item for item, _ in found})
    return [(req, item, set(setting)) for (item, setting), req in found.items()], missing


def uses_debug_build(item: str) -> bool:
    """Whether a test gets Cargo's test build in the place of the installed program."""
    # These need no local server, so they run with the program of the archive.
    if item in {"keyroute::the_program_refuses_a_key_without_a_project_and_can_skip_it_once",
                "keyroute::a_key_without_a_project_never_replaces_the_sign_in_silently",
                "keyroute::a_skipped_key_is_neither_in_the_message_nor_in_the_yard"}:
        return False
    # Routed::start spawns internal-route even for isolated echo tests.
    # Only a test build understands RouteKind::Text.
    return (parse_test(item)[0] in {"keyroute", "push_guard", "push_pr"}
            or item in {"omp::real_omp[ignored]",
                        "claude::claude_code_uses_key_route_and_never_sends_sign_in_token[ignored]",
                        "codex::codex_uses_key_route_and_never_sends_sign_in_token[ignored]",
                        "grok::grok_with_a_key_or_a_sign_in[ignored]",
                        "routes::behind_nono_a_route_answers_and_plain_http_stays_refused[ignored]",
                        "routes::a_test_route_works_from_the_yard_and_an_unknown_one_is_refused",
                        "routes::a_route_of_the_run_is_handed_over_and_every_other_plain_request_is_refused",
                        "routes::a_route_fails_closed_and_a_bound_server_is_never_reached_directly",
                        # Planned stops, failing probes and the fake GitHub file exist only in a test build.
                        "run::a_failed_probe_refuses_the_start_while_the_others_run",
                        "run::a_probe_that_hangs_ends_at_its_own_time_limit",
                        "run::ctrl_c_during_the_probes_leaves_nothing_behind",
                        "prove::a_broken_control_or_a_missing_wall_is_never_held",
                        "prove::a_yard_that_still_works_is_ended",
                        "prove::an_open_server_is_never_called_closed",
                        "push_github::interrupted_push_on_never_revives_stale_yards",
                        "control::denied_key_server_exempts_preset_start_and_key_rm_and_push_off_stop_remaining_routes",
                        "run_preview::live_preset_and_raw_command_match_their_starts",
                        # Only a test build sends the key routes to a false server of the test.
                        "four_yards::ten_yards_together_isolated_and_clean",
                        "four_yards::a_planted_hole_in_one_of_ten_yards_is_found",
                        # Only a test build can switch the watch over the memory off, or stop it at a step.
                        "budget::when_the_shared_memory_runs_out_one_yard_ends_and_the_others_go_on",
                        "shortage::without_the_watch_the_kernel_ends_a_yard_at_the_limit",
                        "shortage::a_supervisor_that_stops_or_dies_at_any_step_costs_no_other_yard",
                        "shortage::files_of_yards_that_have_ended_end_nobody",
                        "memory_reasons::the_yard_that_waits_for_memory_ends_before_the_guard_and_no_other_one",
                        "memory_reasons::shared_limit_and_two_ends_in_the_same_tenth_of_a_second",
                        # Short work and simulated failures need the test build. The full run uses the archive.
                        "prove_ten::a_user_sees_ten_yards_and_the_greedy_one_stopped_for_the_others",
                        "prove_ten::without_a_yes_nothing_starts",
                        "prove_ten::a_yard_of_the_user_goes_first",
                        "prove_ten::memory_that_is_held_outside_comes_first",
                        "prove_ten::a_yard_ended_by_hand_and_a_late_mark_are_in_the_summary",
                        "prove_ten::a_standstill_of_the_greedy_yard_is_named",
                        "prove_ten::after_trouble_no_other_yard_starts",
                        "prove_ten::without_the_watch_nothing_is_called_stopped",
                        "prove_ten::a_stop_in_the_middle_leaves_nothing",
                        # Only a test build can switch the offline queue off or shorten its wait cap for tests.
                        "offline_queue::without_the_line_more_than_two_offline_services_run_at_once",
                        "offline_queue::stopped_holders_time_out_and_prune_warns_only_once",
                        "upgrade::a_stopped_upgrade_is_finished_by_the_next_command"})


def start_outside_net() -> None:
    script = r"""
set -euo pipefail
sudo cp /etc/hosts target/release-hosts.before
sudo ip netns add outside
sudo ip link add v0 type veth peer name v1 netns outside
sudo ip addr add 10.77.0.1/24 dev v0
sudo ip addr add fd77::1/64 dev v0 nodad
sudo ip link set v0 up
in="sudo ip netns exec outside"
$in ip link set lo up
$in ip addr add 10.77.0.2/24 dev v1
$in ip addr add fd77::2/64 dev v1 nodad
$in ip link set v1 up
$in ip addr add 51.15.20.30/32 dev lo
$in ip addr add 2a01:e0a:1:2::30/128 dev lo nodad
sudo ip route add 51.15.20.30 via 10.77.0.2
sudo ip -6 route add 2a01:e0a:1:2::30 via fd77::2
echo '51.15.20.30 shop.example api.anthropic.com platform.claude.com api.openai.com auth.openai.com chatgpt.com api.x.ai auth.x.ai accounts.x.ai cli-chat-proxy.grok.com github.com ssh.github.com' | sudo tee -a /etc/hosts >/dev/null
printf '127.0.0.1 host.example\n10.77.0.2 lan.example\n169.254.169.254 metadata.example\n' | sudo tee -a /etc/hosts >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=shop.example -days 1 \
  -keyout target/release-key.pem -out target/release-cert.pem 2>/dev/null
cat > target/release-server.py <<'END'
import hashlib, io, socket, ssl, threading, time, zipfile, zlib
wheel = io.BytesIO()
with zipfile.ZipFile(wheel, "w") as z:
    for name, text in [
        ("tiny.py", "WORD = 'the package'\n"),
        ("tiny-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: tiny\nVersion: 1.0\n"),
        ("tiny-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
        ("tiny-1.0.dist-info/RECORD", "tiny.py,,\ntiny-1.0.dist-info/RECORD,,\n"),
    ]:
        z.writestr(zipfile.ZipInfo(name), text)
# A Git repository with one commit, as the plain files that `git fetch` asks for.
shop = {}
def git_object(kind, content):
    whole = b"%s %d\0" % (kind, len(content)) + content
    name = hashlib.sha1(whole).hexdigest()
    shop[f"/shop.git/objects/{name[:2]}/{name[2:]}"] = zlib.compress(whole)
    return name
word = git_object(b"blob", b"from the repository\n")
tree = git_object(b"tree", b"100644 WORD\0" + bytes.fromhex(word))
who = "shop <shop@shop.example> 0 +0000"
one = git_object(b"commit", f"tree {tree}\nauthor {who}\ncommitter {who}\n\nOne\n".encode())
shop["/shop.git/info/refs"] = f"{one}\trefs/heads/main\n".encode()
shop["/shop.git/HEAD"] = b"ref: refs/heads/main\n"
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("target/release-cert.pem", "target/release-key.pem")
def close_tls(s):
    try:
        s.unwrap()
    except OSError:
        pass
    s.close()
def answer(c, port):
    try:
        s = tls.wrap_socket(c, server_side=True) if port == 443 else c
        try:
            asked = s.recv(4096)
            if port == 22:
                s.sendall(b"HTTP/1.0 200 ok\r\n\r\n")
                s.close()
                return
            s.sendall(b"HTTP/1.0 200 ok\r\n\r\n")
            if b"GET /tiny-" in asked:
                s.sendall(wheel.getvalue())
            elif b"GET /shop.git/" in asked:
                s.sendall(shop.get(asked.split()[1].split(b"?")[0].decode(), b""))
            elif b"GET /slow " in asked:
                for _ in range(150):
                    s.sendall(b"part\n")
                    time.sleep(0.1)
                s.sendall(b"all\n")
            else:
                s.sendall(b"the page of shop.example\n")
            if port == 443:
                close_tls(s)
            else:
                s.close()
        except OSError:
            s.close()
    except OSError:
        pass
def serve(s, port):
    while True:
        threading.Thread(target=answer, args=(s.accept()[0], port), daemon=True).start()
# All are open before one answers, and without one of them this program ends.
servers = [(socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True), port)
           for port in (80, 8080, 22, 443)]
for server in servers:
    threading.Thread(target=serve, args=server, daemon=True).start()
while True:
    time.sleep(3600)
END
$in python3 -I target/release-server.py > target/release-server.log 2>&1 </dev/null &
timeout 20 bash -c "until curl -skf https://shop.example/page >/dev/null; do sleep 0.2; done"
"""
    run(["bash", "-c", script])


def stop_outside_net() -> None:
    script = r"""
sudo ip netns pids outside 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
sudo ip link del v0 2>/dev/null || true
sudo ip netns del outside 2>/dev/null || true
if [ -f target/release-hosts.before ]; then
  sudo cp target/release-hosts.before /etc/hosts
  rm -f target/release-hosts.before
fi
"""
    run(["bash", "-c", script], check=False)


def has_active_user_session(uid: int) -> bool:
    """Return True if uid has at least one active loginctl session of Class=user."""
    return user_login.has_active_user_session(uid)


def has_active_graphical_session(uid: int) -> bool:
    """Return True if uid has an active Class=user graphical (wayland/x11) session."""
    return user_login.has_active_graphical_session(uid)


def should_expect_desktop(args: argparse.Namespace) -> bool:
    """Return True when the memory-survival check must require an active desktop session."""
    if getattr(args, "expect_desktop", False):
        return True
    env_val = os.environ.get("SANDYARD_TEST_EXPECT_DESKTOP", "")
    if env_val == "1" or env_val.lower() == "true":
        return True
    return has_active_graphical_session(os.getuid())


def start_user_session() -> dict[str, object] | None:
    """Ensure the current user has an active Class=user login session and user bus.

    Reuses an existing active Class=user session (for example a desktop login); otherwise opens
    an ephemeral private local SSH login via tests/release/user_login.py without modifying ~/.ssh
    or /etc/shadow.
    """
    return user_login.start_session(detached=False)


def stop_user_session(handle: dict[str, object] | None) -> None:
    user_login.stop_session(handle)


def _install_signal_handlers() -> None:
    def _on_signal(signum: int, _frame: object) -> None:
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, _on_signal)


def tags_of(item: str, tags: set[str]) -> set[str]:
    """The tags of one test in a row with these tags.

    A test that starts nono with a small mount plan of its own needs the rule for nono, and the
    others in its row need the installed helper."""
    if item.startswith("live::in_an_ordinary_yard_"):
        return {"nono_rule"}
    if {"nono_rule", "door"} <= tags:
        own_plan = item.startswith(("nono::", "filter_http::", "live::in_a_live_yard_nono_"))
        return tags - {"door" if own_plan else "nono_rule"}
    return tags


def run_one_test(exe: Path, name: str, ign: bool, tags: set[str], debug_dir: Path,
                 sum_s: str, sum_w: str,
                 door_helper: Path = Path("/usr/lib/sandyard/sandyard-wall"),
                 expect_desktop: bool = False,
                 login_marker_log: str | None = None) -> tuple[bool, str, bool]:
    """Whether the test passed, why not, and whether it put its own program in the place of `sandyard`."""
    err = verify_checksums(debug_dir, sum_s, sum_w)
    if err:
        return False, err, False
    env = os.environ.copy()
    env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
    if expect_desktop:
        env["SANDYARD_TEST_EXPECT_DESKTOP"] = "1"
    else:
        env.pop("SANDYARD_TEST_EXPECT_DESKTOP", None)
    if login_marker_log:
        env["SANDYARD_TEST_LOGIN_MARKER_LOG"] = login_marker_log
    else:
        env.pop("SANDYARD_TEST_LOGIN_MARKER_LOG", None)
    # Tests that use up a limit run only with this word. main() has already made sure that this computer may be
    # changed, so with --this-computer-may-be-changed they must run as well.
    env["GITHUB_ACTIONS"] = "true"
    # Only here may two ends miss the same tenth of a second, and the results then say it.
    env["SANDYARD_TEST_SAME_TENTH_MAY_MISS"] = "1"
    if "nono_rule" in tags or (exe.name.startswith("omp-") and name == "locks"):
        # As in ci.yml, these fixtures run Bubblewrap directly. Their small
        # mount plans are not the full plans accepted by the installed helper.
        env.pop("SANDYARD_TEST_DOOR", None)
    elif "door" in tags:
        env["SANDYARD_TEST_DOOR"] = str(door_helper)
    if "outside" in tags:
        env["SANDYARD_TEST_OUTSIDE"] = "1"
    if "handover" in tags:
        env["SANDYARD_HANDOVER_TRIAL"] = "1"
    if "check_normal" in tags:
        env["SANDYARD_CHECK_TRIAL"] = "normal"
    if "before_setup" in tags:
        env["SANDYARD_DISPOSABLE_SETUP"] = "1"
    if "install" in tags:
        env["SANDYARD_DISPOSABLE_INSTALL"] = "1"
    if exe.name.startswith("claude-"):
        env["SANDYARD_TEST_CLAUDE"] = str(ROOT / "target/claude-code/package/claude")
    if exe.name.startswith("codex-"):
        env["SANDYARD_TEST_CODEX"] = str(ROOT / "target/codex/package/vendor/x86_64-unknown-linux-musl/bin/codex")
    if exe.name.startswith("grok-"):
        env["SANDYARD_TEST_GROK"] = str(ROOT / "target/grok/bin/grok")
    if exe.name.startswith("omp-"):
        env["SANDYARD_TEST_OMP"] = str(ROOT / "target/omp/bin/omp")
    tiocsti_before = None
    if "tiocsti" in tags:
        tiocsti_before = run(["sysctl", "-n", "dev.tty.legacy_tiocsti"], capture=True).stdout.strip()
        run(["sudo", "sysctl", "-q", "-w", "dev.tty.legacy_tiocsti=1"])
    try:
        cmd = [str(exe), "--exact", name, "--nocapture"]
        if ign:
            cmd.append("--ignored")
        # The full ten-yard trial allows 600 seconds internally, plus cleanup.
        timeout = 660 if exe.name.startswith("prove_ten-") and name == "as_long_as_for_a_user" else 300
        # Ten yards with 20 rounds in a machine with 8 processors: 443 s on Debian 13 and 465 s on
        # Ubuntu 24.04, both passed. The other test of ten yards took 134 s and 146 s.
        if exe.name.startswith("four_yards-") and name == "ten_yards_together_isolated_and_clean":
            timeout = 900
        proc = run(cmd, env=env, check=False, capture=True, timeout=timeout)
    except subprocess.TimeoutExpired as late:
        # Python gives these bytes without decoding them.
        out = late.output or b""
        out = out.decode(errors="replace") if isinstance(out, bytes) else out
        return False, f"timeout ({timeout}s)", bool(TEST_BUILD_RE.search(out))
    finally:
        if tiocsti_before is not None:
            run(["sudo", "sysctl", "-q", "-w", f"dev.tty.legacy_tiocsti={tiocsti_before}"], check=False)
    out = proc.stdout or ""
    test_build = bool(TEST_BUILD_RE.search(out))
    err = verify_checksums(debug_dir, sum_s, sum_w)
    if err:
        return False, err, test_build
    ok, msg = judge_test_output(proc.returncode, out)
    if ok and (missed := NOT_SHOWN_RE.search(out)):
        msg = NOT_SHOWN + missed[1]
    if not ok:
        excerpt = format_failure_output(out)
        if excerpt:
            print(f"    --- {name} output ---\n{excerpt}\n    ---", flush=True)
    return ok, msg, test_build


def run_items(items: list[str], tags: set[str], check: Callable[[str, set[str]], tuple[bool, str]],
              ) -> tuple[bool, str, str]:
    """Runs the tests of a row: whether all passed, the first failure, and the detail for the results.

    All tests of a row run, so that one red test does not hide the next. The row is red with one of them,
    and the detail says the first failure and how many more there are. With the tag `cases:N` each test
    is one case of the same promise, and the detail says how many held, and why each of the others did not.
    """
    expected = case_count(tags)
    failed: list[tuple[str, str]] = []
    passed = 0
    for item in items:
        ok, msg = check(item, tags)
        if ok:
            passed += 1
            continue
        failed.append((item, msg))
    msg = failed[0][1] if failed else "passed"
    if expected is None:
        more = f", and {len(failed) - 1} more" if len(failed) > 1 else ""
        return not failed, msg, msg + more
    detail = f"kept safe: {passed} of {expected}"
    if failed:
        detail += " (" + "; ".join(f"{item}: {why}" for item, why in failed) + ")"
    return passed == expected and not failed, msg, detail


def result_word(ok: bool, msg: str) -> str:
    return "passed" if ok else ("skipped" if msg == "SKIPPED" else "failed")


def judge_test_output(returncode: int, out: str) -> tuple[bool, str]:
    """Decide whether one test run passed. A skip is the exact word SKIPPED."""
    if returncode != 0:
        return False, f"exit {returncode}"
    if SKIPPED_RE.search(out):
        return False, "SKIPPED"
    if not PASSED_RE.search(out):
        return False, "did not run (no 1 passed)"
    return True, "passed"


def main() -> int:
    _install_signal_handlers()
    ap = argparse.ArgumentParser(description="Check every requirement against installed Sandyard.")
    ap.add_argument("--list", action="store_true", help="Check that every named test exists and exit.")
    ap.add_argument("--table", type=Path, default=TABLE, help="Path to requirements table.")
    ap.add_argument("--archive", type=Path, default=None,
                    help="Install and test an existing archive instead of building one.")
    ap.add_argument("--out", type=Path, default=None,
                    help=f"Path to write machine-readable JSON results (default: target/{DEFAULT_RESULTS.name}, "
                         f"and target/{REPEATED_RESULTS.name} with --repeat-without-sandyard).")
    ap.add_argument("--repeat-without-sandyard", action="append", metavar="TEST",
                    help="Run only this test of the table, and then once more with a program that only fails in the "
                         "place of Sandyard. A test that still passes did not need Sandyard. Can be given several "
                         "times, and `all` names every test. The results are no results of a release.")
    ap.add_argument("--expect-desktop", action="store_true",
                    help="Require an active desktop session (wayland/x11, graphical-session.target, GNOME Shell).")
    ap.add_argument(
        "--this-computer-may-be-changed",
        action="store_true",
        help=(
            "Allow running on a disposable machine (runs sandyard setup, starts a temporary "
            "local SSH login when headless, creates a temporary test network namespace and "
            "/etc/hosts entry, and temporarily toggles dev.tty.legacy_tiocsti)."
        ),
    )
    args = ap.parse_args()
    if args.out is None:
        args.out = DEFAULT_RESULTS if args.repeat_without_sandyard is None else REPEATED_RESULTS

    rows = load_table(args.table)
    os_id = detect_system()[1]
    if not args.list:
        missing = missing_needed_programs(rows, os_id, args.archive)
        if missing:
            print(format_missing_programs(missing, os_id), file=sys.stderr)
            return 2

    bins, debug_dir = build_tests()
    if args.list:
        return check_list(rows, bins)

    if os.environ.get("GITHUB_ACTIONS") != "true" and not args.this_computer_may_be_changed:
        print("Refusing to run on this computer: set GITHUB_ACTIONS=true or pass --this-computer-may-be-changed.",
              file=sys.stderr)
        return 2

    if check_list(rows, bins) != 0:
        return 1
    if args.repeat_without_sandyard is not None:
        rows, missing = rows_to_repeat(rows, args.repeat_without_sandyard)
        if missing or not rows:
            print(f"The table has no such test: {', '.join(missing) or 'none was named'}", file=sys.stderr)
            return 2

    args.out.unlink(missing_ok=True)
    (ROOT / "target" / "tmp").mkdir(parents=True, exist_ok=True)
    archive = build_archive() if args.archive is None else args.archive.resolve()
    # Read before the installation, so that a mistake there cannot change what counts as the archive.
    sums = archive_sums(archive)
    programs = install_from_archive(archive)
    for name, installed in zip(("sandyard", "sandyard-wall"), programs):
        if sha256(installed) != sums[name]:
            print(f"The installed {name} is not the one of the archive.", file=sys.stderr)
            return 1
    starts = Starts(places_of_programs(debug_dir))
    try:
        if not starts.sees(programs[0], sums["sandyard"]):
            print(f"Cannot see which programs are started: {starts.error or 'the control was not seen'}",
                  file=sys.stderr)
            return 1
        # Keep Cargo's binaries intact (they can be hard links into deps). Only the
        # local API fixtures and echo routes need the debug-only server overrides.
        with tempfile.TemporaryDirectory(dir=debug_dir) as saved:
            originals = Path(saved)
            try:
                for name in ("sandyard", "sandyard-wall"):
                    (debug_dir / name).rename(originals / name)
                return check_installed(args, rows, bins, debug_dir, originals, programs, sums["archive"], starts)
            finally:
                for name in ("sandyard", "sandyard-wall"):
                    original = originals / name
                    if original.exists():
                        original.replace(debug_dir / name)
    finally:
        starts.close()


def check_installed(args: argparse.Namespace, rows: list[tuple[str, str, set[str]]],
                    bins: dict[str, Path], debug_dir: Path, originals: Path,
                    programs: tuple[Path, Path, Path, Path], archive_sum: str, starts: Starts) -> int:
    sandyard, wall, nono, pixi = programs
    pretty, os_id, os_version_id, kernel, arch = detect_system()
    # Ubuntu's setup installs the rule and the helper. On Arch and Debian it does nothing, the
    # helper beside the installed program counts, and the empty-home install test needs the
    # user's systemd session before it runs.
    on_ubuntu = not is_arch_system(os_id) and not is_debian_system(os_id)
    door_helper = door_helper_for_system(os_id, wall)
    sum_s, sum_w = place_and_verify(sandyard, wall, debug_dir)
    sandyard_version, sandyard_commit = read_sandyard_version(sandyard)
    if not sandyard_version or not sandyard_commit:
        print(
            f"ERROR: could not read version and commit from {sandyard} --version "
            f"(got version={sandyard_version!r}, commit={sandyard_commit!r}).",
            file=sys.stderr,
        )
        return 2
    shutil.copy2(nono, debug_dir / "nono")
    shutil.copy2(pixi, debug_dir / "pixi")

    # Tests of nono alone, preset mounts and staged failures use their own
    # harnesses. Owner::with_patience also runs the test executable so it can
    # set a launcher timeout that the installed program does not expose.
    expect_desktop = should_expect_desktop(args)
    desktop_status = "desktop checked" if expect_desktop else "desktop not checked"
    print(f"Desktop check: {desktop_status}", flush=True)
    active_login_marker_log: str | None = None

    checked: dict[tuple[str, frozenset[str]], dict[str, object]] = {}
    failing = originals / "failing"
    failing.write_text(FAILING_PROGRAM, encoding="utf-8")
    failing.chmod(0o755)
    in_place = {"installed": sum_s, "debug_build": sha256(originals / "sandyard"), "failing": sha256(failing)}
    known = {
        sum_s: "archive", in_place["debug_build"]: "debug_build", in_place["failing"]: "failing_program",
        sum_w: "archive_wall", sha256(originals / "sandyard-wall"): "debug_wall",
    }
    sizes = [p.stat().st_size for p in
             (sandyard, wall, originals / "sandyard", originals / "sandyard-wall", failing)]
    exe_sums: dict[Path, str] = {}
    # The tests so far that had a test build in the place of the installed program. A test that needs one and is
    # missing in `uses_debug_build` fails, because the installed program lacks what it needs.
    test_builds: set[str] = set()

    def run_with(program: str, item: str, tags: set[str]) -> dict[str, object]:
        """Runs a test with this program in the place of `sandyard`, and says what it started."""
        crate, name, ign = parse_test(item)
        exe = bins[crate]
        if exe not in exe_sums:
            exe_sums[exe] = sha256(exe)

        def start() -> tuple[bool, str, bool]:
            return run_one_test(exe, name, ign, tags, debug_dir, in_place[program], sum_w, door_helper=door_helper,
                                expect_desktop=expect_desktop, login_marker_log=active_login_marker_log)

        t0 = time.monotonic()
        starts.begin([*sizes, exe.stat().st_size])
        if program == "installed":
            ok, msg, own = start()
            if own:
                print(f"  The test program in the place of the installed program: {item}", flush=True)
                test_builds.add(item)
        elif verify_checksums(debug_dir, sum_s, sum_w):
            ok, msg = False, "installed binary changed before fixture"
        else:
            other = failing if program == "failing" else originals / "sandyard"
            with in_its_place(other, debug_dir, originals):
                ok, msg, _own = start()
        programs = name_programs(starts.end(), known, exe.name, exe_sums[exe])
        return {
            "test": item,
            "setting": sorted(tags),
            "result": result_word(ok, msg),
            "detail": msg,
            "seconds": round(time.monotonic() - t0, 2),
            "in_place_sha256": in_place[program],
            "started": what_started(programs),
            "programs": programs,
        }

    def check(item: str, tags: set[str]) -> tuple[bool, str]:
        tags = tags_of(item, tags)
        key = item, frozenset(tags)
        if key not in checked:
            fixture = uses_debug_build(item)
            if fixture:
                print(f"  Test build in the place of the installed program: {item}", flush=True)
                test_builds.add(item)
            checked[key] = run_with("debug_build" if fixture else "installed", item, tags)
        row_runs[item] = checked[key]
        return checked[key]["result"] == "passed", str(checked[key]["detail"])

    # The tests of the present row that have run.
    row_runs: dict[str, dict[str, object]] = {}
    repeated: list[dict[str, object]] = []

    def repeat_without_sandyard(before_setup: bool) -> None:
        """After all tests of this part have run, repeats them with the program that only fails."""
        for req, tests_str, tags in rows:
            if args.repeat_without_sandyard is None or ("before_setup" in tags) != before_setup:
                continue
            for item in resolve_row_for_system(req, tests_str, os_id)[1]:
                first = checked[item, frozenset(tags_of(item, tags))]
                again = run_with("failing", item, tags_of(item, tags)) if first["result"] == "passed" else None
                needed, why = needed_sandyard(first, again)
                word = {True: "needed Sandyard", False: "did NOT need Sandyard", None: "no answer"}[needed]
                print(f"  [{word}: {why}] {item}", flush=True)
                repeated.append({**first, "needed_sandyard": needed, "why": why, "without_sandyard": again})

    results: list[tuple[str, str, str, float]] = []
    structured: dict[str, dict[str, object]] = {}

    def record(req: str, tests_str: str, status: str, result_code: str, detail: str, secs: float) -> None:
        results.append((req, tests_str, status, secs))
        test_names = (
            []
            if tests_str.startswith("needs a person:") or tests_str in ("", "-")
            else [t.strip() for t in tests_str.split(",") if t.strip()]
        )
        missed = not_shown()
        structured[req] = {
            "requirement": req,
            "result": result_code,
            "tests": test_names,
            "test_build": [t for t in test_names if t in test_builds],
            "detail": detail,
            "seconds": round(secs, 2),
            "runs": [row_runs.get(name, {"test": name, "result": "not_run"}) for name in test_names],
            **({"not_shown": missed} if missed else {}),
        }
        row_runs.clear()

    def not_shown() -> list[str]:
        """What the tests of the present row passed without showing on this system."""
        details = (str(run.get("detail", "")) for run in row_runs.values())
        return [detail.removeprefix(NOT_SHOWN) for detail in details if detail.startswith(NOT_SHOWN)]

    def check_and_clean(item: str, tags: set[str]) -> tuple[bool, str]:
        ok, msg = check(item, tags)
        # Only Ubuntu: a failed setup test there may leave the administrator's files behind,
        # and they would spoil the tests below. Arch and Debian have no such files.
        if not ok and on_ubuntu:
            run(["sudo", "rm", "-rf", "/usr/lib/sandyard", "/etc/apparmor.d/sandyard"], check=False)
        return ok, msg

    def run_before_setup_rows() -> None:
        for req, tests_str, tags in rows:
            if "before_setup" not in tags:
                continue
            kind, items, note = resolve_row_for_system(req, tests_str, os_id)
            if kind == "not_on_system":
                status = f"not on this system: {note}"
                print(f"  [{status}] {req}", flush=True)
                record(req, "-", status, "not_on_system", status, 0.0)
                continue
            t0 = time.monotonic()
            ok, msg, detail = run_items(items, tags, check_and_clean)
            elapsed = time.monotonic() - t0
            result_code = result_word(ok, msg)
            shown_tests = ",".join(items)
            record(req, shown_tests, "passed" if ok else f"FAILED ({detail})", result_code, detail, elapsed)

    def run_remaining_rows() -> None:
        for req, tests_str, tags in rows:
            if "before_setup" in tags:
                continue
            kind, items, note = resolve_row_for_system(req, tests_str, os_id)
            if kind == "needs_person":
                assert note is not None
                record(req, tests_str, note, "needs_person", note, 0.0)
                continue
            if kind == "not_on_system":
                status = f"not on this system: {note}"
                print(f"  [{status}] {req}", flush=True)
                record(req, "-", status, "not_on_system", status, 0.0)
                continue
            if not items:
                record(req, "-", "FAILED (no test)", "failed", "no test", 0.0)
                continue
            t0 = time.monotonic()
            ok, msg, detail = run_items(items, tags, check)
            elapsed = time.monotonic() - t0
            detail = (
                f"passed ({desktop_status})"
                if ok and MEMORY_SURVIVAL_TEST in items
                else detail
            )
            status = "passed" if ok else f"FAILED ({msg if case_count(tags) is not None else detail})"
            result_code = result_word(ok, msg)
            shown_status = f"passed ({desktop_status})" if ok and MEMORY_SURVIVAL_TEST in items else status
            counted = f", {detail}" if case_count(tags) is not None else ""
            built = with_test_build(sum(item in test_builds for item in items), len(items))
            counted += f", {built}" if built else ""
            counted += "".join(f", {NOT_SHOWN}{missed}" for missed in not_shown())
            print(f"  [{shown_status}{counted}] {req} ({elapsed:.1f}s)", flush=True)
            record(req, ",".join(items), status, result_code, detail, elapsed)

    if not on_ubuntu:
        # Setup does nothing. The empty-home install test of Arch or Debian needs the user's
        # systemd session active before any other yard runs.
        run([str(sandyard), "setup"])
        session = start_user_session()
        if isinstance(session, dict) and isinstance(session.get("marker_log"), str):
            active_login_marker_log = session["marker_log"]
        try:
            run_before_setup_rows()
            repeat_without_sandyard(before_setup=True)
            start_outside_net()
            try:
                run_remaining_rows()
                repeat_without_sandyard(before_setup=False)
            finally:
                stop_outside_net()
        finally:
            active_login_marker_log = None
            stop_user_session(session)
    else:
        # Run before_setup requirements before `sandyard setup` installs the rule.
        run_before_setup_rows()
        repeat_without_sandyard(before_setup=True)
        run([str(sandyard), "setup"])
        # The tests with a door start this copy, and not the one beside `sandyard`.
        if sha256(door_helper) != sum_w:
            print(f"After the setup, {door_helper} is not the wall helper of the archive.", file=sys.stderr)
            return 1
        session = start_user_session()
        if isinstance(session, dict) and isinstance(session.get("marker_log"), str):
            active_login_marker_log = session["marker_log"]
        try:
            start_outside_net()
            try:
                run_remaining_rows()
                repeat_without_sandyard(before_setup=False)
            finally:
                stop_outside_net()
        finally:
            active_login_marker_log = None
            stop_user_session(session)

    payload: dict[str, object] = {
        "format_version": 1,
        "system": pretty,
        "os_id": os_id,
        "os_version_id": os_version_id,
        "kernel": kernel,
        "arch": arch,
        "desktop_check": desktop_status,
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sandyard_sha256": sum_s,
        "sandyard_wall_sha256": sum_w,
        "archive_sha256": archive_sum,
        "tests_by_program": count_started(list(checked.values())),
    }
    if sandyard_version:
        payload["version"] = sandyard_version
    if sandyard_commit:
        payload["commit"] = sandyard_commit
    if args.repeat_without_sandyard is None:
        payload["results"] = [structured[req] for req, _tests, _tags in rows if req in structured]
    else:
        # Under another name, so that nobody can take these for the results of a release.
        payload["repeated_without_sandyard"] = repeated
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"\n{'Requirement':<60} | {'Tests':<45} | {'Result':<22} | {'Time':>6}")
    print("-" * 142)
    passed = failed = not_on_system = manual = 0
    for req, tests_str, status, secs in results:
        if status == "passed":
            passed += 1
        elif status.startswith("not on this system:"):
            not_on_system += 1
        elif status.startswith("needs a person:"):
            manual += 1
        else:
            failed += 1
        t_col = "-" if tests_str.startswith("needs a person:") or not tests_str else tests_str
        row = structured[req]
        built = with_test_build(len(row["test_build"]), len(row["tests"]))
        print(f"{req[:60]:<60} | {t_col[:45]:<45} | {status[:22]:<22} | {secs:5.1f}s" + (f" | {built}" if built else ""))
    print("-" * 142)
    print(format_summary(passed, failed, not_on_system, manual))
    mixed = [row for row in structured.values() if row["test_build"]]
    only = sum(row["test_build"] == row["tests"] for row in mixed)
    print(f"Test build in the place of the installed program: in {len(mixed)} row{'' if len(mixed) == 1 else 's'}, "
          f"and in {only} of them for every test")
    print(f"Desktop: {desktop_status}")
    if not_on_system:
        print("Not on this system:")
        for req, _tests_str, status, _secs in results:
            if status.startswith("not on this system:"):
                reason = status.removeprefix("not on this system:").strip()
                print(f"  - {req}: {reason}")
    print("Tests by the program that they started: "
          + ", ".join(f"{word} {count}" for word, count in count_started(list(checked.values())).items()))
    unclear = [str(entry["test"]) for entry in checked.values() if entry["started"] == "unknown"]
    if unclear:
        print(f"Not known which program they started: {', '.join(unclear)}")
    if args.repeat_without_sandyard is not None:
        for title, answer in [("Did not need Sandyard", False), ("No answer", None)]:
            tests = [str(entry["test"]) for entry in repeated if entry["needed_sandyard"] is answer]
            print(f"{title}: {len(tests)} of {len(repeated)}" + "".join(f"\n  - {test}" for test in tests))
            if answer is None:
                unclear += tests
        # Such a test counts as one of the archive, although it does not notice when the program only fails.
        unneeded = [str(entry["test"]) for entry in repeated if entry["needed_sandyard"] is False
                    and {p["kind"] for p in entry["programs"] or []} & {"archive", "debug_build"}]
        if unneeded:
            print(f"Started Sandyard and passed without it: {', '.join(unneeded)}")
            unclear += unneeded
    print(f"Results written to {args.out}")
    return 0 if failed == 0 and not unclear else 1


if __name__ == "__main__":
    raise SystemExit(main())
