#!/usr/bin/env python3
"""Check the installed programs on a disposable Ubuntu, Debian or Arch machine.

Prepare the checked nono, pixi, Claude Code, Codex, Grok and OMP files under target as in ci.yml.
The isolated nono and preset tests need the same test profiles as in that job.
The machine needs the packages of that job too. On Debian 13 all of them have the same names.

For each test the results say which `sandyard` it really started (see KINDS), because a test can also pass with
Cargo's test build, or by calling the source code. `starts.py` beside this file watches that.

The results name the Git tree of the files here. It is read before the build, after it and at the end. The programs are
built from a copy of exactly this tree (see `pinned_source`), so a file that is changed and put back meanwhile is not in
them. The copy and all that is built lie in a new folder of this run (see `own_folder`). The tests still read files of
this checkout while they run, and a change that is put back then is not noticed.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import re
import select
import shutil
import signal
import struct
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
sys.path.append(str(ROOT / "packaging"))
import evidence  # noqa: E402

TABLE = Path(__file__).resolve().with_name("requirements.tsv")
AGENTS_JSON = ROOT / "tests" / "next_start_loads" / "agents.json"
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
NOT_SHOWN_RE = re.compile(
    r"NOT SHOWN: ("
    r"same tenth not reached, smallest gap \d+(?:\.\d{1,6})? ms"
    r"|unguarded turn skipped because systemd-oomd is active for this user"
    r"|unguarded turn skipped because systemd-oomd state could not be read"
    r")"
)
NOT_SHOWN = "not shown on this system: "
VERSION_LINE_RE = re.compile(r"^sandyard\s+([0-9]+\.[0-9]+\.[0-9]+(?:-dev)?)\s+\(source ([0-9a-f]{12})\)$")
WORKFLOW_RE = re.compile(r"[a-z0-9][a-z0-9-]*\.yml")
# This test makes and mounts an NTFS disk with mkntfs and lowntfs-3g.
NTFS_TEST = "yards::a_copy_in_other_letters_is_no_project"
MEMORY_SURVIVAL_TEST = "four_yards::neighbour_continues_when_one_yard_runs_out_of_memory"

_LOGIN_PATH = Path(__file__).resolve().with_name("user_login.py")
_LOGIN_SPEC = importlib.util.spec_from_file_location("sandyard_release_user_login", _LOGIN_PATH)
assert _LOGIN_SPEC is not None and _LOGIN_SPEC.loader is not None
user_login = importlib.util.module_from_spec(_LOGIN_SPEC)
sys.modules.setdefault("sandyard_release_user_login", user_login)
_LOGIN_SPEC.loader.exec_module(user_login)

_MEASURE_PATH = Path(__file__).resolve().with_name("measure.py")
_MEASURE_SPEC = importlib.util.spec_from_file_location("sandyard_release_measure", _MEASURE_PATH)
assert _MEASURE_SPEC is not None and _MEASURE_SPEC.loader is not None
measure = importlib.util.module_from_spec(_MEASURE_SPEC)
sys.modules.setdefault("sandyard_release_measure", measure)
_MEASURE_SPEC.loader.exec_module(measure)

# Requirements that have no meaning on Arch or Omarchy, with the reason each does not apply.
# Keep this list short and exact; tests/release/test_release.py checks it.
NOT_ON_ARCH: dict[str, str] = {
    "On Ubuntu, setup adds one narrow rule and leaves Ubuntu's user-namespace protection on": (
        "Arch does not restrict user namespaces with AppArmor; setup loads no rule"
    ),
    "Both kernel call lists match the kernel headers for x86-64, x32, i386, Arm64 and 32-bit Arm (open_tree_attr from Linux 6.15 headers on)": (
        "official Arch repositories have no 32-bit Arm kernel header package (linux-libc-dev-armhf-cross)"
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
        "ls::f204_ls_gives_a_number_only_when_everything_proves_it",
        "siblings::a_kill_leaves_the_old_note_or_the_new_one",
        "siblings::a_killed_landing_forgets_nothing",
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
    Need("cc", "gcc", "gcc", tests=("calls::headers_and_filters_match_kernel_tables",)),
    Need("cc", "gcc", "gcc", tests=("calls::planted_arm_fault_turns_keys_and_sockets_red",)),
    Need("cc", "gcc", "gcc", tests=("calls::really_called_on_this_kernel_outside_and_under_each_list",)),
    Need("cc", "gcc", "gcc", tests=("calls::mount_calls_in_user_namespace_work_outside_and_fail_under_the_wall_list",)),
    Need("armhf-headers", "linux-libc-dev-armhf-cross", "", ("ubuntu", "debian"),
         tests=("calls::headers_and_filters_match_kernel_tables",
                "calls::planted_arm_fault_turns_keys_and_sockets_red"),
         places=("/usr/arm-linux-gnueabihf/include/asm/unistd.h",
                 "/usr/include/arm-linux-gnueabihf/asm/unistd.h"),
         how="header"),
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
OTHER_KINDS = ("archive_wall", "debug_wall", "other_wall", "test_program_again", "stand_in")


def installer_fake(name: str, version: str) -> bytes:
    """The program `fake` of tests/install.rs, which its packages hold in the place of Sandyard."""
    return (f'#!/bin/sh\necho {name} of {version} >>"$HOME/started"\n'
            '[ "$1" != delete ] || . "$HOME/answers"\n# GLIBC_2.34\n').encode()


# Every program that a test of the table starts under a name that begins with `sandyard`, and that is no Sandyard:
# the name that the kernel shows, and the file of the system or the exact bytes. Only these count as no Sandyard, and
# only for their test. Every other start under the name of Sandyard says "other", and the release page refuses it.
# The wall helpers are left out: a start of another one says "other_wall", which does not count as a Sandyard.
STAND_INS: dict[str, tuple[tuple[str, Path | bytes], ...]] = {
    # It starts the installed `sandyard` of its package "new", after the changed archive was refused.
    "install::a_changed_byte_is_refused_before_anything_is_started": (("sandyard", installer_fake("sandyard", "new")),),
    "install::nothing_changes_while_a_yard_runs": (
        # A process of the installation that waits: bash, copied to the installed `sandyard`.
        ("sandyard", Path("/usr/bin/bash")),
        # The removal asks the installed `sandyard` of the package "new" about the yard claude-1.
        ("sandyard", installer_fake("sandyard", "new")),
    ),
    # An older Sandyard that hides which program it is: bash, copied to `sandyard-0.2`.
    "upgrade::nothing_older_may_still_work": (("sandyard-0.2", Path("/usr/bin/bash")),),
    # In the yard of these tests a script stands for the starter, at /run/sandyard/sandyard.
    **{f"doorway::{test}": (("sandyard", b'#!/bin/sh\nshift\nexec "$@"\n'),) for test in (
        "the_keys_of_the_owner_are_out_of_reach", "the_names_of_the_keys_are_out_of_reach",
        "the_files_of_a_preset_are_protected_in_a_whole_yard", "exactly_the_files_of_the_plan_stay_open",
        "an_empty_list_lets_no_packet_out", "one_allowed_name_opens_one_port_and_not_the_address",
        "the_port_dies_with_the_filter", "yards_at_the_same_time_keep_their_own_filter")},
    # The script for Orca asks a pretend `sandyard`, which gives the words of a file.
    "orca_script::an_unknown_name_inside_a_fact_does_not_reach_the_report": (
        ("sandyard", b'#!/bin/sh\n[ "$1" = ls ] && exec cat "${0%/bin/*}/listed"\nexec cat "${0%/bin/*}/said"\n'),
        ("sandyard", b'#!/bin/sh\nrm "$0"\nexec cat "${0%/bin/*}/said"\n'),
    ),
    "orca_script::an_end_without_a_known_result_is_still_an_end": (
        ("sandyard", b'#!/bin/sh\n[ "$1" = ls ] && exec cat "${0%/bin/*}/listed"\nexec cat "${0%/bin/*}/said"\n'),
    ),
}


def stand_ins_of(item: str) -> frozenset[tuple[str, str]]:
    """The name and SHA-256 of each stand-in of this test."""
    return frozenset((name, sha256(made) if isinstance(made, Path) else hashlib.sha256(made).hexdigest())
                     for name, made in STAND_INS.get(item, ()))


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


def run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True, cwd: Path | None = None,
        capture: bool = False, timeout: int | None = None, pass_fds: tuple[int, ...] = ()) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, cwd=cwd or ROOT, env=env, check=check, text=True, timeout=timeout, pass_fds=pass_fds,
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
    if program.how == "header":
        return any(Path(place).is_file() for place in program.places)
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


def arm64_switch_for_arch(arch: str) -> bool:
    """Return True when `arch` requires SANDYARD_ARM64_SUPPORTED=1, False for PCs."""
    return arch == "aarch64"


def cargo_build_env(
    arch: str,
    base_env: dict[str, str] | os._Environ[str] | None = None,
) -> dict[str, str]:
    """Build the environment for Cargo test builds: explicitly ON for Arm64, stripped for PCs."""
    env = dict(os.environ if base_env is None else base_env)
    if arm64_switch_for_arch(arch):
        env["SANDYARD_ARM64_SUPPORTED"] = "1"
    else:
        env.pop("SANDYARD_ARM64_SUPPORTED", None)
    return env


@contextmanager
def own_folder() -> Iterator[Path]:
    """A new folder under target/ for all that this run builds, until its tests have ended. Only it is removed then."""
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    for other in sorted(target.glob("own-*")):
        print(f"{other} is of another run, which was killed or still goes on. It is left alone.", flush=True)
    own = Path(tempfile.mkdtemp(prefix="own-", dir=target))
    try:
        own.chmod(0o755)  # as every other folder of a build
        yield own
    finally:
        shutil.rmtree(own, ignore_errors=True)
        if own.exists():
            print(f"{own} could not be removed.", file=sys.stderr)


def pinned_source(own: Path, tree: str, added_workflow: str | None = None) -> Path:
    """A checkout in the folder of this run with exactly the files of `tree`, in which nobody works.

    Without a tree the files here are not those of a commit. Then they are built where they are, and count for no release.
    """
    if not tree:
        return ROOT
    source = own / "source"
    commit = evidence.git(ROOT, "rev-parse", "--verify", "HEAD").decode().strip()
    evidence.git(ROOT, "clone", "--quiet", "--no-checkout", "--template=", str(ROOT), str(source))
    evidence.git(source, "checkout", "--quiet", "--detach", commit)
    if tests_tree(source, added_workflow) != tree:
        raise evidence.Unknown("The files here became others while the programs were built")
    for name, what in evidence.entries(source, commit).items():
        if not what.startswith((b"100644 ", b"100755 ")):  # what is behind a link is of no commit
            raise evidence.Unknown(f"{name} is a link or a submodule")
    return source


def refuse_cargo_settings(source: Path) -> None:
    """As in packaging/archive.sh: cargo also reads the settings above the copy and its own, and no commit names them."""
    folders = [folder / ".cargo" for folder in source.parents]
    for folder in [*folders, Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")]:
        for file in (folder / "config", folder / "config.toml"):
            if os.path.lexists(file):
                raise evidence.Unknown(f"cargo would read {file}, which is no part of the source. Move it away")


def pinned_build_env(own: Path) -> dict[str, str]:
    """Settings for the tests of the copy: an output folder of this run, and the places of this checkout.

    The programs hold the paths under which they look for nono, for other prepared files and for room to work. The copy
    has none of these, and AppArmor's rule for nono names the file here. So rustc gets the paths of this checkout.
    A shell cannot do this: dash drops variables with a hyphen in the name, such as CARGO_BIN_EXE_sandyard-wall.
    """
    rustc = own / "rustc"
    places = {"CARGO_MANIFEST_DIR": str(ROOT), "CARGO_TARGET_TMPDIR": str(ROOT / "target" / "tmp")}
    rustc.write_text("#!/usr/bin/python3 -IS\nimport os, sys\n"
                     f"os.environ.update({{name: path for name, path in {places!r}.items() if name in os.environ}})\n"
                     "os.execvp(sys.argv[1], sys.argv[1:])\n", encoding="utf-8")
    rustc.chmod(0o755)
    # Without what only a debugger or the next build needs, or this and an ordinary build fill the disk of a test machine.
    return {"CARGO_TARGET_DIR": str(own / "cargo"), "RUSTC_WORKSPACE_WRAPPER": str(rustc),
            "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0"}


def build_tests(arch: str | None = None, source: Path = ROOT, own: Path | None = None) -> tuple[dict[str, Path], Path]:
    target_arch = arch or detect_system()[4]
    env = cargo_build_env(target_arch)
    if own is not None and source != ROOT:
        refuse_cargo_settings(source)
        env |= pinned_build_env(own)
    try:
        # With --locked, or cargo could take other packages and write that only into the copy.
        proc = run(
            ["cargo", "test", "--locked", "--all-targets", "--no-run", "--message-format=json"],
            env=env,
            capture=True,
            cwd=source,
        )
    except subprocess.CalledProcessError as error:
        # Cargo mixes plain build errors and JSON diagnostics with the artifacts.
        for line in (error.stdout or "").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                print(line, file=sys.stderr)
                continue
            if isinstance(event, dict) and event.get("reason") == "compiler-message":
                message = event["message"]
                print(message.get("rendered") or message.get("message"), file=sys.stderr)
        raise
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
        debug_dir = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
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


def build_archive(own: Path, arch: str | None = None, source: Path = ROOT) -> Path:
    # archive.sh builds below the folder of its own files, so with the copy that is in the folder of this run too.
    archive_dir = own / "archive"
    cmd = ["sh", "packaging/archive.sh"]
    if (arch or os.uname().machine) == "aarch64":
        cmd.append("--arm64-trial")
    cmd.append(str(archive_dir))
    proc = run(cmd, capture=True, cwd=source)
    return Path(proc.stdout.strip().splitlines()[-1])


AGENT_TARGETS: dict[str, tuple[str, str]] = {
    "claude": ("claude-code", "SANDYARD_TEST_CLAUDE"),
    "codex": ("codex", "SANDYARD_TEST_CODEX"),
    "grok": ("grok", "SANDYARD_TEST_GROK"),
    "omp": ("omp", "SANDYARD_TEST_OMP"),
}


def load_agent_pins(path: Path | None = None) -> dict[str, dict[str, object]]:
    """Load the shared pinned agent list (tests/next_start_loads/agents.json)."""
    pins_file = AGENTS_JSON if path is None else path
    data = json.loads(pins_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise RuntimeError(f"Unsupported agent pin file schema in {pins_file}")
    agents = data.get("agents")
    if not isinstance(agents, dict) or set(agents) != set(AGENT_TARGETS):
        raise RuntimeError(f"Agent pin file {pins_file} must define exactly {sorted(AGENT_TARGETS)}")
    return agents


def _safe_relpath(raw: object, *, label: str) -> Path:
    if not isinstance(raw, str) or not raw or raw.startswith("/"):
        raise ValueError(f"Invalid relative member path for {label}: {raw!r}")
    rel = Path(raw)
    if ".." in rel.parts:
        raise ValueError(f"Path traversal in member path for {label}: {raw!r}")
    return rel


def agent_binary_paths(
    arch: str | None = None,
    *,
    root: Path | None = None,
    pins_path: Path | None = None,
) -> dict[str, Path]:
    """Return target binary paths for all four agents on `arch` from tests/next_start_loads/agents.json.

    PC (`x86_64`) keeps the historical `target/<agent>/...` layout used by CI, while other
    processors use a per-processor folder under `target/agents/<arch>/` so prepared files never
    collide across architectures.
    """
    target_arch = arch or os.uname().machine
    base_root = ROOT if root is None else root
    pins_file = AGENTS_JSON if pins_path is None else pins_path
    agents = load_agent_pins(pins_file)
    base = base_root / "target" if target_arch == "x86_64" else base_root / "target" / "agents" / target_arch
    paths: dict[str, Path] = {}
    for agent, (subdir, _env_var) in AGENT_TARGETS.items():
        entry = agents[agent]
        if not isinstance(entry, dict) or target_arch not in entry:
            raise ValueError(f"No pinned {agent} entry for processor {target_arch!r} in {pins_file}")
        spec = entry[target_arch]
        if not isinstance(spec, dict):
            raise ValueError(f"Invalid {agent} spec for {target_arch!r} in {pins_file}")
        fmt = spec.get("format")
        if fmt == "tgz":
            rel = _safe_relpath(spec.get("binary_in_archive"), label=f"{agent}/{target_arch}")
            paths[agent] = base / subdir / rel
        elif fmt in ("tgz_brotli", "raw"):
            paths[agent] = base / subdir / "bin" / agent
        else:
            raise ValueError(f"Unknown format {fmt!r} for {agent}/{target_arch} in {pins_file}")
    return paths


def verify_agent_binary(
    agent: str,
    path: Path,
    arch: str,
    *,
    pins_path: Path | None = None,
) -> None:
    """Verify a prepared agent binary at use: ELF architecture and any pinned binary SHA-256."""
    pins_file = AGENTS_JSON if pins_path is None else pins_path
    agents = load_agent_pins(pins_file)
    entry = agents.get(agent)
    if not isinstance(entry, dict) or arch not in entry or not isinstance(entry[arch], dict):
        raise ValueError(f"No pinned {agent} entry for processor {arch!r} in {pins_file}")
    spec = entry[arch]
    data = path.read_bytes()
    actual_arch = read_elf_arch(data, label=f"{agent} ({arch}) at {path}")
    if actual_arch != arch:
        raise ValueError(
            f"Prepared {agent} binary at {path} is built for {actual_arch}, not {arch}"
        )
    expected_sha = spec.get("binary_sha256")
    if isinstance(expected_sha, str) and expected_sha:
        verify_pinned_bytes(data, sha256_hex=expected_sha, label=f"{agent} ({arch}) at {path}")


def verify_pinned_bytes(
    data: bytes,
    *,
    sha256_hex: str | None = None,
    sha512_b64: str | None = None,
    label: str,
) -> None:
    """Verify `data` against every provided SHA-256 and/or base64 SHA-512 digest."""
    if not sha256_hex and not sha512_b64:
        raise ValueError(f"Refusing {label}: no checksum pinned")
    if sha256_hex:
        got = hashlib.sha256(data).hexdigest()
        if got != sha256_hex.lower():
            raise ValueError(f"SHA-256 mismatch for {label}: expected {sha256_hex}, got {got}")
    if sha512_b64:
        got_b64 = base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
        if got_b64 != sha512_b64:
            raise ValueError(f"SHA-512 mismatch for {label}: expected {sha512_b64}, got {got_b64}")


def _download_https_bytes(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS agent URL: {url!r}")
    proc = subprocess.run(
        [
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            url,
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout


def _decompress_brotli(data: bytes) -> bytes:
    proc = subprocess.run(
        ["brotli", "-dc"],
        input=data,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout


def prepare_agents(
    arch: str | None = None,
    *,
    root: Path | None = None,
    pins_path: Path | None = None,
    downloader: Callable[[str], bytes] = _download_https_bytes,
    brotli_decompress: Callable[[bytes], bytes] = _decompress_brotli,
) -> dict[str, Path]:
    """Download, verify, and unpack the four pinned agents for `arch` into `root/target/`."""
    target_arch = arch or os.uname().machine
    base_root = ROOT if root is None else root
    pins_file = AGENTS_JSON if pins_path is None else pins_path
    agents = load_agent_pins(pins_file)
    paths = agent_binary_paths(target_arch, root=base_root, pins_path=pins_file)
    for agent, dst in paths.items():
        spec = agents[agent][target_arch]
        assert isinstance(spec, dict)
        url = spec.get("url")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError(f"Refusing non-HTTPS URL for {agent}/{target_arch}: {url!r}")
        fmt = spec.get("format")
        label = f"{agent} ({target_arch})"
        raw = downloader(url)
        if fmt == "raw":
            verify_pinned_bytes(raw, sha256_hex=spec.get("binary_sha256"), label=label)
            binary_bytes = raw
        elif fmt == "tgz":
            verify_pinned_bytes(
                raw,
                sha256_hex=spec.get("archive_sha256"),
                sha512_b64=spec.get("archive_sha512_base64"),
                label=f"{label} archive",
            )
            member_rel = str(_safe_relpath(spec.get("binary_in_archive"), label=label))
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                extracted = tf.extractfile(member_rel)
                if extracted is None:
                    raise ValueError(f"Archive for {label} is missing {member_rel!r}")
                binary_bytes = extracted.read()
            if spec.get("binary_sha256"):
                verify_pinned_bytes(binary_bytes, sha256_hex=spec.get("binary_sha256"), label=label)
        elif fmt == "tgz_brotli":
            verify_pinned_bytes(
                raw,
                sha256_hex=spec.get("archive_sha256"),
                sha512_b64=spec.get("archive_sha512_base64"),
                label=f"{label} archive",
            )
            member_rel = str(_safe_relpath(spec.get("brotli_in_archive"), label=label))
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                extracted = tf.extractfile(member_rel)
                if extracted is None:
                    raise ValueError(f"Archive for {label} is missing {member_rel!r}")
                compressed = extracted.read()
            binary_bytes = brotli_decompress(compressed)
            verify_pinned_bytes(binary_bytes, sha256_hex=spec.get("binary_sha256"), label=label)
        else:
            raise ValueError(f"Unsupported format {fmt!r} for {label}")

        actual_arch = read_elf_arch(binary_bytes, label=label)
        if actual_arch != target_arch:
            raise ValueError(f"Downloaded {label} binary is built for {actual_arch}, not {target_arch}")

        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(f".{dst.name}.tmp-{os.getpid()}")
        try:
            tmp.write_bytes(binary_bytes)
            tmp.chmod(0o755)
            os.replace(tmp, dst)
        finally:
            tmp.unlink(missing_ok=True)
    return paths


def archive_sums(archive: Path) -> dict[str, str]:
    """The SHA-256 of the archive and of the two programs in it, read before anything is installed."""
    data = measure.regular_bytes(archive)
    sums = {"archive": hashlib.sha256(data).hexdigest()}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as packed:
        for name in ("sandyard", "sandyard-wall"):
            program = packed.extractfile(name)
            if program is None:
                raise RuntimeError(f"{name} in the archive is not a file")
            sums[name] = hashlib.sha256(program.read()).hexdigest()
    return sums


BUILD_INFO_KEYS = frozenset({
    "archive",
    "archive_sha256",
    "source",
    "target",
    "build",
    "rustc",
    "linker",
    "library",
    "install_sha256",
    "arm64_supported",
    "trial",
})
BUILD_INFO_MODES = frozenset({"native-aarch64", "cross-x86_64-to-aarch64"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SOURCE_FULL_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
SOURCE_SHORT_HEX_RE = re.compile(r"^[0-9a-f]{12}$")
ELF_EM_X86_64 = 62
ELF_EM_AARCH64 = 183
ARM64_SWITCH_PREFIX = b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED="
ARM64_SWITCH_ON_MARK = b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1\0"
ARM64_SWITCH_OFF_MARK = b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=0\0"
BUILD_SOURCE_PREFIX = b"SANDYARD_BUILD_SOURCE:"


def read_elf_arch(data: bytes, *, label: str) -> str:
    """Return 'x86_64' or 'aarch64' from a 64-bit little-endian ELF header, or raise ValueError."""
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{label} is not a 64-bit little-endian ELF binary")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine == ELF_EM_X86_64:
        return "x86_64"
    if machine == ELF_EM_AARCH64:
        return "aarch64"
    raise ValueError(f"{label} has unsupported ELF machine {machine}")


def read_arm64_switch_mark(data: bytes, *, label: str) -> bool:
    """Return True if `data` carries exactly one ON switch mark, False for one OFF mark."""
    total = data.count(ARM64_SWITCH_PREFIX)
    on = data.count(ARM64_SWITCH_ON_MARK)
    off = data.count(ARM64_SWITCH_OFF_MARK)
    if total != 1 or (on + off) != 1:
        raise ValueError(
            f"{label} must carry exactly one Arm64 build-switch mark "
            f"(found total={total}, on={on}, off={off})"
        )
    return on == 1


def read_build_source_mark(data: bytes, *, label: str) -> str:
    """Return the single 40-digit checksum of the source embedded in `data`, or raise ValueError."""
    total = data.count(BUILD_SOURCE_PREFIX)
    if total != 1:
        raise ValueError(f"{label} must carry exactly one build-source mark (found {total})")
    start = data.index(BUILD_SOURCE_PREFIX) + len(BUILD_SOURCE_PREFIX)
    end = data.find(b"\0", start)
    if end == -1:
        raise ValueError(f"{label} has an unterminated build-source mark")
    value = data[start:end].decode("ascii", errors="replace")
    if not SOURCE_FULL_HEX_RE.fullmatch(value):
        raise ValueError(f"{label} carries invalid build source {value!r}")
    return value


def verify_test_launcher_matches_archive(
    test_launcher: Path,
    archive_launcher: Path,
    *,
    expected_arch: str,
) -> None:
    """Refuse to score requirements unless Cargo's test launcher matches the archive's processor and Arm64 switch."""
    arc_bytes = archive_launcher.read_bytes()
    test_bytes = test_launcher.read_bytes()
    arc_arch = read_elf_arch(arc_bytes, label=f"archive launcher {archive_launcher}")
    test_arch = read_elf_arch(test_bytes, label=f"test launcher {test_launcher}")
    if arc_arch != expected_arch:
        raise ValueError(
            f"Refusing to score requirements: archive launcher {archive_launcher} is built for "
            f"{arc_arch}, not {expected_arch}."
        )
    if test_arch != expected_arch:
        raise ValueError(
            f"Refusing to score requirements: test launcher {test_launcher} is built for "
            f"{test_arch}, not {expected_arch}."
        )
    expected_switch = arm64_switch_for_arch(expected_arch)
    arc_switch = read_arm64_switch_mark(arc_bytes, label=f"archive launcher {archive_launcher}")
    test_switch = read_arm64_switch_mark(test_bytes, label=f"test launcher {test_launcher}")
    if arc_switch != expected_switch:
        raise ValueError(
            f"Refusing to score requirements: archive launcher {archive_launcher} was built with "
            f"SANDYARD_ARM64_SUPPORTED={int(arc_switch)}, expected {int(expected_switch)} for {expected_arch}."
        )
    if test_switch != arc_switch:
        raise ValueError(
            f"Refusing to score requirements: test launcher {test_launcher} was built with "
            f"SANDYARD_ARM64_SUPPORTED={int(test_switch)}, which does not fit the archive launcher "
            f"(SANDYARD_ARM64_SUPPORTED={int(arc_switch)})."
        )


def verify_arm64_build_info(
    archive: Path,
    expected_archive_sha256: str,
    expected_source: str | None = None,
    *,
    base_installer: Path = ROOT / "packaging" / "install.sh",
) -> dict[str, str]:
    """Verify the .build-info, trial install.sh, and embedded binary marks of an Arm64 trial archive."""
    info_path = archive.with_name(f"{archive.name}.build-info")
    if not info_path.is_file():
        raise ValueError(f"Missing Arm64 build-info file beside archive: {info_path}")
    info: dict[str, str] = {}
    for line_no, raw in enumerate(info_path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        if "=" not in raw:
            raise ValueError(f"{info_path.name} line {line_no} is not key=value: {raw!r}")
        key, val = raw.split("=", 1)
        if key in info:
            raise ValueError(f"{info_path.name} repeats key {key!r}")
        if not val or any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
            raise ValueError(f"{info_path.name} has invalid value for {key!r}")
        info[key] = val
    missing = sorted(BUILD_INFO_KEYS - set(info))
    extra = sorted(set(info) - BUILD_INFO_KEYS)
    if missing or extra:
        raise ValueError(
            f"{info_path.name} keys mismatch (missing={missing}, extra={extra})"
        )
    if info["archive"] != archive.name:
        raise ValueError(
            f"{info_path.name} names archive {info['archive']!r}, not {archive.name!r}"
        )
    if not HEX64_RE.fullmatch(info["archive_sha256"]) or info["archive_sha256"] != expected_archive_sha256:
        raise ValueError(
            f"{info_path.name} archive_sha256 {info['archive_sha256']!r} "
            f"does not match {expected_archive_sha256!r}"
        )
    if info["target"] != "aarch64-unknown-linux-gnu":
        raise ValueError(f"{info_path.name} target is {info['target']!r}, not 'aarch64-unknown-linux-gnu'")
    if info["build"] not in BUILD_INFO_MODES:
        raise ValueError(f"{info_path.name} build mode {info['build']!r} is not supported")
    if info["arm64_supported"] != "1" or info["trial"] != "1":
        raise ValueError(f"{info_path.name} must record arm64_supported=1 and trial=1")
    if not SOURCE_FULL_HEX_RE.fullmatch(info["source"]):
        raise ValueError(f"{info_path.name} source must be a checksum with 40 digits: {info['source']!r}")
    if expected_source is not None:
        if SOURCE_FULL_HEX_RE.fullmatch(expected_source):
            if info["source"] != expected_source:
                raise ValueError(
                    f"{info_path.name} source {info['source']!r} does not match expected source {expected_source!r}"
                )
        elif SOURCE_SHORT_HEX_RE.fullmatch(expected_source):
            if info["source"][:12] != expected_source:
                raise ValueError(
                    f"{info_path.name} source {info['source']!r} does not match program source {expected_source!r}"
                )
        else:
            raise ValueError(f"Expected source must be 12 or 40 hex digits: {expected_source!r}")
    if not info["rustc"].startswith("rustc "):
        raise ValueError(f"{info_path.name} rustc version looks invalid: {info['rustc']!r}")
    if info["linker"] == "prebuilt":
        raise ValueError(f"{info_path.name} linker version is missing for {info['build']}")
    # sandyard-wall holds a copy of this library. 2.39-0ubuntu8 alone is the one without any security update.
    if not re.fullmatch(r"libc6-dev 2\.39-0ubuntu8\.[0-9.]+, archive of [0-9]{8}T[0-9]{6}Z", info["library"]):
        raise ValueError(f"{info_path.name} does not name an updated C library: {info['library']!r}")

    # Compare target, arm64_supported, and the 40-digit source directly against both binaries in the archive.
    with tarfile.open(archive, "r:gz") as packed:
        member_bytes: dict[str, bytes] = {}
        for bin_name in ("sandyard", "sandyard-wall"):
            member = packed.extractfile(bin_name)
            if member is None:
                raise ValueError(f"Archive {archive.name} is missing {bin_name}")
            member_bytes[bin_name] = member.read()
    for bin_name, data in member_bytes.items():
        bin_arch = read_elf_arch(data, label=f"{archive.name}:{bin_name}")
        if bin_arch != "aarch64":
            raise ValueError(
                f"{archive.name}:{bin_name} is built for {bin_arch}, which does not match target {info['target']!r}"
            )
        bin_source = read_build_source_mark(data, label=f"{archive.name}:{bin_name}")
        if bin_source != info["source"]:
            raise ValueError(
                f"{archive.name}:{bin_name} carries source {bin_source!r}, not {info['source']!r}"
            )
    if not read_arm64_switch_mark(member_bytes["sandyard"], label=f"{archive.name}:sandyard"):
        raise ValueError(
            f"{archive.name}:sandyard was built with SANDYARD_ARM64_SUPPORTED=0, "
            f"which contradicts arm64_supported={info['arm64_supported']!r}"
        )

    trial_installer = archive.with_name("install.sh")
    if not trial_installer.is_file():
        raise ValueError(f"Missing Arm64 trial installer beside archive: {trial_installer}")
    if not HEX64_RE.fullmatch(info["install_sha256"]) or sha256(trial_installer) != info["install_sha256"]:
        raise ValueError(
            f"{info_path.name} install_sha256 {info['install_sha256']!r} "
            f"does not match {trial_installer.name}"
        )
    base_bytes = base_installer.read_bytes()
    expected_trial_bytes = base_bytes.replace(b"\narm64_supported=0\n", b"\narm64_supported=1\n", 1)
    if expected_trial_bytes == base_bytes or trial_installer.read_bytes() != expected_trial_bytes:
        raise ValueError(
            f"{trial_installer.name} beside {archive.name} is not {base_installer.name} with only arm64_supported=1"
        )
    return info


def installer_for_archive(
    archive: Path,
    *,
    arch: str | None = None,
    base_installer: Path = ROOT / "packaging" / "install.sh",
) -> Path:
    """Return the installer script for `archive`: the verified trial install.sh on Arm64, else packaging/install.sh."""
    target_arch = arch or os.uname().machine
    if target_arch == "aarch64" or "aarch64" in archive.name:
        verify_arm64_build_info(archive, sha256(archive), base_installer=base_installer)
        return archive.with_name("install.sh")
    return base_installer


def install_from_archive(archive: Path, *, arch: str | None = None) -> tuple[Path, Path, Path, Path]:
    installer = installer_for_archive(archive, arch=arch)
    run(["sh", str(installer), str(archive)])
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
    """Return (version, source) from `sandyard --version`, or ('', '') if unavailable."""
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
                  exe_sum: str, stand_ins: frozenset[tuple[str, str]] = frozenset()) -> list[dict[str, object]] | None:
    """Says for each started program what it is. `known` has the kind of each SHA-256, and `stand_ins` the name and
    SHA-256 of each program that this test starts in the place of Sandyard and that is no Sandyard.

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
        elif (name, digest) in stand_ins:
            kind = "stand_in"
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


def tests_tree(root: Path = ROOT, added_workflow: str | None = None) -> str:
    """The Git tree of the files here, or nothing when they are not exactly those of a commit.

    What starts the machine can have put a workflow of its own beside those of the commit. The tree is then the one
    without this file. Only the release tool can tell whether it is the tree of a commit, and no other file can be named.
    """
    tree = evidence.clean_tree(root)
    if not tree or added_workflow is None:
        return tree
    git, env = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--no-optional-locks", "-C", str(root)], evidence.git_env()
    name = f".github/workflows/{added_workflow}"
    if not WORKFLOW_RE.fullmatch(added_workflow) or run([*git, "cat-file", "-e", f"HEAD:{name}"], env=env, check=False, capture=True).returncode:
        return ""
    with tempfile.TemporaryDirectory(prefix="tests-tree-") as folder:
        # An index of its own, so that the one of the repository stays as it is.
        env["GIT_INDEX_FILE"] = str(Path(folder) / "index")
        for words in (["read-tree", "HEAD"], ["update-index", "--force-remove", "--", name], ["write-tree"]):
            done = run([*git, *words], env=env, check=False, capture=True)
            if done.returncode:
                return ""
    return done.stdout.strip()


def named_rows(rows: list[tuple[str, str, set[str]]], file: Path,
               ) -> tuple[list[tuple[str, str, set[str]]], list[str]]:
    """The rows whose requirement stands in the file, one on each line, and the lines that the table does not have."""
    wanted = [line.strip() for line in file.read_text(encoding="utf-8").splitlines() if line.strip()]
    there = {req for req, _tests, _tags in rows}
    return [row for row in rows if row[0] in wanted], [line for line in wanted if line not in there]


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
    return (parse_test(item)[0] in {"keyroute", "model_route", "push_guard", "push_pr"}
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
                        "prove::a_slow_launcher_is_no_open_wall",
                        "prove::work_without_a_wall_is_seen_on_a_slow_computer_too",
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


# Held from before the look at what is left until the test network is gone, so that two runs on the same computer
# cannot both find it free. The hosts file and the network are of the computer, and not of one checkout. The shells
# that change them hold it too, so that it stays held while one of them goes on after its run has ended. While a
# network is up, or was not taken away whole, the file names the copy of /etc/hosts, for the runs of every checkout.
NET_LOCK = Path("/var/tmp/sandyard-release-net.lock")
net_lock: int | None = None


def take_net_lock() -> int:
    held = os.open(NET_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(held)
        raise RuntimeError(f"Another run uses the test network outside ({NET_LOCK} is locked). "
                           "Wait until it ends, then run this again.") from None
    return held


def net_note(held: int, text: str) -> None:
    os.ftruncate(held, 0)
    os.pwrite(held, text.encode(), 0)
    os.fsync(held)


def outside_net_left() -> list[str]:
    """What of the test network outside is there already, before this run has made any of it."""
    left = ["target/release-hosts.before"] if (ROOT / "target/release-hosts.before").exists() else []
    if re.search(r"(?m)^outside( |$)", run(["ip", "netns", "list"], capture=True).stdout):
        left.append("the network namespace outside")
    if re.search(r"(?m)^[0-9]+: v0[@:]", run(["ip", "-o", "link", "show"], capture=True).stdout):
        left.append("the link v0")
    return left


def start_outside_net() -> None:
    global net_lock
    held = take_net_lock()
    earlier = os.pread(held, 4096, 0).decode(errors="replace").strip()
    if earlier:
        os.close(held)
        raise RuntimeError(f"The test network of an earlier run was not taken away whole: {earlier}. "
                           "If that copy still exists, put /etc/hosts back from it. Otherwise check /etc/hosts "
                           "by hand. Remove the copy only after checking the restore. Remove the network outside "
                           f"and the link v0 if they remain, then empty {NET_LOCK} before you run this again.")
    left = outside_net_left()
    if left:
        os.close(held)
        restore = ("Put /etc/hosts back from target/release-hosts.before and check it first. "
                   if "target/release-hosts.before" in left else "")
        raise RuntimeError(f"The test network of an earlier run is still there: {', '.join(left)}. "
                           f"{restore}Check what belongs to that run and remove it before you run this again.")
    script = r"""
set -euo pipefail
# Only a whole copy gets the name that the stop puts back.
sudo cp /etc/hosts target/release-hosts.before.new
sudo mv target/release-hosts.before.new target/release-hosts.before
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
    net_lock = held
    net_note(held, f"the path for the copy of /etc/hosts is {ROOT / 'target/release-hosts.before'}")
    try:
        run(["bash", "-c", script], pass_fds=(held,))
    except BaseException:
        # None of it was there before, so all of it is of this run.
        stop_outside_net()
        raise


def stop_outside_net() -> None:
    script = r"""
sudo ip netns pids outside 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
sudo ip link del v0 2>/dev/null || true
sudo ip netns del outside 2>/dev/null || true
sudo rm -f target/release-hosts.before.new /etc/hosts.sandyard-new
# /etc/hosts is either the one of the run or the whole copy, and the copy goes only when it is back.
if [ -f target/release-hosts.before ]; then
  sudo cp target/release-hosts.before /etc/hosts.sandyard-new && sudo mv /etc/hosts.sandyard-new /etc/hosts &&
    sudo rm -f target/release-hosts.before
fi
"""
    global net_lock
    if net_lock is None:
        net_lock = take_net_lock()
    try:
        run(["bash", "-c", script], check=False, pass_fds=(net_lock,))
        if (ROOT / "target/release-hosts.before").exists():
            raise RuntimeError("/etc/hosts could not be put back from target/release-hosts.before. Put it back by "
                               "hand and remove the copy, before you run this again.")
        left = outside_net_left()
        if left:
            raise RuntimeError(f"The test network is still there after its stop: {', '.join(left)}.")
        net_note(net_lock, "")
    finally:
        if net_lock is not None:
            os.close(net_lock)
            net_lock = None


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


def test_timeout(exe_name: str, name: str) -> int:
    """Per-test timeout in seconds. Only tests whose measured runs exceed 300 s get a longer limit."""
    # The full ten-yard trial allows 600 seconds internally, plus cleanup.
    if exe_name.startswith("prove_ten-") and name == "as_long_as_for_a_user":
        return 660
    # Ten yards with 20 rounds in a machine with 8 processors: 443 s on Debian 13 and 465 s on
    # Ubuntu 24.04, both passed. The other test of ten yards took 134 s and 146 s.
    if exe_name.startswith("four_yards-") and name == "ten_yards_together_isolated_and_clean":
        return 900
    # Multiple `sandyard prove` rounds with planted faults: 154-179 s on Ubuntu and Arch, 393 s on
    # a loaded Debian 13 cloud machine. 600 s leaves honest headroom without hiding a hang.
    if exe_name.startswith("prove-") and name == "a_broken_control_or_a_missing_wall_is_never_held":
        return 600
    return 300


def run_one_test(exe: Path, name: str, ign: bool, tags: set[str], debug_dir: Path,
                 sum_s: str, sum_w: str,
                 door_helper: Path = Path("/usr/lib/sandyard/sandyard-wall"),
                 expect_desktop: bool = False,
                 login_marker_log: str | None = None,
                 arch: str | None = None,
                 installer: Path | None = None) -> tuple[bool, str, bool]:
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
    agent_paths: dict[str, Path] | None = None
    target_arch = arch or os.uname().machine
    if target_arch == "aarch64" and installer is not None:
        env["SANDYARD_TEST_INSTALLER"] = str(installer)
    else:
        env.pop("SANDYARD_TEST_INSTALLER", None)
    for agent, (_subdir, env_var) in AGENT_TARGETS.items():
        if exe.name.startswith(f"{agent}-"):
            if agent_paths is None:
                agent_paths = agent_binary_paths(target_arch)
            agent_bin = agent_paths[agent]
            if agent_bin.is_file():
                try:
                    verify_agent_binary(agent, agent_bin, target_arch)
                except ValueError as err:
                    return False, str(err), False
            env[env_var] = str(agent_bin)
    tiocsti_before = None
    if "tiocsti" in tags:
        tiocsti_before = run(["sysctl", "-n", "dev.tty.legacy_tiocsti"], capture=True).stdout.strip()
        run(["sudo", "sysctl", "-q", "-w", "dev.tty.legacy_tiocsti=1"])
    try:
        cmd = [str(exe), "--exact", name, "--nocapture"]
        if ign:
            cmd.append("--ignored")
        timeout = test_timeout(exe.name, name)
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

    All tests of a row run. A failure takes precedence over a skip. When more than one test did
    not pass, name each test and its reason. With the tag `cases:N` also count how many held.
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
    msg = next((why for _, why in failed if why != "SKIPPED"), "SKIPPED" if failed else "passed")
    reasons = "; ".join(f"{item}: {why}" for item, why in failed)
    if expected is None:
        return not failed, msg, reasons if len(failed) > 1 else msg
    detail = f"kept safe: {passed} of {expected}"
    if failed:
        detail += f" ({reasons})"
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
    ap.add_argument(
        "--prepare-agents",
        action="store_true",
        help="Download and verify the pinned agent binaries for this processor from tests/next_start_loads/agents.json and exit.",
    )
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
    ap.add_argument("--rows", type=Path, metavar="FILE",
                    help="Run only the rows of the table whose requirement stands in this file, one on each line. The "
                         "release takes them in the place of the same rows of an earlier run of the whole table.")
    ap.add_argument("--added-workflow", metavar="NAME.yml",
                    help="This file in .github/workflows is not of the commit: what started the machine put it there. "
                         "The results then name the files of the commit without it.")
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
    if args.rows is not None and args.repeat_without_sandyard is not None:
        ap.error("--rows and --repeat-without-sandyard do not go together")
    if args.out is not None and (why := evidence.bad_place(ROOT, args.out)):
        ap.error(f"--out: {why}")
    # Before the table is read and anything is built, because the results are about these files and no others.
    tree = tests_tree(added_workflow=args.added_workflow)
    if args.added_workflow is not None and not tree:
        ap.error(f"--added-workflow: .github/workflows/{args.added_workflow} is not in the commit here, or a file differs from it")
    # Pick processor and switch once for the whole run.
    system_info = detect_system()
    _pretty, os_id, _os_version_id, _kernel, host_arch = system_info
    if args.prepare_agents:
        prepared = prepare_agents(host_arch)
        for agent, path in sorted(prepared.items()):
            print(f"{agent} ({host_arch}): {path}")
        return 0
    if args.out is None:
        args.out = DEFAULT_RESULTS if args.repeat_without_sandyard is None else REPEATED_RESULTS

    rows = load_table(args.table)
    if args.list:
        # Checking actual test names still requires compiled test binaries.
        missing = [need for need in NEEDED_PROGRAMS
                   if need.name in ("cargo", "rustc") and not program_is_there(need)]
    else:
        missing = missing_needed_programs(rows, os_id, args.archive)
    if missing:
        print(format_missing_programs(missing, os_id), file=sys.stderr)
        return 2

    if args.list:  # this is no evidence, and takes what is built already
        try:
            return check_list(rows, build_tests(arch=host_arch)[0])
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"Could not build the test programs: {error}", file=sys.stderr)
            return 2
    if (ROOT / "target").is_symlink():
        print(f"{ROOT / 'target'} is a link. A run builds only in a folder of this checkout.", file=sys.stderr)
        return 2
    with own_folder() as own:
        return build_and_check(args, rows, own, tree=tree, system_info=system_info)


def build_and_check(args: argparse.Namespace, rows: list[tuple[str, str, set[str]]], own: Path, *, tree: str,
                    system_info: tuple[str, str, str, str, str]) -> int:
    """Builds in the folder of this run, installs the archive and runs the rows."""
    host_arch = system_info[4]
    try:
        source = pinned_source(own, tree, args.added_workflow)
        bins, debug_dir = build_tests(arch=host_arch, source=source, own=own)
    except (OSError, subprocess.CalledProcessError, evidence.Unknown) as error:
        print(f"Could not build the test programs: {error}", file=sys.stderr)
        return 2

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

    if args.rows is not None:
        rows, missing = named_rows(rows, args.rows)
        if missing or not rows:
            print(f"The table has no such row: {'; '.join(missing) or 'none was named'}", file=sys.stderr)
            return 2

    if not tree:
        print("The files here are not exactly those of a commit, so these results count for no release.", flush=True)
    args.out.unlink(missing_ok=True)
    (ROOT / "target" / "tmp").mkdir(parents=True, exist_ok=True)
    expected_full_source: str | None = None
    if args.archive is None:
        archive = build_archive(own, arch=host_arch, source=source)
        if (source / ".git").exists():
            said = run(["sh", "packaging/archive.sh", "--source"], check=False, capture=True, cwd=source)
            if said.returncode == 0 and SOURCE_FULL_HEX_RE.fullmatch(said.stdout.strip()):
                expected_full_source = said.stdout.strip()
    else:
        archive = args.archive.resolve()
    if tests_tree(added_workflow=args.added_workflow) != tree:
        print("The files here became others while the programs were built. Nothing was installed.", file=sys.stderr)
        return 2
    # Read before the installation, so that a mistake there cannot change what counts as the archive.
    try:
        sums = archive_sums(archive)
    except measure.Unreadable as error:
        print(str(error), file=sys.stderr)
        return 2
    arm64_build_info: dict[str, str] | None = None
    if host_arch == "aarch64" or "aarch64" in archive.name:
        try:
            arm64_build_info = verify_arm64_build_info(
                archive, sums["archive"], expected_source=expected_full_source
            )
        except ValueError as err:
            print(f"ERROR: {err}", file=sys.stderr)
            return 1
    installer_path = installer_for_archive(archive, arch=host_arch) if arm64_build_info is not None else None
    programs = install_from_archive(archive, arch=host_arch)
    for name, installed in zip(("sandyard", "sandyard-wall"), programs):
        if sha256(installed) != sums[name]:
            print(f"The installed {name} is not the one of the archive.", file=sys.stderr)
            return 1
    if arm64_build_info is not None:
        _ver, installed_source = read_sandyard_version(programs[0])
        if not installed_source:
            print(f"ERROR: could not read source from {programs[0]} --version.", file=sys.stderr)
            return 1
        try:
            verify_arm64_build_info(archive, sums["archive"], expected_source=installed_source)
        except ValueError as err:
            print(f"ERROR: {err}", file=sys.stderr)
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
                return check_installed(
                    args, rows, bins, debug_dir, originals, programs, sums["archive"], starts,
                    tree=tree, system_info=system_info, installer=installer_path,
                )
            finally:
                for name in ("sandyard", "sandyard-wall"):
                    original = originals / name
                    if original.exists():
                        original.replace(debug_dir / name)
    finally:
        starts.close()


def check_installed(args: argparse.Namespace, rows: list[tuple[str, str, set[str]]],
                    bins: dict[str, Path], debug_dir: Path, originals: Path,
                    programs: tuple[Path, Path, Path, Path], archive_sum: str, starts: Starts,
                    *, tree: str, system_info: tuple[str, str, str, str, str] | None = None,
                    installer: Path | None = None) -> int:
    """Runs the rows with the installed programs. `tree` names the files from before the build, or is empty."""
    sandyard, wall, nono, pixi = programs
    pretty, os_id, os_version_id, kernel, arch = system_info or detect_system()
    # Ubuntu's setup installs the rule and the helper. On Arch and Debian it does nothing, the
    # helper beside the installed program counts, and the empty-home install test needs the
    # user's systemd session before it runs.
    on_ubuntu = not is_arch_system(os_id) and not is_debian_system(os_id)
    door_helper = door_helper_for_system(os_id, wall)
    sum_s, sum_w = place_and_verify(sandyard, wall, debug_dir)
    sandyard_version, sandyard_source = read_sandyard_version(sandyard)
    if not sandyard_version or not sandyard_source:
        print(
            f"ERROR: could not read version and source from {sandyard} --version "
            f"(got version={sandyard_version!r}, source={sandyard_source!r}).",
            file=sys.stderr,
        )
        return 2
    try:
        verify_test_launcher_matches_archive(originals / "sandyard", sandyard, expected_arch=arch)
    except ValueError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 1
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
                                expect_desktop=expect_desktop, login_marker_log=active_login_marker_log,
                                arch=arch, installer=installer)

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
        programs = name_programs(starts.end(), known, exe.name, exe_sums[exe], stand_ins_of(item))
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
    if sandyard_source:
        payload["source"] = sandyard_source
    # packaging/release.py takes these results for a later commit too when the tests are the same there.
    # Many tests read files from here while they run, so these must still be the ones from before the build.
    same_files = tests_tree(added_workflow=args.added_workflow) == tree
    payload["tests_tree"] = tree if same_files else ""
    if args.rows is not None:
        payload["some_rows"] = True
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
        failed_row = row["result"] in ("failed", "skipped")
        shown = "FAILED" if failed_row and len(status) > 22 else status[:22]
        print(f"{req[:60]:<60} | {t_col[:45]:<45} | {shown:<22} | {secs:5.1f}s" + (f" | {built}" if built else ""))
        if failed_row and row["detail"] not in shown:
            print(f"    {row['detail']}")
        for missed in row.get("not_shown", []):
            print(f"    {NOT_SHOWN}{missed}")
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
    if not same_files:
        print("The files here became others during the run, so these results count for no release.", file=sys.stderr)
    return 0 if failed == 0 and not unclear and same_files else 1


if __name__ == "__main__":
    raise SystemExit(main())
