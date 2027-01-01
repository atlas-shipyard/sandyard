#!/usr/bin/env python3
"""Build a verified Sandyard release archive and write the release page.

The version comes from one place, the package version in Cargo.toml of the commit that is built.

Between two releases it is the coming one with `-dev`, such as 1.2.0-dev, and nothing is released from
there. The commit that is released changes only these lines, and it comes before all release tests:

  - `-dev` goes in every line that `git grep -n -F 1.2.0-dev` finds: in Cargo.toml, Cargo.lock, README.md,
    docs/design.md, docs/threat-model.md, docs/index.html (3 lines) and docs/_layouts/default.html (2).
  - ` (unreleased)` goes from the top section of CHANGELOG.md.

The next change after the release puts a new section with ` (unreleased)` on top of CHANGELOG.md and its
number with `-dev` in the same places. The test `docs::the_version_says_whether_it_is_released` is red
until these lines fit together.

Pass `--auto` once per tested system (default: one file, `<repo>/target/release-results.json`),
and `--session` for JSON result files written by `tests/release/debian_session.py after-restart`.
An ordinary release needs the results of every supported system and both Debian 13 session checks.
Only a rehearsal gives a page with fewer. A fast release may leave the session checks out, and then its page says so.

The results do not have to be from the commit that is released. They count for it as long as the program is
built from the same files and only pages or single tests have changed since. packaging/evidence.py has this
rule, and this script refuses every result that does not count by it. So after a change:

  1. python3 packaging/evidence.py OLD --rows target/again.txt
     OLD is the commit of the results. It says what has to run again. Only with exit code 3 is that a part, and
     only then the file with its rows is there. With 4 everything runs again, without --rows.
  2. Commit first, then on each system: tests/release/run.py --archive ARCHIVE --rows target/again.txt --out target/again.json
     The archive is the one that was tested: the new commit gives the same bytes.
     When what starts the machine puts a workflow of its own beside those of the commit, name it with
     --added-workflow NAME.yml, there and in the first run. Without that no result counts for any commit.
  3. Give target/again.json here with one more --auto, beside the first results of that system. Its rows take the place of
     the old ones. The rows of the Arm64 server go in the same way, beside --arm64.

A red row can be repeated in the same way, once. The release page then names it with both ends. A second
repeat of a row while nothing has changed for it is refused: a test that passes at the third try shows nothing.

With `--arm64 DAY` the release also gets the archive for Arm64 and the installer that accepts both
kinds of computer. DAY is the folder with the results of the test day on the Arm64 server: one folder
for each step in ARM64_STEPS, with its end.json. `--arm64-person` is the file of the person checks
made there. Without `--arm64` nothing for Arm64 is built, and the files for PCs are the same either way.

A sentence on a page that needs a result of that server stands there as an open place:

  [OPEN arm64 07-yard: One yard went from its start to `land` there.]

The word after `arm64` is the step whose result closes it, or `all` for the whole day. To close it,
take the brackets and the words before the colon away and correct the sentence. No release is made
while one is open, with or without `--arm64`. `release.py --open-places` lists them.

Never tags, never pushes, and never publishes a GitHub release.

Exit codes:
  0  Everything is shown and target/release/ was written.
  1  Refused or failed validation; nothing was written.
  2  Invalid command-line arguments.
  3  target/release/ was written, but one or more person checks are "not tested".
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
import getpass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib


def _load_sibling(mod_name: str, filename: str):
    path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = sys.modules[mod_name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


evidence = _load_sibling("sandyard_evidence", "evidence.py")
first_try_judge = _load_sibling("sandyard_first_try_judge", "first_try_judge.py")
FIRST_TRY_INVALIDATING_FILES = (
    "docs/install.md",
    "packaging/install.sh",
    "packaging/first_try.py",
    "packaging/first_try_judge.py",
)
FIRST_TRY_MAX_AGE_DAYS = 3
LAST_FULL_RELEASE_FILE = "packaging/last-full-release.txt"
# The fast gate is authorized only for 0.7.x and 0.8.x (building on full release 0.6.0); 0.9.0 is the next full milestone release.
FAST_ALLOWED_MINORS: dict[tuple[int, int], str] = {
    (0, 7): "0.6.0",
    (0, 8): "0.6.0",
}
GATE_MODEL_FAMILIES: tuple[str, ...] = ("claude", "gpt", "gemini", "grok")
FAST_UBUNTU_SLOTS = ("ubuntu-24.04", "ubuntu-26.04")
MEASURE_SYSTEMS: tuple[str, ...] = (
    "arch",
    "debian-13-desktop",
    "debian-13-server",
    "ubuntu-24.04",
    "ubuntu-26.04",
)
FAST_FIRST_TRY_ORDER: tuple[tuple[str, str], ...] = (
    ("arch", "Arch (official image)"),
    ("debian-13-desktop", "Debian 13 (desktop, from server image)"),
    ("debian-13", "Debian 13 (server)"),
    ("ubuntu-24.04", "Ubuntu 24.04"),
    ("ubuntu-26.04", "Ubuntu 26.04"),
)

# Narrow list of ordinary program files (with one word why); pages sit outside program-files.txt.
# Every other file in packaging/program-files.txt counts as protected.
FAST_ORDINARY_PROGRAM_FILES: dict[str, str] = {
    "LICENSE": "notice",
}

# Start-time and idle-memory files: changing any of these (or a directory split
# under <stem>/) requires judged tests/release/measure.py results for this commit across all five systems.
# Cargo.toml and Cargo.lock stand here, but a version-only bump does not.
FAST_MEASURE_PATHS: tuple[str, ...] = (
    "Cargo.lock",
    "Cargo.toml",
    "build.rs",
    "packaging/apparmor/sandyard",
    "rust-toolchain.toml",
    "src/budget.rs",
    "src/check.rs",
    "src/folders.rs",
    "src/memory.rs",
    "src/nono.rs",
    "src/reserve.rs",
    "src/rules.rs",
    "src/run.rs",
    "src/service.rs",
    "src/starter.rs",
    "src/supervisor.rs",
    "src/types.rs",
    "src/wall.rs",
    "src/yards.rs",
)
MEASURE_START_REQ = "A quick start adds at most 0.4s typical and 0.5s at 95th percentile"
MEASURE_MEMORY_REQ = "Idle memory after 30 seconds is at most 45 MiB"
CARGO_VERSION_LINE_RE = re.compile(r'^version = "[0-9]+\.[0-9]+\.[0-9]+(?:-dev)?"$')
VERSION_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)$")

ARCHIVE_NAME = "sandyard-x86_64-linux.tar.gz"
CHECKSUM_NAME = f"{ARCHIVE_NAME}.sha256"
ARM64_ARCHIVE_NAME = "sandyard-aarch64-linux.tar.gz"
ARM64_CHECKSUM_NAME = f"{ARM64_ARCHIVE_NAME}.sha256"
INSTALL_SCRIPT_NAME = "install.sh"
INSTALL_CHECKSUM_NAME = f"{INSTALL_SCRIPT_NAME}.sha256"
SOURCE_NAME = "release-source.json"
# What tests/release/run.py writes for a test whose start counts: the program of the archive, only a wall helper,
# no Sandyard at all, or the test program itself under another name. Everything else is refused.
COUNTED_STARTS = ("archive", "wall_only", "none", "test_program")
SOURCE_KEYS = ("commit", "version", "archive_sha256", "tree", "source")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
UTC_TIME_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
# What `sandyard --version` prints of the checksum of the source.
SOURCE_PREFIX_RE = re.compile(r"^[0-9a-f]{12}$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
DOCS_URL = "https://github.com/atlas-shipyard/sandyard/blob/main/docs/"
README_URL = "https://github.com/atlas-shipyard/sandyard/blob/main/README.md"
# The same line as in README.md.
INSTALL_COMMAND = (
    "curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh"
    " -o install.sh && sh install.sh"
)
TABLE_WORDS = (
    "Words in the table: a **preset** is the built-in setup for one agent, with its servers and locked files. "
    "A **route** is an address in the yard through which Sandyard adds a stored key or checks a push; the key stays outside. "
    "A **live yard** was started with `--live`, so that `sandyard allow` can open a server while it runs. "
    "The **walls** are the protections around a yard, and **nono** is the sandbox program that is one of them. "
    "A **delivery** is what `sandyard sync` sends into a running yard."
)
EXPECTED_ARCHIVE_MEMBERS = (
    "LICENSE",
    "README.md",
    "THIRD-PARTY-LICENSES.txt",
    "nono-needed",
    "pixi-needed",
    "sandyard",
    "sandyard-wall",
)
ARM64_NONO_SHA256 = "60bcd7192048e11ea586064e3d2c7cb224a1502b3c99387849ec5b4ab0963b20"
ARM64_PIXI_SHA256 = "39a8fd90434903cf8f6cdab1542129054071e9879eec0e88223c91fcc2f13ec0"
ELF_EM_X86_64 = 62
ELF_EM_AARCH64 = 183
ARM64_SWITCH_ENV = "SANDYARD_ARM64_SUPPORTED"
ARM64_SWITCH_ON_MARK = b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1\0"
ARM64_SWITCH_OFF_MARK = b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=0\0"
ARM64_SWITCH_MARKERS = (
    ARM64_SWITCH_ON_MARK,
    b"SANDYARD_ARM64_SUPPORTED=1",
)
ARM64_INSTALLER_REFUSAL = "Arm64 Linux is not supported in this build"
ARM64_MACHINE = "Google Cloud c4a-standard-8"
# The steps of the test day on the Arm64 server, and what each one shows. All must be there and green.
ARM64_STEPS = {
    "01-machine": "the server is a 64-bit Arm64 computer with Ubuntu 24.04 and memory pages of 4 KiB",
    "02-packages": "the packages of the install page are there",
    "03-code": "the released commit and the pinned programs",
    "04-archive": "the archive of this release",
    "05-refuse": "the installer of an ordinary build refuses the server and leaves nothing",
    "06-install": "installation, `sandyard setup` and `sandyard check`",
    "07-yard": "one yard from its start to `sandyard land`",
    "08-prove": "`sandyard prove`",
    "09-table": "every automated requirement",
    "10-presets": "an agent cannot change what its next start loads, with each preset",
    "11-measure": "start time and idle memory, measured and not judged",
    "12-night-prepare": "the yards for the two agents",
    "13-real-work": "real work of Claude Code and Codex",
    "14-night": "eight hours without a person",
    "15-sign-out": "both agents are signed out and no sign-in is left",
    "16-logout": "a yard after the last logout",
    "17-after-restart": "yards after a restart of the server",
    "18-end": "the last look at the server",
}
# Nobody watches the host of a rented server, so these numbers are reported and never "passed".
ARM64_ONLY_MEASURED = "11-measure"
ARM64_ALL_STEPS = "all"
# On a page with both: the table and its list are about the PCs, and each has its own counts.
ARM64_ONLY_PCS = "These are the results on PCs (`x86_64`)."
# The heading of docs/install.md under which the pages offer Arm64.
ARM64_PAGE = "docs/install.md"
ARM64_HEADING = "## On an Arm64 server"
# What people read as a page.
PAGE_ENDS = (".md", ".html", ".htm")
OPEN_PLACE_RE = re.compile(r"\[OPEN arm64 ([a-z0-9-]+): ((?:[^\[\]]|\[[^\[\]]*\])+)\]")
# Everything that looks like one, so that a mistake in writing it cannot hide it.
OPEN_WORD_RE = re.compile(r"\[\s*(?i:open)\b[^\]]{0,40}?(?i:arm)|\bOPEN[\s_:-]+(?i:arm)")
TRIAL_BUILD_MARKER = b"SANDYARD_PRIVATE_TRIAL_BUILD_DO_NOT_RELEASE"
TRIAL_FEATURE = "model-trial"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_RE = re.compile(
    r"gh[pousr]_[a-zA-Z0-9]{16,}|"
    r"(?:github_pat_|sk-|xox[baprs]-|glpat-)[a-zA-Z0-9_-]{16,}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----"
)
HOME_PATH_RE = re.compile(r"(?<![\w.])/(?:home|Users|root)/[^\s)`\"']+")
EXEMPT_SYSTEM_WORDS = frozenset({"sandyard", "ubuntu", "arch", "omarchy", "debian", "linux", "root"})

# Canonical supported-system slots for multi-system release pages: (system_key, required_kind, label).
SUPPORTED_SYSTEM_SLOTS: tuple[tuple[str, str | None, str], ...] = (
    ("arch", None, "Arch"),
    ("debian-13", "desktop", "Debian 13 (desktop)"),
    ("debian-13", "server", "Debian 13 (server)"),
    ("ubuntu-24.04", None, "Ubuntu 24.04"),
    ("ubuntu-26.04", None, "Ubuntu 26.04"),
)
# Canonical display order for automated suites on the release page:
# (system_key, required_kind, label, always_list). Omarchy is listed only when its own evidence is supplied.
# Whether the program supports a system is another question: see SUPPORTED_ON_PCS.
PAGE_SYSTEM_SLOTS: tuple[tuple[str, str | None, str, bool], ...] = (
    ("arch", None, "Arch", True),
    ("omarchy", None, "Omarchy", False),
    ("debian-13", "desktop", "Debian 13 (desktop)", True),
    ("debian-13", "server", "Debian 13 (server)", True),
    ("ubuntu-24.04", None, "Ubuntu 24.04", True),
    ("ubuntu-26.04", None, "Ubuntu 26.04", True),
)
# What src/check.rs accepts on a PC, in the words of the page. Evidence does not change this list. Right below it the
# page names the systems of PAGE_SYSTEM_SLOTS that were not tried for the release.
SUPPORTED_ON_PCS = "Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04"
SUPPORTED_LINE = f"- **Supported systems:** 64-bit PC Linux (`x86_64`) on {SUPPORTED_ON_PCS}"
# The whole line, so that no word in it can say more than what is supported.
SUPPORTED_LINE_RE = re.compile(
    re.escape(SUPPORTED_LINE)
    + r"(?:, and Ubuntu 24\.04 on 64-bit Arm64 \(`aarch64`\), see \[Arm64\]\(#arm64\))? "
    r"\(with `bubblewrap`, Git 2\.43 or newer, `systemd --user`, pinned `nono` \S+, and pinned `pixi` \S+\)\."
)
NOT_TRIED_START = "- **Supported, but not tried for this release:** "
SESSION_SCRIPT_PATH = "tests/release/debian_session.py"
SESSION_REQUIRED_CHECKS = ("logout", "linger", "restart", "encryption")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INCOMPLETE = 3
EXIT_REHEARSAL = 4

KNOWN_LIMITS: tuple[tuple[str, str, str], ...] = (
    (
        "A mistake in the Linux kernel",
        "limits.md#1-a-mistake-in-the-linux-kernel",
        "Every yard shares the host Linux kernel; a yard is not a virtual machine.",
    ),
    (
        "Other programs of your own account",
        "limits.md#2-other-programs-of-your-own-account",
        "Other programs running outside a yard under your user account can reach into it, its gateway, its secret store, and its published loopback ports.",
    ),
    (
        "The agent's sign-in lives inside the yard",
        "limits.md#3-the-agents-sign-in-lives-inside-the-yard",
        "Subscription sign-ins stay inside each yard, where the agent can read them; service-bound API keys and the GitHub App key stay outside every yard.",
    ),
    (
        "Data can leave through an allowed server",
        "limits.md#4-data-can-leave-through-an-allowed-server",
        "The server list does not mean only these sites; allowed CONNECT connections are not decrypted or inspected beyond the opening check. A yard gets your current branch with its whole history, so the agent can read and send any file from an earlier commit, even one you deleted since.",
    ),
    (
        "A key or login can do all that it allows",
        "limits.md#5-a-key-or-login-can-do-all-that-it-allows",
        "Any key route or credential granted to a yard can still be misused within everything its binding or account permits.",
    ),
    (
        "Organization rules for Claude Code still apply",
        "limits.md#6-organization-rules-for-claude-code-still-apply",
        "Remote organization policies take precedence over command-line flags.",
    ),
    (
        "Resumed sessions and writable agent folders",
        "limits.md#7-resumed-sessions-and-writable-agent-folders",
        "State kept in writable agent folders carries over between runs in the same yard.",
    ),
    (
        "32-bit programs and what the network filter checks",
        "limits.md#8-32-bit-programs-and-what-the-network-filter-checks",
        "64-bit x86_64 Linux only; the network filter inspects only the start of a connection.",
    ),
    (
        "Accounts and services tested",
        "limits.md#9-accounts-and-services-tested",
        "Real Claude and ChatGPT subscriptions were tried in version 0.1, which was never released; no version was released before 0.5.0. What this version was tried with stands in the results above. Grok Build and OMP have not been tried with a real account, and the API-key routes were tested only against local stand-ins.",
    ),
    (
        "Starting Sandyard inside another sandbox",
        "limits.md#10-starting-sandyard-inside-another-sandbox",
        "Must start from an ordinary host terminal, not inside another sandbox or container.",
    ),
    (
        "Pushing to GitHub and repository rules",
        "limits.md#11-pushing-to-github-and-repository-rules",
        "Tried against the real GitHub with one private test repository only; protected branches stay put only when GitHub's active ruleset restricts updates without App bypass.",
    ),
    (
        "Published ports on loopback",
        "limits.md#12-published-ports-on-loopback",
        "Any program on this computer (including other users' programs on a shared host) can connect to a published loopback port.",
    ),
    (
        "Read-only folders and `-e` variables",
        "limits.md#13-read-only-folders-and--e-variables",
        "The agent reads everything in a `--read-only` folder; `-e` values appear on bubblewrap's command line and are never for secrets.",
    ),
    (
        "Looking in, detaching, and terminal output",
        "limits.md#14-looking-in-detaching-and-terminal-output",
        "`exec` and `shell` share the agent's user and trust level; output is filtered even when redirected, and attach replays at most 256 KiB.",
    ),
    (
        "What `pixi` does not solve",
        "limits.md#15-what-pixi-does-not-solve",
        "`pixi` does not provide root or system packages, and does not enable system services, Docker, or packages absent from conda-forge. "
        "Programs that need named sockets of their own work only in non-OMP yards on Arch with a tried kernel.",
    ),
    (
        "Checkpoints and live server rules",
        "limits.md#16-checkpoints-and-live-server-rules",
        "Checkpoints cover only the project copy of a stopped yard. `sandyard deny` does not close a key route or the push route. A denied server stays excluded across restarts.",
    ),
    (
        "Other practical limits",
        "limits.md#other-practical-limits",
        "Landed code runs normally outside the yard, disk reserve is an early stop rather than a hard quota, "
        "nono uses space in `/tmp`, mounted tool folders reflect new submounts, and local Unix sockets stay "
        "blocked, except a yard's own sockets in non-OMP yards on Arch with a tried kernel.",
    ),
)

# Only on the page of a release with Arm64.
ARM64_LIMIT = (
    "On Arm64",
    "limits.md#on-arm64",
    "Only Ubuntu 24.04 with memory pages of 4 KiB, tested on one kind of rented server; "
    "32-bit programs do not run there, and ten yards with real agents at once were not tried.",
)

PERSON_TOP_KEYS = frozenset({"rows", "sign_in_renewal"})
PERSON_ROW_KEYS = frozenset(
    {"requirement", "result", "date", "machine", "checksum", "wall_checksum", "seen", "reason"}
)


class ReleaseError(Exception):
    """Refusal or validation error with one or more concrete reasons."""

    def __init__(self, problems: list[str] | str) -> None:
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("\n".join(self.problems))


@dataclass(frozen=True)
class OsInfo:
    pretty: str
    os_id: str
    version_id: str
    kernel: str
    arch: str

    @property
    def is_ubuntu_24_04(self) -> bool:
        return self.os_id == "ubuntu" and self.version_id == "24.04"


@dataclass(frozen=True)
class Requirement:
    text: str
    tests: tuple[str, ...]
    needs_person: bool
    person_note: str
    # From the tag `cases:N`: each test is a counted case. 0 for every other row.
    cases: int = 0


def page_name(version: str) -> str:
    return f"release-v{version}.md"


@dataclass(frozen=True)
class BuiltArchive:
    commit: str
    archive_bytes: bytes
    checksum_bytes: bytes
    archive_sha256: str
    sandyard_sha256: str
    sandyard_wall_sha256: str
    nono_version: str
    nono_sha256: str
    pixi_version: str
    pixi_sha256: str
    # The checksum of the files that it is built from.
    source: str = ""


@dataclass(frozen=True)
class RowEnd:
    """How one run of a row ended."""

    time: str
    result: str
    # The Git tree with the tests that ran.
    tests_tree: str


@dataclass(frozen=True)
class AutoResults:
    system: str
    kernel: str
    time: str
    sandyard_sha256: str
    sandyard_wall_sha256: str
    rows: dict[str, dict[str, object]]
    archive_sha256: str = ""
    os_id: str = ""
    os_version_id: str = ""
    desktop_check: str = ""
    source: str = ""
    version: str = ""
    arch: str = ""
    # The Git tree with the tests that ran.
    tests_tree: str = ""
    # Only the rows that had to run again.
    some_rows: bool = False
    # Every end of the rows that ran again, the first one first. Only with_repeated_rows writes this.
    ends: dict[str, tuple[RowEnd, ...]] = field(default_factory=dict)

    def tree_of(self, requirement: str) -> str:
        """The Git tree with the tests from which the result of this row is."""
        return self.ends[requirement][-1].tests_tree if requirement in self.ends else self.tests_tree


@dataclass(frozen=True)
class Arm64Day:
    """What the test day on the Arm64 server has shown."""

    auto: AutoResults
    install_sha256: str
    numbers: str
    repeated: tuple[str, ...]
    # Empty on a real day. Otherwise the word with which the results call themselves made up or a rehearsal.
    made_up: str


@dataclass(frozen=True)
class Arm64Release:
    built: BuiltArchive
    day: Arm64Day
    person: PersonResults
    not_tested: tuple[str, ...]


@dataclass(frozen=True)
class SessionResults:
    script: str
    result: str
    system: str
    os_id: str
    os_version_id: str
    kind: str
    kernel: str
    time: str
    version: str
    source: str
    sandyard_sha256: str
    sandyard_wall_sha256: str
    checks: tuple[str, ...]
    tests_tree: str = ""
    archive_sha256: str = ""


@dataclass(frozen=True)
class GateCiRun:
    system: str
    commit: str
    result: str
    passed: int
    failed: int
    output_sha256: str
    steps: tuple[str, ...]
    # The steps of each part, when the run was split into parts. None for one whole run of ci.yml.
    parts: dict[str, tuple[str, ...]] | None = None
    # When set, this entry is the whole green check of that earlier commit, and `parts` are of `commit`.
    from_commit: str = ""
    # The parts of the earlier six-part check, when that check was split. None for one whole job of M.
    from_parts: dict[str, tuple[str, ...]] | None = None


@dataclass(frozen=True)
class GateReading:
    family: str
    commit: str
    verdict: str
    report_sha256: str


@dataclass(frozen=True)
class GateResults:
    ci: dict[str, GateCiRun]
    writer_family: str
    readings: tuple[GateReading, ...]


@dataclass(frozen=True)
class MeasureResults:
    system: str
    arch: str
    source_tree: str
    commit: str
    archive_sha256: str
    sandyard_sha256: str
    wall_sha256: str
    wanted_problems: tuple[str, ...]
    start_verdict: str
    memory_verdict: str
    start_numbers: tuple[str, ...]
    memory_numbers: tuple[str, ...]
    start_exceeded: tuple[str, ...]
    memory_exceeded: tuple[str, ...]
    start_problems: tuple[str, ...]
    memory_problems: tuple[str, ...]
    old_commit: str = ""
    old_archive_sha256: str = ""


def load_release_run():
    """Load tests/release/run.py so NOT_ON_* and *_TEST_COUNTERPARTS live in one place."""
    existing = sys.modules.get("sandyard_release_run")
    if existing is not None:
        return existing
    run_path = Path(__file__).resolve().parents[1] / "tests" / "release" / "run.py"
    spec = importlib.util.spec_from_file_location("sandyard_release_run", run_path)
    if spec is None or spec.loader is None:
        raise ReleaseError(f"Could not load {run_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["sandyard_release_run"] = mod
    spec.loader.exec_module(mod)
    return mod


# The short name of a system in the result column of the page.
SYSTEM_FAMILY_NAMES = {"arch": "Arch", "omarchy": "Omarchy", "debian": "Debian 13", "ubuntu": "Ubuntu"}


def system_key_for(os_id: str, os_version_id: str) -> str | None:
    if os_id == "arch":
        return "arch"
    if os_id == "omarchy":
        return "omarchy"
    if os_id == "debian" and os_version_id == "13":
        return "debian-13"
    if os_id == "ubuntu" and os_version_id == "24.04":
        return "ubuntu-24.04"
    if os_id == "ubuntu" and os_version_id == "26.04":
        return "ubuntu-26.04"
    return None


def auto_system_key(auto: AutoResults) -> str | None:
    if auto.os_id == "arch" and auto.system.strip().lower().startswith("omarchy"):
        return "omarchy"
    return system_key_for(auto.os_id, auto.os_version_id) if auto.os_id else None


def family_name_for(auto: AutoResults) -> str:
    if auto_system_key(auto) == "omarchy":
        return SYSTEM_FAMILY_NAMES["omarchy"]
    return SYSTEM_FAMILY_NAMES[auto.os_id]


def kind_for(desktop_check: str) -> str | None:
    if desktop_check == "desktop checked":
        return "desktop"
    if desktop_check == "desktop not checked":
        return "server"
    return None


def slot_label(sys_key: str, kind: str) -> str:
    if sys_key == "arch":
        return "Arch"
    if sys_key == "omarchy":
        return "Omarchy"
    if sys_key == "debian-13":
        return "Debian 13 (desktop)" if kind == "desktop" else "Debian 13 (server)"
    if sys_key == "ubuntu-24.04":
        return "Ubuntu 24.04"
    if sys_key == "ubuntu-26.04":
        return "Ubuntu 26.04"
    return sys_key


def labels_in(text: str) -> set[str]:
    """The systems that free words name, such as the computer of a person check, by their labels on the page."""
    low = text.lower()
    found = set()
    if re.search(r"\bomarchy\b", low):
        found.add("Omarchy")
    elif re.search(r"\barch\b", low):
        found.add("Arch")
    if re.search(r"\bdebian\b\D*\b13\b", low):
        kinds = [kind for kind in ("desktop", "server") if kind in low]
        found.update(f"Debian 13 ({kind})" for kind in kinds or ("desktop", "server"))
    found.update(f"Ubuntu {number}" for number in re.findall(r"\bubuntu (2[46]\.04)", low))
    return found


def person_machines_of(requirements: Sequence[Requirement], person: PersonResults | None) -> list[str]:
    """The computers on which person checks passed, each once."""
    rows = [person.rows[r.text] for r in requirements if r.needs_person] if person is not None else []
    return list(dict.fromkeys(row.machine for row in rows if row.result == "passed" and row.machine))


def not_tried_line(
    autos: Sequence[AutoResults],
    *,
    sessions: Sequence[SessionResults] = (),
    first_try: dict[str, dict] | None = None,
    gate: GateResults | None = None,
    measures: Sequence[MeasureResults] = (),
    person_machines: Sequence[str] = (),
) -> str | None:
    """The line with the supported systems on which nothing ran for this release, or None when something ran on each."""
    tried = {f"Debian 13 ({sess.kind})" for sess in sessions}
    for auto in autos:
        key = auto_system_key(auto)
        tried |= {slot_label(key, kind_for(auto.desktop_check) or "server")} if key else labels_in(auto.system)
    for name in (*(first_try or ()), *(gate.ci if gate is not None else ()), *(m.system for m in measures)):
        tried.add(_FIRST_TRY_LABEL_BY_KEY.get(name.removesuffix("-server"), name))
    for machine in person_machines:
        tried |= labels_in(machine)
    missing = [label for _key, _kind, label, _always in PAGE_SYSTEM_SLOTS if label not in tried]
    return f"{NOT_TRIED_START}{', '.join(missing)}." if missing else None


def fast_omarchy_line(autos: Sequence[AutoResults], person_machines: Sequence[str]) -> str:
    """What the Fast release section says of Omarchy, which no first try covers."""
    if any(auto_system_key(a) == "omarchy" for a in autos):
        return "- **Omarchy:** Omarchy was tested in the automated suite listed above; the official-image first try used the official Arch Linux cloud image."
    if any("Omarchy" in labels_in(machine) for machine in person_machines):
        return "- **Omarchy:** only person checks ran on Omarchy for this release; the automated suite was not tried on it, and the official-image first try used the official Arch Linux cloud image."
    return "- **Omarchy:** Omarchy itself was not tried for this release; only the official Arch Linux cloud image was tested."


def source_matches(recorded: str, expected: str) -> bool:
    return bool(SOURCE_PREFIX_RE.fullmatch(recorded)) and recorded == expected[:12]


def source_of(repo: Path, commit: str) -> str:
    try:
        return evidence.source_digest(repo, commit)
    except evidence.Unknown as exc:
        raise ReleaseError(f"It is not known what {commit} is built from: {exc}") from exc


# Test files that each kind of release evidence runs. A piece made for an earlier commit counts
# only when these files are the same. Cargo tests of the installed suite are named by the table.
SUITE_RUNNER_FILES: tuple[str, ...] = (
    "tests/release/run.py",
    "tests/release/starts.py",
    "tests/release/user_login.py",
    "tests/release/requirements.tsv",
    "tests/release/measure.py",
    "tests/next_start_loads/agents.json",
    "packaging/evidence.py",
)
SESSION_TEST_FILES: tuple[str, ...] = (
    "tests/release/debian_session.py",
    "packaging/evidence.py",
    "packaging/install.sh",
)
FIRST_TRY_TEST_FILES: tuple[str, ...] = (
    "packaging/first_try.py",
    "packaging/first_try_judge.py",
    "packaging/evidence.py",
    "docs/install.md",
    "docs/going-back.md",
    "packaging/install.sh",
)
MEASURE_TEST_FILES: tuple[str, ...] = (
    "tests/release/measure.py",
    "tests/release/run.py",
    "tests/release/starts.py",
    "tests/release/user_login.py",
    "tests/release/requirements.tsv",
    "tests/next_start_loads/agents.json",
    "tests/start_time.rs",
    "tests/memory.rs",
    "packaging/evidence.py",
)
HELPER_PREFIX = "tests/helpers/"
PUBLIC_RUN_RE = re.compile(r"^[1-9][0-9]{0,19}$")
gate_ci = _load_sibling("sandyard_gate_ci", "gate_ci.py")


def _rev(repo: Path, name: str) -> str:
    try:
        return evidence.git(repo, "rev-parse", "--verify", "--end-of-options", name).decode().strip()
    except evidence.Unknown:
        return ""


def commit_of_tree(repo: Path, tree: str, toward: str) -> str:
    """The commit whose tree is `tree`, preferring an ancestor of `toward`."""
    if not COMMIT_RE.fullmatch(tree):
        return ""
    if _rev(repo, f"{tree}^{{commit}}") == tree and _rev(repo, f"{tree}^{{tree}}"):
        return tree
    try:
        listed = evidence.git(repo, "log", "--all", "--format=%H %T").decode().splitlines()
    except evidence.Unknown:
        return ""
    found = [line.split()[0] for line in listed if line.endswith(f" {tree}") and COMMIT_RE.fullmatch(line.split()[0])]
    for commit in found:
        if commit == toward or _is_ancestor_commit(repo, commit, toward):
            return commit
    for commit in found:
        if related_commits(repo, commit, toward):
            return commit
    return found[0] if found else ""


def _is_ancestor_commit(repo: Path, ancestor: str, descendant: str) -> bool:
    try:
        evidence.git(repo, "merge-base", "--is-ancestor", ancestor, descendant)
        return True
    except evidence.Unknown:
        return False


def first_public_parent(repo: Path, commit: str) -> str:
    """The first parent, which is the parent on the line a release is published from."""
    return _rev(repo, f"{commit}^1")


def related_commits(repo: Path, made: str, released: str) -> bool:
    if made == released:
        return True
    if _is_ancestor_commit(repo, made, released):
        return True
    parent = first_public_parent(repo, made)
    return bool(parent) and parent == first_public_parent(repo, released)


def _entry(repo: Path, commit: str, path: str) -> bytes:
    try:
        return evidence.git(repo, "ls-tree", "-z", "--full-tree", commit, "--", path)
    except evidence.Unknown:
        return b""


def first_changed_path(repo: Path, made: str, released: str, paths: Sequence[str], prefixes: Sequence[str] = ()) -> str:
    for path in paths:
        if _entry(repo, made, path) != _entry(repo, released, path):
            return path
    for prefix in prefixes:
        try:
            before = evidence.git(repo, "ls-tree", "-r", "-z", "--full-tree", made, "--", prefix)
            after = evidence.git(repo, "ls-tree", "-r", "-z", "--full-tree", released, "--", prefix)
        except evidence.Unknown:
            return prefix
        if before != after:
            names_before = {os.fsdecode(item.split(b"\t", 1)[1]) for item in before.split(b"\0") if item}
            names_after = {os.fsdecode(item.split(b"\t", 1)[1]) for item in after.split(b"\0") if item}
            for name in sorted(names_before | names_after):
                if _entry(repo, made, name) != _entry(repo, released, name):
                    return name
            return prefix
    return ""


def suite_test_files(repo: Path, commit: str) -> tuple[str, ...]:
    """Runner files of the installed suite, and each cargo test file named by the table of `commit`."""
    names = list(SUITE_RUNNER_FILES)
    try:
        text = evidence.git(repo, "show", f"{commit}:{evidence.TABLE}").decode("utf-8")
    except evidence.Unknown:
        return tuple(names)
    seen: set[str] = set()
    for line in text.splitlines()[1:]:
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2 or parts[1].startswith("needs a person:"):
            continue
        for test in parts[1].split(","):
            head = test.strip().partition("::")[0]
            if not head or head == "lib" or head in seen:
                continue
            seen.add(head)
            names.append(f"tests/{head}.rs")
            names.append(f"tests/{head}")
    return tuple(names)


def carry_refusal(
    repo: Path,
    kind: str,
    made: str,
    released: str,
    *,
    recorded_archive: str = "",
    built_archive: str = "",
    test_files: Sequence[str] = (),
    prefixes: Sequence[str] = (),
) -> str:
    """Why evidence made for `made` does not count for `released`, naming the first difference, or nothing."""
    if not COMMIT_RE.fullmatch(made) or not _rev(repo, f"{made}^{{commit}}"):
        return f"{kind}: the results do not name the commit they were made for"
    if made == released:
        return ""
    if not related_commits(repo, made, released):
        return (
            f"{kind}: commit {made[:12]} is not an ancestor of {released[:12]}, "
            "and they do not have the same first public parent"
        )
    try:
        digest_made = evidence.source_digest(repo, made)
        digest_released = evidence.source_digest(repo, released)
    except evidence.Unknown as exc:
        return f"{kind}: the program digest is not known ({exc})"
    if digest_made != digest_released:
        return (
            f"{kind}: the program digest differs "
            f"({digest_made[:12]} at {made[:12]}, {digest_released[:12]} at {released[:12]})"
        )
    if recorded_archive and built_archive and recorded_archive != built_archive:
        return f"{kind}: the archive bytes differ"
    if changed := first_changed_path(repo, made, released, test_files, prefixes):
        return f"{kind}: the test files differ: {changed}"
    return ""


@dataclass(frozen=True)
class PersonRow:
    requirement: str
    result: str
    date: str
    machine: str
    checksum: str
    wall_checksum: str
    seen: str


@dataclass(frozen=True)
class PersonResults:
    sign_in_renewal: str
    rows: dict[str, PersonRow]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_env() -> dict[str, str]:
    env = evidence.git_env()
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_COUNT"] = "2"
    env["GIT_CONFIG_KEY_0"] = "maintenance.auto"
    env["GIT_CONFIG_VALUE_0"] = "false"
    env["GIT_CONFIG_KEY_1"] = "gc.auto"
    env["GIT_CONFIG_VALUE_1"] = "0"
    return env


def run_git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        cwd=repo,
        env=git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip()
        raise ReleaseError(f"git {' '.join(args)} failed: {msg}")
    return proc.stdout


def detect_os(os_release: Path = Path("/etc/os-release")) -> OsInfo:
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
    return OsInfo(
        pretty=pretty,
        os_id=os_id,
        version_id=version_id,
        kernel=uname.release,
        arch=uname.machine,
    )


def require_expected_commit(repo: Path, expected: str) -> str:
    """The clean HEAD, only when it is the commit that the maintainer named."""
    if not COMMIT_RE.fullmatch(expected):
        raise ReleaseError(f"--commit needs the full 40-character commit hash, not {expected!r}.")
    commit = require_clean_checkout(repo)
    if commit != expected:
        raise ReleaseError(f"HEAD is {commit}, not the expected commit {expected}.")
    return commit


def release_version(repo: Path, commit: str) -> str:
    """The package version of the commit, when the top section of CHANGELOG.md names the same one."""
    try:
        package = tomllib.loads(run_git(repo, "show", f"{commit}:Cargo.toml"))["package"]["version"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise ReleaseError(f"Cargo.toml of {commit} has no readable package version: {exc}") from exc
    if not isinstance(package, str) or not VERSION_RE.fullmatch(package):
        raise ReleaseError(f"Cargo.toml names the package version {package!r}, not one like 0.5.0.")
    top = next(
        (line for line in run_git(repo, "show", f"{commit}:CHANGELOG.md").splitlines() if line.startswith("## ")),
        None,
    )
    named = top[3:].strip() if top else None
    if named != package:
        raise ReleaseError(
            f"The top section of CHANGELOG.md names {named!r}, and Cargo.toml names the package version {package}."
        )
    return package


def check_no_trial_build_config(repo: Path, commit: str) -> None:
    """Refuse to release any commit that enables the private model-trial feature by default."""
    try:
        manifest = tomllib.loads(run_git(repo, "show", f"{commit}:Cargo.toml"))
    except tomllib.TOMLDecodeError as exc:
        raise ReleaseError(f"Cargo.toml of {commit} is not valid TOML: {exc}") from exc
    features = manifest.get("features")
    if isinstance(features, dict):
        default_features = features.get("default", [])
        if isinstance(default_features, list) and TRIAL_FEATURE in default_features:
            raise ReleaseError(
                f"Refusing to release a private trial build: Cargo.toml enables `{TRIAL_FEATURE}` "
                "in [features].default."
            )
    archive_script = run_git(repo, "show", f"{commit}:packaging/archive.sh")
    if TRIAL_FEATURE in archive_script:
        raise ReleaseError(
            f"Refusing to release a private trial build: packaging/archive.sh references `{TRIAL_FEATURE}`."
        )


REHEARSAL_BANNER = (
    "> **Rehearsal only.** This page was produced in rehearsal mode and is not a published release."
)


def check_page_version(page_text: str, version: str, rehearsal: bool) -> None:
    heading = f"# Sandyard {version}" + (" (rehearsal)" if rehearsal else "")
    first = page_text.split("\n", 1)[0]
    if first != heading:
        raise ReleaseError(f"The release page begins with {first!r}, not {heading!r}.")
    if rehearsal and REHEARSAL_BANNER not in page_text:
        raise ReleaseError("Rehearsal page is missing the rehearsal banner.")
    if not rehearsal and REHEARSAL_BANNER in page_text:
        raise ReleaseError("Non-rehearsal page contains the rehearsal banner.")


def source_text(built: "BuiltArchive", version: str, tree: str) -> str:
    """The small file beside the archive: what was built, and from which source."""
    values = dict(zip(SOURCE_KEYS, (built.commit, version, built.archive_sha256, tree, built.source)))
    return json.dumps(values, indent=2) + "\n"


def require_clean_checkout(repo: Path) -> str:
    status = run_git(repo, "status", "--porcelain", "-uall", "--ignore-submodules=none")
    if status.strip():
        raise ReleaseError(
            "Working tree has uncommitted or untracked changes; run in a clean checkout."
        )
    commit = run_git(repo, "rev-parse", "HEAD").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ReleaseError(f"Unexpected HEAD commit hash: {commit!r}")
    return commit


def load_requirements_text(text: str, label: str) -> list[Requirement]:
    lines = [
        line.rstrip("\n")
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    ]
    if len(lines) < 2:
        raise ReleaseError(f"Requirements table has no rows: {label}")
    rows: list[Requirement] = []
    seen: set[str] = set()
    for line in lines[1:]:
        parts = line.split("\t")
        req = parts[0].strip()
        tests_str = parts[1].strip() if len(parts) > 1 else ""
        if not req:
            raise ReleaseError(f"Empty requirement in {label}")
        if req in seen:
            raise ReleaseError(f"Duplicate requirement in {label}: {req}")
        seen.add(req)
        if tests_str.startswith("needs a person:"):
            note = tests_str.partition(":")[2].strip()
            rows.append(Requirement(text=req, tests=(), needs_person=True, person_note=note))
        else:
            tests = tuple(t.strip() for t in tests_str.split(",") if t.strip())
            if not tests:
                raise ReleaseError(f"Requirement has no test names in {label}: {req}")
            twice = sorted({t for t in tests if tests.count(t) > 1})
            if twice:
                raise ReleaseError(f"Requirement names a test twice in {label}: {', '.join(twice)}: {req}")
            tags = [t.strip() for t in parts[2].split(",")] if len(parts) > 2 else []
            counts = [t.removeprefix("cases:") for t in tags if t.startswith("cases:")]
            if counts and counts != [str(len(tests))]:
                raise ReleaseError(
                    f"Requirement says {', '.join(counts)} cases and names {len(tests)} tests in {label}: {req}"
                )
            cases = len(tests) if counts else 0
            rows.append(Requirement(text=req, tests=tests, needs_person=False, person_note="", cases=cases))
    return rows


def load_requirements(path: Path) -> list[Requirement]:
    if not path.is_file():
        raise ReleaseError(f"Requirements table not found: {path}")
    return load_requirements_text(path.read_text(encoding="utf-8"), str(path))


def load_commit_requirements(repo: Path, commit: str) -> list[Requirement]:
    """Read tests/release/requirements.tsv directly from the candidate commit."""
    text = run_git(repo, "show", f"{commit}:{evidence.TABLE}")
    return load_requirements_text(text, f"{commit[:12]}:{evidence.TABLE}")


def refuse_arm64_switch_env(env: dict[str, str] | os._Environ[str] | None = None) -> None:
    """Refuse to build a release when the Arm64 build switch is turned on in the environment."""
    source = os.environ if env is None else env
    value = source.get(ARM64_SWITCH_ENV, "")
    if value not in ("", "0"):
        raise ReleaseError(
            f"Refusing to build a release with {ARM64_SWITCH_ENV}={value!r}: "
            "Arm64 support stays behind the trial switch and cannot be released yet."
        )


def read_commit_installer(repo: Path, commit: str) -> bytes:
    """Read packaging/install.sh directly from `commit` via git show."""
    proc = subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-C", str(repo), "show", f"{commit}:packaging/{INSTALL_SCRIPT_NAME}"],
        env=git_env(),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ReleaseError(
            f"packaging/{INSTALL_SCRIPT_NAME} not found in commit {commit}: {detail}"
        )
    return proc.stdout


def run_installer_pretended(
    install_bytes: bytes,
    *args: str,
    machine: str = "aarch64",
    pages: int = 4096,
    os_release: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], str, bool]:
    """Run install.sh in an empty throwaway home on a pretended computer, where every download fails.

    Returns how it ended, the words that it gave to curl, and whether it left something in the home.
    """
    with tempfile.TemporaryDirectory(prefix="sandyard-release-installer-") as tmp_dir:
        tmp = Path(tmp_dir)
        home = tmp / "home"
        home.mkdir()
        fake_bin = tmp / "bin"
        fake_bin.mkdir()
        asked = tmp / "asked"
        for name, body in (
            ("uname", f"echo {machine}"),
            ("getconf", f'case "$1" in LONG_BIT) echo 64 ;; PAGESIZE) echo {pages} ;; *) exit 1 ;; esac'),
            ("curl", f'echo "$*" >>{shlex.quote(str(asked))}; exit 22'),
        ):
            (fake_bin / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
            (fake_bin / name).chmod(0o755)
        if os_release is not None:
            line = b"\nos_release=/etc/os-release\n"
            if install_bytes.count(line) != 1:
                raise ReleaseError(f"Expected exactly one os_release line in {INSTALL_SCRIPT_NAME}.")
            system = tmp / "os-release"
            system.write_text(os_release, encoding="utf-8")
            install_bytes = install_bytes.replace(line, f"\nos_release={shlex.quote(str(system))}\n".encode())
        script = tmp / INSTALL_SCRIPT_NAME
        script.write_bytes(install_bytes)
        env = {
            "HOME": str(home),
            "PATH": f"{fake_bin}:/usr/bin:/bin",
            "XDG_DATA_HOME": str(home / "data"),
            "LC_ALL": "C",
        }
        try:
            proc = subprocess.run(
                ["/bin/sh", str(script), *(arg.replace("TMP", str(tmp)) for arg in args)],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ReleaseError(
                f"Refusing to release: {INSTALL_SCRIPT_NAME} timed out during Arm64 refusal check."
            ) from exc
        return proc, asked.read_text(encoding="utf-8") if asked.exists() else "", any(home.iterdir())


def refuse_arm64_switch_installer(install_bytes: bytes) -> None:
    """Run install.sh in an empty throwaway home with pretended uname -m=aarch64 and demand Arm64 refusal."""
    proc, _asked, left = run_installer_pretended(install_bytes, "TMP/nonexistent-archive.tar.gz")
    if proc.returncode == 0 or ARM64_INSTALLER_REFUSAL not in proc.stderr:
        snippet = (proc.stderr or proc.stdout).strip().splitlines()[:3]
        raise ReleaseError(
            f"Refusing to release: {INSTALL_SCRIPT_NAME} did not refuse Arm64 Linux with "
            f"{ARM64_INSTALLER_REFUSAL!r} (rc={proc.returncode}, output={' | '.join(snippet)!r})."
        )
    if left:
        raise ReleaseError(
            f"Refusing to release: {INSTALL_SCRIPT_NAME} wrote files into HOME during Arm64 refusal check."
        )


UBUNTU_2404 = 'ID=ubuntu\nVERSION_ID="24.04"\n'


def installer_for_both(install_bytes: bytes) -> bytes:
    """The installer of a release with Arm64: that of the commit with its one switch turned on."""
    off, on = b"\narm64_supported=0\n", b"\narm64_supported=1\n"
    if install_bytes.count(b"arm64_supported=") != 1 or install_bytes.count(off) != 1:
        raise ReleaseError(f"Expected exactly one arm64_supported=0 line in packaging/{INSTALL_SCRIPT_NAME}.")
    return install_bytes.replace(off, on)


def check_installer_for_both(install_bytes: bytes) -> None:
    """Demand that each kind of computer gets its own archive, and that every other Arm64 system is refused."""
    problems: list[str] = []
    for machine, name in (("aarch64", ARM64_ARCHIVE_NAME), ("x86_64", ARCHIVE_NAME)):
        proc, asked, left = run_installer_pretended(install_bytes, machine=machine, os_release=UBUNTU_2404)
        if proc.returncode == 0 or not asked.rstrip("\n").endswith(f"/releases/latest/download/{name}") or left:
            problems.append(
                f"{INSTALL_SCRIPT_NAME} with Arm64 switched on does not fetch {name} on Ubuntu 24.04 ({machine}): "
                f"{(proc.stderr or proc.stdout).strip()[:300]!r}"
            )
    for system, os_release, pages in (
        ("ubuntu 26.04 (aarch64)", 'ID=ubuntu\nVERSION_ID="26.04"\n', 4096),
        ("debian 13 (aarch64)", 'ID=debian\nVERSION_ID="13"\n', 4096),
        ("arch (aarch64)", "ID=arch\n", 4096),
        ("ubuntu 24.04 (aarch64, 16 KiB pages)", UBUNTU_2404, 16384),
        ("ubuntu 24.04 (aarch64, 64 KiB pages)", UBUNTU_2404, 65536),
    ):
        proc, asked, left = run_installer_pretended(install_bytes, pages=pages, os_release=os_release)
        said = f"Unsupported system {system}. Use Ubuntu 24.04 with 4 KiB pages on 64-bit Arm64"
        if proc.returncode == 0 or said not in proc.stderr or asked or left:
            problems.append(
                f"{INSTALL_SCRIPT_NAME} with Arm64 switched on does not refuse {system} by name: "
                f"{(proc.stderr or proc.stdout).strip()[:300]!r}"
            )
    if problems:
        raise ReleaseError(problems)


def _elf_machine(data: bytes) -> int | None:
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[5] != 1:
        return None
    return struct.unpack_from("<H", data, 18)[0]


def refuse_arm64_switch_archive(
    members: dict[str, bytes],
    *,
    nono_sha256: str,
    pixi_sha256: str,
) -> None:
    """Refuse any archive built with the Arm64 build switch or for Arm64."""
    problems: list[str] = []
    licences_head = members["THIRD-PARTY-LICENSES.txt"].decode("utf-8", errors="replace").splitlines()[:1]
    if licences_head:
        first = licences_head[0]
        if "aarch64" in first:
            problems.append(
                f"Archive THIRD-PARTY-LICENSES.txt was generated for Arm64 ({first!r}); "
                "refusing to release an Arm64 archive."
            )
    if nono_sha256 == ARM64_NONO_SHA256:
        problems.append(
            "Archive nono-needed pins the Arm64 nono binary; refusing to release an Arm64 archive."
        )
    if pixi_sha256 == ARM64_PIXI_SHA256:
        problems.append(
            "Archive pixi-needed pins the Arm64 pixi binary; refusing to release an Arm64 archive."
        )
    for binary_name in ("sandyard", "sandyard-wall"):
        data = members[binary_name]
        machine = _elf_machine(data)
        if machine is not None and machine != ELF_EM_X86_64:
            arch_label = "aarch64" if machine == ELF_EM_AARCH64 else f"ELF e_machine={machine}"
            problems.append(
                f"Archive binary {binary_name} was built for {arch_label}, not x86_64; "
                "refusing to release a non-PC archive."
            )
    sandyard_bytes = members["sandyard"]
    for marker in ARM64_SWITCH_MARKERS:
        if marker in sandyard_bytes:
            problems.append(
                "Archive sandyard binary was built with the Arm64 support switch "
                f"({ARM64_SWITCH_ENV}=1); refusing to release it."
            )
            break
    else:
        if _elf_machine(sandyard_bytes) is not None and (
            sandyard_bytes.count(b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=") != 1
            or sandyard_bytes.count(ARM64_SWITCH_OFF_MARK) != 1
        ):
            problems.append(
                "Archive sandyard binary must carry exactly one off-state Arm64 build switch mark "
                "(SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=0); refusing to release it."
            )
    if problems:
        raise ReleaseError(problems)


def unpack_archive(
    archive_bytes: bytes, checksum_bytes: bytes, archive_name: str
) -> tuple[dict[str, bytes], list[str], str]:
    """The files of an archive that fits its checksum file, their names, and the SHA-256 of the archive."""
    actual_sha = sha256_bytes(archive_bytes)
    try:
        checksum_text = checksum_bytes.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ReleaseError(f"{archive_name}.sha256 is not valid UTF-8: {exc}") from exc
    parts = checksum_text.split()
    if len(parts) != 2 or parts[0] != actual_sha or parts[1] != archive_name:
        raise ReleaseError(
            f"{archive_name}.sha256 does not match {archive_name} ({actual_sha}): {checksum_text!r}"
        )

    members: dict[str, bytes] = {}
    with tempfile.NamedTemporaryFile(suffix=".tar.gz") as tf_file:
        tf_file.write(archive_bytes)
        tf_file.flush()
        with tarfile.open(tf_file.name, "r:gz") as tf:
            names: list[str] = []
            for info in tf.getmembers():
                if not info.isreg():
                    raise ReleaseError(
                        f"Archive member {info.name!r} is not an ordinary regular file."
                    )
                names.append(info.name)
                extracted = tf.extractfile(info)
                if extracted is None:
                    raise ReleaseError(f"Could not read archive member {info.name!r}.")
                members[info.name] = extracted.read()
    return members, names, actual_sha


def inspect_archive(
    archive_bytes: bytes,
    checksum_bytes: bytes,
    commit: str,
    *,
    source: str = "",
    installer_bytes: bytes | None = None,
) -> BuiltArchive:
    if installer_bytes is not None:
        refuse_arm64_switch_installer(installer_bytes)
    members, names, actual_sha = unpack_archive(archive_bytes, checksum_bytes, ARCHIVE_NAME)
    if INSTALL_SCRIPT_NAME in members:
        refuse_arm64_switch_installer(members[INSTALL_SCRIPT_NAME])
    if tuple(sorted(names)) != EXPECTED_ARCHIVE_MEMBERS:
        raise ReleaseError(
            f"Archive members {sorted(names)} do not match expected {list(EXPECTED_ARCHIVE_MEMBERS)}."
        )
    for binary_name in ("sandyard", "sandyard-wall"):
        if TRIAL_BUILD_MARKER in members[binary_name]:
            raise ReleaseError(
                f"Refusing to release a private trial build: archive binary `{binary_name}` "
                f"contains the `{TRIAL_FEATURE}` trial marker."
            )

    nono_line = members["nono-needed"].decode("utf-8", errors="replace").strip().split()
    if len(nono_line) != 2 or not HEX64_RE.fullmatch(nono_line[1]):
        raise ReleaseError(f"Invalid nono-needed inside archive: {members['nono-needed']!r}")
    pixi_line = members["pixi-needed"].decode("utf-8", errors="replace").strip().split()
    if len(pixi_line) != 2 or not HEX64_RE.fullmatch(pixi_line[1]):
        raise ReleaseError(f"Invalid pixi-needed inside archive: {members['pixi-needed']!r}")
    refuse_arm64_switch_archive(members, nono_sha256=nono_line[1], pixi_sha256=pixi_line[1])
    return BuiltArchive(
        commit=commit,
        archive_bytes=archive_bytes,
        checksum_bytes=checksum_bytes,
        archive_sha256=actual_sha,
        sandyard_sha256=sha256_bytes(members["sandyard"]),
        sandyard_wall_sha256=sha256_bytes(members["sandyard-wall"]),
        nono_version=nono_line[0],
        nono_sha256=nono_line[1],
        pixi_version=pixi_line[0],
        pixi_sha256=pixi_line[1],
        source=source,
    )


def inspect_arm64_archive(archive_bytes: bytes, checksum_bytes: bytes, commit: str, *, source: str) -> BuiltArchive:
    """Demand an archive for Arm64, with support switched on, from exactly this source."""
    members, names, actual_sha = unpack_archive(archive_bytes, checksum_bytes, ARM64_ARCHIVE_NAME)
    if tuple(sorted(names)) != EXPECTED_ARCHIVE_MEMBERS:
        raise ReleaseError(
            f"Members {sorted(names)} of {ARM64_ARCHIVE_NAME} do not match expected {list(EXPECTED_ARCHIVE_MEMBERS)}."
        )
    problems: list[str] = []
    pins: dict[str, list[str]] = {}
    for tool, expected in (("nono", ARM64_NONO_SHA256), ("pixi", ARM64_PIXI_SHA256)):
        pins[tool] = members[f"{tool}-needed"].decode("utf-8", errors="replace").split()
        if len(pins[tool]) != 2 or pins[tool][1] != expected:
            problems.append(f"{tool}-needed does not name the Arm64 program of {tool}: {members[f'{tool}-needed']!r}")
    first = members["THIRD-PARTY-LICENSES.txt"].decode("utf-8", errors="replace").split("\n", 1)[0]
    if "(aarch64-unknown-linux-gnu)" not in first:
        problems.append(f"THIRD-PARTY-LICENSES.txt was not made for Arm64 ({first!r})")
    source_mark = f"SANDYARD_BUILD_SOURCE:{source}\0".encode()
    for name in ("sandyard", "sandyard-wall"):
        data = members[name]
        if len(data) < 20 or data[4] != 2 or _elf_machine(data) != ELF_EM_AARCH64:
            problems.append(f"{name} is not a 64-bit Arm64 program")
        if data.count(b"SANDYARD_BUILD_SOURCE:") != 1 or data.count(source_mark) != 1:
            problems.append(f"{name} does not carry its source {source}")
        if TRIAL_BUILD_MARKER in data:
            problems.append(f"{name} contains the `{TRIAL_FEATURE}` trial marker")
    if (
        members["sandyard"].count(b"SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=") != 1
        or members["sandyard"].count(ARM64_SWITCH_ON_MARK) != 1
    ):
        problems.append("sandyard was not built with Arm64 support switched on")
    if problems:
        raise ReleaseError([f"Refusing to release {ARM64_ARCHIVE_NAME}: {p}." for p in problems])
    return BuiltArchive(
        commit=commit,
        archive_bytes=archive_bytes,
        checksum_bytes=checksum_bytes,
        archive_sha256=actual_sha,
        sandyard_sha256=sha256_bytes(members["sandyard"]),
        sandyard_wall_sha256=sha256_bytes(members["sandyard-wall"]),
        nono_version=pins["nono"][0],
        nono_sha256=pins["nono"][1],
        pixi_version=pins["pixi"][0],
        pixi_sha256=pins["pixi"][1],
        source=source,
    )


def build_archive_twice(repo: Path, commit: str, *, arm64_installer: bytes | None = None) -> BuiltArchive:
    """Build the release archive twice in two fresh checkout folders and compare bytes.

    With `arm64_installer` it is the archive for Arm64, and archive.sh must put exactly this installer beside it.
    """
    arm64 = arm64_installer is not None
    archive_name = ARM64_ARCHIVE_NAME if arm64 else ARCHIVE_NAME
    checksum_name = f"{archive_name}.sha256"
    refuse_arm64_switch_env()
    source = source_of(repo, commit)
    build_env = os.environ.copy()
    build_env.pop(ARM64_SWITCH_ENV, None)
    for key in list(build_env):
        if key in {
            "CARGO_TARGET_DIR",
            "CARGO_FEATURES",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
        } or key.startswith(("CARGO_PROFILE_", "CARGO_BUILD_")):
            build_env.pop(key, None)
    build_env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    build_env["GIT_CONFIG_NOSYSTEM"] = "1"
    build_env["GIT_TERMINAL_PROMPT"] = "0"
    build_env["GIT_CONFIG_COUNT"] = "2"
    build_env["GIT_CONFIG_KEY_0"] = "maintenance.auto"
    build_env["GIT_CONFIG_VALUE_0"] = "false"
    build_env["GIT_CONFIG_KEY_1"] = "gc.auto"
    build_env["GIT_CONFIG_VALUE_1"] = "0"

    with tempfile.TemporaryDirectory(prefix="sandyard-release-") as tmp_str:
        tmp = Path(tmp_str)
        outputs: list[tuple[bytes, bytes]] = []
        for idx in (1, 2):
            src_dir = tmp / f"build-{idx}"
            out_dir = tmp / f"out-{idx}"
            run_git(repo, "clone", "--quiet", "--no-checkout", str(repo), str(src_dir))
            run_git(src_dir, "checkout", "--quiet", "--detach", commit)
            proc = subprocess.run(
                ["sh", "packaging/archive.sh", *(["--arm64"] if arm64 else []), str(out_dir)],
                cwd=src_dir,
                env=build_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()
                raise ReleaseError(f"archive.sh build {idx} failed (exit {proc.returncode}): {detail}")
            arc_path = out_dir / archive_name
            sum_path = out_dir / checksum_name
            trial_files = sorted(
                p.name for p in out_dir.iterdir()
                if p.name.endswith(".build-info")
                or "aarch64" in p.name
                or p.name in (INSTALL_SCRIPT_NAME, INSTALL_CHECKSUM_NAME)
            )
            if arm64:
                beside = [archive_name, checksum_name, INSTALL_SCRIPT_NAME, INSTALL_CHECKSUM_NAME]
                if sorted(p.name for p in out_dir.iterdir()) != sorted(beside):
                    raise ReleaseError(
                        f"archive.sh --arm64 build {idx} wrote {sorted(p.name for p in out_dir.iterdir())}, not {sorted(beside)}."
                    )
                if (out_dir / INSTALL_SCRIPT_NAME).read_bytes() != arm64_installer:
                    raise ReleaseError(
                        f"archive.sh --arm64 build {idx} wrote another {INSTALL_SCRIPT_NAME} than that of the commit with "
                        "only its Arm64 switch turned on."
                    )
            elif trial_files:
                raise ReleaseError(
                    f"archive.sh build {idx} produced Arm64 trial file(s) {', '.join(trial_files)}; "
                    "refusing to release an Arm64 trial archive."
                )
            if not arc_path.is_file() or not sum_path.is_file():
                raise ReleaseError(
                    f"archive.sh build {idx} did not produce {archive_name} and {checksum_name}."
                )
            outputs.append((arc_path.read_bytes(), sum_path.read_bytes()))

    (arc1, sum1), (arc2, sum2) = outputs
    if arc1 != arc2:
        raise ReleaseError(
            "Two fresh builds produced different archive bytes: "
            f"build 1 sha256={sha256_bytes(arc1)}, build 2 sha256={sha256_bytes(arc2)}."
        )
    if sum1 != sum2:
        raise ReleaseError("Two fresh builds produced different .sha256 files.")
    inspect = inspect_arm64_archive if arm64 else inspect_archive
    return inspect(arc1, sum1, commit, source=source)


def is_single_line(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and "\n" not in value and "\r" not in value


def parse_auto_results(path: Path) -> AutoResults:
    if not path.is_file():
        raise ReleaseError(f"Automated results file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"Could not read automated results file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ReleaseError(f"Automated results file {path} must be a JSON object.")

    problems: list[str] = []
    for key in ("system", "kernel", "time", "sandyard_sha256", "sandyard_wall_sha256"):
        if not is_single_line(raw.get(key)):
            problems.append(f"automated results: missing or invalid {key}")
    optional_str: dict[str, str] = {}
    for key in ("archive_sha256", "os_id", "os_version_id", "desktop_check", "source", "version", "arch", "tests_tree"):
        val = raw.get(key)
        if val is None:
            optional_str[key] = ""
        elif key in ("os_version_id", "tests_tree") and val == "":
            optional_str[key] = ""
        elif is_single_line(val):
            assert isinstance(val, str)
            optional_str[key] = val.strip()
        else:
            problems.append(f"automated results: invalid {key}")
            optional_str[key] = ""
    raw_rows = raw.get("results")
    if not isinstance(raw_rows, list) or not raw_rows:
        problems.append("automated results: 'results' must be a non-empty list")
        raise ReleaseError(problems)

    rows: dict[str, dict[str, object]] = {}
    for idx, entry in enumerate(raw_rows):
        if not isinstance(entry, dict):
            problems.append(f"automated results: row {idx} is not an object")
            continue
        req = entry.get("requirement")
        if not is_single_line(req):
            problems.append(f"automated results: row {idx} has missing or invalid requirement")
            continue
        assert isinstance(req, str)
        if req in rows:
            problems.append(f"automated results: duplicate requirement: {req}")
            continue
        if "tests_tree" in entry:
            # run.py names the tree once, for all rows of a file.
            problems.append(f"automated results: a single row names the files of its tests: {req}")
            continue
        rows[req] = entry

    if problems:
        raise ReleaseError(problems)
    return AutoResults(
        system=str(raw["system"]).strip(),
        kernel=str(raw["kernel"]).strip(),
        time=str(raw["time"]).strip(),
        sandyard_sha256=str(raw["sandyard_sha256"]).strip(),
        sandyard_wall_sha256=str(raw["sandyard_wall_sha256"]).strip(),
        rows=rows,
        archive_sha256=optional_str["archive_sha256"],
        os_id=optional_str["os_id"],
        os_version_id=optional_str["os_version_id"],
        desktop_check=optional_str["desktop_check"],
        source=optional_str["source"],
        version=optional_str["version"],
        arch=optional_str["arch"],
        tests_tree=optional_str["tests_tree"],
        some_rows=raw.get("some_rows", False) is not False,
    )


def with_repeated_rows(repo: Path, autos: Sequence[AutoResults]) -> list[AutoResults]:
    """One result for each system: the whole table, with the rows that ran again later in the place of the old ones.

    The last run of a row counts, also when it is the one that failed. A row can run again as often as something
    has changed for it by the rule of packaging/evidence.py, and once without a change.
    """
    def system(auto: AutoResults) -> tuple[str, ...]:
        key = auto_system_key(auto)
        return (key or f"raw:{auto.os_id}", auto.os_version_id, auto.desktop_check, auto.arch)

    def check_named(auto: AutoResults) -> None:
        if not UTC_TIME_RE.fullmatch(auto.time):
            raise ReleaseError(f"The results of {auto.system} say {auto.time!r}, and that is no time like 2026-01-31T12:00:00Z.")
        try:
            if not COMMIT_RE.fullmatch(auto.tests_tree):
                raise evidence.Unknown("no tree")
            evidence.tree_of(repo, auto.tests_tree)
        except evidence.Unknown as exc:
            raise ReleaseError(
                f"The results of {auto.system} at {auto.time} do not name the files of their tests, or this repository does "
                f"not have them ({exc}). So nothing says why its rows ran again."
            ) from exc

    whole = [auto for auto in autos if not auto.some_rows]
    since: dict[tuple[str, str], object] = {}
    for more in sorted((auto for auto in autos if auto.some_rows), key=lambda auto: auto.time):
        places = [at for at, auto in enumerate(whole) if system(auto) == system(more)]
        if len(places) != 1:
            raise ReleaseError(
                f"The repeated rows of {more.system} ({more.desktop_check or 'desktop not named'}) need the results of the "
                f"whole table of the same system beside them, once, and there are {len(places)}."
            )
        first = whole[places[0]]
        for what in ("archive_sha256", "sandyard_sha256", "sandyard_wall_sha256", "source", "version"):
            if getattr(first, what) != getattr(more, what):
                raise ReleaseError(
                    f"The repeated rows of {more.system} are about another program than its whole table: {what} is "
                    f"{getattr(more, what) or '(empty)'}, and not {getattr(first, what) or '(empty)'}."
                )
        check_named(first)
        check_named(more)
        if more.time <= first.time:
            raise ReleaseError(f"The repeated rows of {more.system} are not later than its whole table.")
        ends = dict(first.ends)
        for name, row in more.rows.items():
            if name not in first.rows:
                raise ReleaseError(f"The repeated rows of {more.system} have one that its whole table does not have: {name}")
            before = ends.get(name) or (RowEnd(first.time, str(first.rows[name].get("result")), first.tests_tree),)
            tests = [test for one in (first.rows[name], row) for test in one.get("tests") or () if isinstance(test, str)]
            same = []
            for end in before:
                trees = end.tests_tree, more.tests_tree
                if trees not in since:
                    since[trees] = evidence.again(repo, *trees)
                if not since[trees].why(*tests):
                    same.append(end)
            if len(same) > 1:
                raise ReleaseError(
                    f"A row of {more.system} ran again more than once, and nothing had changed for it: {name} "
                    f"({', '.join(f'{end.result} at {end.time}' for end in same)}, and {row.get('result')} at {more.time}). "
                    "Find the reason, or run the whole table again."
                )
            ends[name] = (*before, RowEnd(more.time, str(row.get("result")), more.tests_tree))
        whole[places[0]] = replace(first, rows=first.rows | more.rows, ends=ends)
    return whole


def repeated_after_red(req: Requirement, autos: Sequence[AutoResults]) -> str:
    """The ends of this row on each system where an earlier one was not green, or nothing."""
    return "; ".join(
        f"{auto.system}: " + ", then ".join(f"{end.result} at `{end.time}`" for end in ends)
        for auto in autos
        if (ends := auto.ends.get(req.text)) and any(end.result != "passed" for end in ends)
    )


def check_still_counts(
    repo: Path,
    commit: str,
    requirements: list[Requirement],
    autos: Sequence[AutoResults],
    sessions: Sequence[SessionResults] = (),
    built_archive: str = "",
) -> None:
    """Refuse every result whose tests are other ones in this commit, by the rule of packaging/evidence.py."""
    known: dict[str, object] = {}

    def since(tree: str):
        if tree not in known:
            known[tree] = evidence.again(repo, tree, commit) if COMMIT_RE.fullmatch(tree) else evidence.Again(
                everything="the results do not name the files of their tests")
        return known[tree]

    problems: list[str] = []
    for auto in autos:
        made = commit_of_tree(repo, auto.tests_tree, commit) if COMMIT_RE.fullmatch(auto.tests_tree) else ""
        if why := carry_refusal(
            repo,
            f"installed suite ({auto.system})",
            made,
            commit,
            recorded_archive=auto.archive_sha256,
            built_archive=built_archive,
            test_files=suite_test_files(repo, made or commit),
            prefixes=(HELPER_PREFIX,),
        ):
            # A changed cargo test of one row is repaired by running that row again. The runner files are not.
            runner_changed = first_changed_path(
                repo, made, commit, SUITE_RUNNER_FILES, (HELPER_PREFIX,)
            ) if made and made != commit and related_commits(repo, made, commit) else ""
            if runner_changed or not made or made == commit or "test files differ" not in why:
                problems.append(why)
                continue
        stale: dict[str, list[str]] = {}
        for req in requirements:
            row = auto.rows.get(req.text)
            if row is None or req.needs_person:
                continue
            tests = row.get("tests")
            names = [t for t in tests if isinstance(t, str)] if isinstance(tests, list) else []
            if why := since(auto.tree_of(req.text)).why(*req.tests, *names):
                stale.setdefault(why, []).append(req.text)
        for why, names in stale.items():
            shown = "; ".join(names[:3]) + (f"; and {len(names) - 3} more" if len(names) > 3 else "")
            problems.append(f"automated results ({auto.system}): {len(names)} row(s) have to run again, because {why}: {shown}")
    for sess in sessions:
        made = commit_of_tree(repo, sess.tests_tree, commit) if COMMIT_RE.fullmatch(sess.tests_tree) else ""
        if why := carry_refusal(
            repo,
            f"Debian session ({sess.kind})",
            made,
            commit,
            recorded_archive=sess.archive_sha256,
            built_archive=built_archive,
            test_files=SESSION_TEST_FILES,
        ):
            problems.append(why)
    if problems:
        raise ReleaseError(problems)


def validate_first_try_results(
    repo: Path,
    commit: str,
    built: BuiltArchive,
    install_sha256: str,
    first_try_dir: Path,
    previous_version: str,
    previous_sha256: str,
    *,
    expected_version: str | None = None,
    max_age_days: float = FIRST_TRY_MAX_AGE_DAYS,
    now=None,
) -> dict[str, dict]:
    """Validate the five official-image first-try JSON files using first_try_judge and evidence.py."""
    if not first_try_dir.is_dir():
        raise ReleaseError(f"first-try: --first-try path is not a directory: {first_try_dir}")
    if not first_try_judge.SEMVER_RE.fullmatch(previous_version):
        raise ReleaseError(f"first-try: invalid --previous-version {previous_version!r}")
    if not HEX64_RE.fullmatch(previous_sha256):
        raise ReleaseError(f"first-try: invalid --previous-sha256 {previous_sha256!r}")

    files, path_errors = first_try_judge.collect_paths([first_try_dir])
    if path_errors:
        raise ReleaseError([f"first-try: {e}" for e in path_errors])

    commits: set[str] = set()
    tool_commits: set[str] = set()
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleaseError(f"first-try: cannot parse {path.name}: {exc}") from exc
        if not isinstance(data, dict):
            raise ReleaseError(f"first-try: {path.name} is not a JSON object")
        c = data.get("commit")
        tc = data.get("first_try_commit")
        if not isinstance(c, str) or not COMMIT_RE.fullmatch(c):
            raise ReleaseError(f"first-try: {path.name} has invalid commit {c!r}")
        if not isinstance(tc, str) or not HEX64_RE.fullmatch(tc):
            raise ReleaseError(f"first-try: {path.name} has invalid first_try_commit {tc!r}")
        commits.add(c)
        tool_commits.add(tc)

    if len(commits) != 1:
        raise ReleaseError(f"first-try: results disagree on commit: {sorted(commits)}")
    if len(tool_commits) != 1:
        raise ReleaseError(f"first-try: results disagree on first_try_commit: {sorted(tool_commits)}")

    tested_commit = next(iter(commits))
    tool_commit = next(iter(tool_commits))
    recorded_archives = {
        str(json.loads(path.read_text(encoding="utf-8")).get("archive_sha256", ""))
        for path in files
    }
    recorded_archive = next(iter(recorded_archives)) if len(recorded_archives) == 1 else ""

    if tested_commit != commit:
        if why := carry_refusal(
            repo,
            "first try",
            tested_commit,
            commit,
            recorded_archive=recorded_archive,
            built_archive=built.archive_sha256,
            test_files=FIRST_TRY_TEST_FILES,
        ):
            raise ReleaseError(why)

    try:
        tool_files = {
            rel: evidence.git(repo, "show", f"{commit}:{rel}")
            for rel in first_try_judge.TOOL_FILES
        }
    except evidence.Unknown as exc:
        raise ReleaseError(f"first-try: could not read the tool files at {commit[:12]}: {exc}") from exc
    if tool_commit != first_try_judge.tool_digest_of(tool_files):
        raise ReleaseError(
            "first-try: packaging/first_try.py and packaging/first_try_judge.py are not the files that ran; "
            "run a new first try"
        )

    green, errors, records = first_try_judge.judge_files(
        [first_try_dir],
        expected_commit=tested_commit,
        expected_archive_sha256=built.archive_sha256,
        expected_binaries={
            "archive_sha256": built.archive_sha256,
            "sandyard_sha256": built.sandyard_sha256,
            "sandyard_wall_sha256": built.sandyard_wall_sha256,
        },
        expected_install_sha256=install_sha256,
        expected_previous_version=previous_version,
        expected_previous_sha256=previous_sha256,
        expected_source_digest=built.source or None,
        expected_version=expected_version,
        max_age_days=max_age_days,
        now=now,
    )
    if not green:
        raise ReleaseError([f"first-try: {e}" for e in errors])
    return records


def _semver_tuple(ver: str) -> tuple[int, int, int]:
    if not VERSION_RE.fullmatch(ver):
        raise ReleaseError(f"Invalid release version: {ver!r}.")
    a, b, c = ver.split(".")
    return int(a), int(b), int(c)


def _is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    try:
        evidence.git(repo, "merge-base", "--is-ancestor", ancestor, descendant)
        return True
    except evidence.Unknown:
        return False


def made_in_public(repo: Path, commit: str) -> bool:
    """Whether `commit` comes after the last full release in the public history, so that everybody can see it."""
    text = _git_show_optional(repo, commit, LAST_FULL_RELEASE_FILE) or ""
    entries = [line.split() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if len(entries) != 1 or not COMMIT_RE.fullmatch(entries[0][-1]):
        return False
    if run_git(repo, "rev-parse", "--is-shallow-repository").strip() != "false":
        raise ReleaseError("This clone has only a part of the history. Run git fetch --unshallow --tags first.")
    return _is_ancestor(repo, entries[0][-1], commit)


def read_last_full_release(repo: Path, commit: str, candidate_version: str) -> tuple[str, str, str]:
    """Read (version, archive_sha256, published_commit) for the last full release from the candidate commit."""
    major, minor, _patch = _semver_tuple(candidate_version)
    expected_full = FAST_ALLOWED_MINORS.get((major, minor))
    if expected_full is None:
        allowed = ", ".join(f"{a}.{b}.x" for a, b in FAST_ALLOWED_MINORS)
        raise ReleaseError(f"--fast is allowed only for {allowed} releases, not {candidate_version}.")

    text = run_git(repo, "show", f"{commit}:{LAST_FULL_RELEASE_FILE}")
    entries = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if len(entries) != 1:
        raise ReleaseError(
            f"{LAST_FULL_RELEASE_FILE} at {commit[:12]} must contain exactly one "
            "'<version> <archive-sha256> <published-commit>' line."
        )
    parts = entries[0].split()
    if len(parts) != 3:
        raise ReleaseError(
            f"{LAST_FULL_RELEASE_FILE} at {commit[:12]} has invalid entry {entries[0]!r}; "
            f"after publishing {expected_full} to the public repository, fill in "
            f"'{expected_full} <64-hex-x86_64-archive-sha256> <40-hex-public-commit>'."
        )
    last_ver, last_sha, expected_commit = parts
    if last_ver != expected_full:
        raise ReleaseError(
            f"{LAST_FULL_RELEASE_FILE} names {last_ver!r}, expected {expected_full!r} "
            f"for {candidate_version} (fast releases in {major}.{minor}.x build on {expected_full})."
        )
    if not HEX64_RE.fullmatch(last_sha) or not COMMIT_RE.fullmatch(expected_commit):
        raise ReleaseError(
            f"{LAST_FULL_RELEASE_FILE} holds an unpublished placeholder or invalid digest/commit "
            f"({entries[0]!r}); after publishing {expected_full} to the public repository, fill in "
            f"'{expected_full} <64-hex-x86_64-archive-sha256> <40-hex-public-commit>' and run from "
            "the public repository where that commit is an ancestor."
        )
    if _semver_tuple(last_ver) >= _semver_tuple(candidate_version):
        raise ReleaseError(
            f"Last full release {last_ver} in {LAST_FULL_RELEASE_FILE} must be older than {candidate_version}."
        )
    tag = f"v{last_ver}"
    try:
        tag_commit = evidence.git(repo, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}").decode(
            "utf-8", errors="replace"
        ).strip()
    except evidence.Unknown as exc:
        raise ReleaseError(f"Required Git tag {tag!r} for last full release is missing.") from exc
    if not COMMIT_RE.fullmatch(tag_commit):
        raise ReleaseError(f"Required Git tag {tag!r} for last full release is missing.")
    if tag_commit != expected_commit:
        raise ReleaseError(
            f"Git tag {tag!r} points to {tag_commit[:12]}, but {LAST_FULL_RELEASE_FILE} "
            f"requires {expected_commit[:12]}."
        )
    if tag_commit == commit:
        raise ReleaseError(
            f"Git tag {tag!r} points to the candidate commit {commit[:12]} itself; it must point to an earlier release."
        )
    if not _is_ancestor(repo, tag_commit, commit):
        raise ReleaseError(
            f"Git tag {tag!r} ({tag_commit[:12]}) is not an ancestor of {commit[:12]}."
        )
    return last_ver, last_sha, tag_commit


def find_previous_release(
    repo: Path,
    commit: str,
    candidate_version: str,
    *,
    last_full_version: str | None = None,
    last_full_sha256: str | None = None,
    previous_sha256: str | None = None,
) -> tuple[str, str]:
    """Find (previous_version, tag_commit) from the newest ancestor version tag older than candidate_version."""
    cand_tuple = _semver_tuple(candidate_version)
    raw = run_git(repo, "tag", "--merged", commit, "--list", "v*")
    candidates: list[tuple[tuple[int, int, int], str]] = []
    for line in raw.splitlines():
        tag = line.strip()
        m = VERSION_TAG_RE.fullmatch(tag)
        if not m:
            continue
        ver = m.group(1)
        vt = _semver_tuple(ver)
        if vt < cand_tuple:
            candidates.append((vt, ver))
    if not candidates:
        raise ReleaseError(
            f"No ancestor release tag v<X.Y.Z> older than {candidate_version} found for {commit[:12]}."
        )
    candidates.sort()
    prev_tuple, prev_ver = candidates[-1]
    prev_commit = run_git(repo, "rev-parse", "--verify", f"refs/tags/v{prev_ver}^{{commit}}").strip()
    if not COMMIT_RE.fullmatch(prev_commit) or not _is_ancestor(repo, prev_commit, commit):
        raise ReleaseError(f"Previous release tag v{prev_ver} is not a valid ancestor commit.")
    if last_full_version is not None:
        if prev_tuple < _semver_tuple(last_full_version):
            raise ReleaseError(
                f"Newest ancestor release tag v{prev_ver} is older than last full release {last_full_version}."
            )
        if prev_ver == last_full_version and previous_sha256 is not None and previous_sha256 != last_full_sha256:
            raise ReleaseError(
                f"--previous-sha256 ({previous_sha256}) does not match {LAST_FULL_RELEASE_FILE} "
                f"({last_full_sha256}) for release {prev_ver}."
            )
    return prev_ver, prev_commit


def _git_show_optional(repo: Path, commit: str, rel_path: str) -> str | None:
    try:
        return evidence.git(repo, "show", f"{commit}:{rel_path}").decode("utf-8", errors="replace")
    except evidence.Unknown:
        return None


def _cargo_toml_only_version_bump(old_text: str | None, new_text: str | None) -> bool:
    if old_text is None or new_text is None:
        return False
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    if len(old_lines) != len(new_lines):
        return False
    diffs = [i for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b]
    if not diffs:
        return True
    if len(diffs) != 1:
        return False
    idx = diffs[0]
    if not (CARGO_VERSION_LINE_RE.fullmatch(old_lines[idx]) and CARGO_VERSION_LINE_RE.fullmatch(new_lines[idx])):
        return False
    section = ""
    for line in old_lines[:idx]:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
    return section == "[package]"


def _cargo_lock_only_version_bump(old_text: str | None, new_text: str | None) -> bool:
    if old_text is None or new_text is None:
        return False
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    if len(old_lines) != len(new_lines):
        return False
    diffs = [i for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b]
    if not diffs:
        return True
    if len(diffs) != 1:
        return False
    idx = diffs[0]
    if idx < 2:
        return False
    if old_lines[idx - 2].strip() != "[[package]]" or old_lines[idx - 1].strip() != 'name = "sandyard"':
        return False
    return bool(
        CARGO_VERSION_LINE_RE.fullmatch(old_lines[idx]) and CARGO_VERSION_LINE_RE.fullmatch(new_lines[idx])
    )


def _program_paths_for(repo: Path, commit: str, *, allow_missing: bool = False) -> tuple[str, ...]:
    if allow_missing and _git_show_optional(repo, commit, evidence.LIST) is None:
        return ()
    try:
        return tuple(evidence.program_files(repo, commit))
    except evidence.Unknown as exc:
        raise ReleaseError(f"Could not read {evidence.LIST} at {commit[:12]}: {exc}") from exc


def _in_program_files(path: str, entries: tuple[str, ...]) -> bool:
    return any(path == entry or path.startswith(f"{entry}/") for entry in entries)


def _matches_measure_path(path: str) -> bool:
    for p in FAST_MEASURE_PATHS:
        if path == p or (p.endswith(".rs") and path.startswith(f"{p[:-3]}/")):
            return True
    return False


def classify_fast_changes(
    repo: Path,
    last_full_commit: str,
    commit: str,
) -> tuple[list[str], list[str]]:
    """Classify changed paths between last_full_commit and commit (with --no-renames).

    Returns (protected_files, measure_files). Every file that goes into the archive
    (packaging/program-files.txt at either commit) is protected unless it stands in
    FAST_ORDINARY_PROGRAM_FILES or is a version-only bump in Cargo.toml / Cargo.lock.
    A Cargo.toml or Cargo.lock change that is not a version-only bump also needs a measurement.
    """
    if not COMMIT_RE.fullmatch(last_full_commit):
        raise ReleaseError(f"Invalid last full commit hash: {last_full_commit!r}.")
    if not _is_ancestor(repo, last_full_commit, commit):
        raise ReleaseError(
            f"Last full commit {last_full_commit[:12]} is not an ancestor of {commit[:12]}."
        )
    try:
        diff_stdout = evidence.git(repo, "diff", "--no-renames", "--name-only", "-z", f"{last_full_commit}..{commit}")
    except evidence.Unknown as exc:
        raise ReleaseError(
            f"Could not inspect changes between {last_full_commit[:12]} and {commit[:12]}."
        ) from exc
    changed = [
        raw.decode("utf-8", errors="surrogateescape")
        for raw in diff_stdout.split(b"\0")
        if raw
    ]
    if not changed:
        return [], []

    prog_entries = tuple(
        dict.fromkeys(
            (*_program_paths_for(repo, last_full_commit, allow_missing=True), *_program_paths_for(repo, commit))
        )
    )
    protected: list[str] = []
    measure: list[str] = []
    for path in changed:
        if not _in_program_files(path, prog_entries):
            continue
        if path in ("Cargo.toml", "Cargo.lock"):
            old_text = _git_show_optional(repo, last_full_commit, path)
            new_text = _git_show_optional(repo, commit, path)
            bump = (
                _cargo_toml_only_version_bump(old_text, new_text)
                if path == "Cargo.toml"
                else _cargo_lock_only_version_bump(old_text, new_text)
            )
            if not bump:
                protected.append(path)
                if _matches_measure_path(path):
                    measure.append(path)
            continue
        if path in FAST_ORDINARY_PROGRAM_FILES:
            continue
        protected.append(path)
        if _matches_measure_path(path):
            measure.append(path)
    return protected, measure


def _missing_supported_slots(autos: Sequence[AutoResults]) -> list[str]:
    missing: list[str] = []
    for slot_sys, slot_kind, label in SUPPORTED_SYSTEM_SLOTS:
        present = any(
            auto_system_key(a) == slot_sys
            and (slot_kind is None or kind_for(a.desktop_check) == slot_kind)
            for a in autos
        )
        if not present:
            missing.append(label)
    return missing


def _missing_debian_sessions(sessions: Sequence[SessionResults]) -> list[str]:
    seen = {s.kind for s in sessions}
    return [kind for kind in ("desktop", "server") if kind not in seen]


def check_fast_protected_changes(
    repo: Path,
    last_full_commit: str,
    commit: str,
    autos: Sequence[AutoResults],
    sessions: Sequence[SessionResults] = (),
    measures: Sequence[MeasureResults] = (),
) -> tuple[list[str], list[str]]:
    """Refuse --fast when a protected or measurement-sensitive part changed without its heavy check."""
    protected, measure_files = classify_fast_changes(repo, last_full_commit, commit)
    if not protected:
        return protected, measure_files

    missing_slots = _missing_supported_slots(autos)
    seen_sessions = {s.kind for s in sessions}
    missing_sessions = [k for k in ("desktop", "server") if k not in seen_sessions]
    seen_measures = {m.system for m in measures}
    missing_measures = [s for s in MEASURE_SYSTEMS if s not in seen_measures]

    problems: list[str] = []
    if missing_slots or missing_sessions:
        shown = ", ".join(protected[:5]) + (f", and {len(protected) - 5} more" if len(protected) > 5 else "")
        lacks: list[str] = []
        if missing_slots:
            lacks.append(f"missing --auto for {', '.join(missing_slots)}")
        if missing_sessions:
            lacks.append(f"missing Debian 13 --session for {', '.join(missing_sessions)}")
        problems.append(
            f"fast release refused: protected file(s) changed since {last_full_commit[:12]} ({shown}); "
            f"requires full automated suites on all five systems and both Debian 13 session checks "
            f"({'; '.join(lacks)})."
        )
    if measure_files and missing_measures:
        shown_m = ", ".join(measure_files[:5]) + (
            f", and {len(measure_files) - 5} more" if len(measure_files) > 5 else ""
        )
        problems.append(
            f"fast release refused: resource-limit/measurement file(s) changed since {last_full_commit[:12]} "
            f"({shown_m}); requires judged tests/release/measure.py results (--measure) for all five systems "
            f"(missing: {', '.join(missing_measures)})."
        )
    if problems:
        raise ReleaseError(problems)
    return protected, measure_files


def _is_exact_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _canonical_family(value: object, label: str, problems: list[str]) -> str:
    if not is_single_line(value):
        problems.append(f"gate file: missing or invalid {label}")
        return ""
    assert isinstance(value, str)
    norm = value.strip().lower()
    if norm not in GATE_MODEL_FAMILIES:
        allowed = ", ".join(GATE_MODEL_FAMILIES)
        problems.append(
            f"gate file: {label} {value!r} is not an allowed model family (use one of: {allowed}; company names are not accepted)"
        )
        return ""
    return norm


PARTS_PIXI_STEP = "Put pixi beside the program"


def _unquote_yaml_scalar(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            val = json.loads(s)
            if isinstance(val, str):
                return val
        except json.JSONDecodeError:
            pass
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


def _ci_workflow_steps(repo: Path, commit: str) -> list[tuple[str, bool]]:
    """Return every non-failure step of .github/workflows/ci.yml at commit as (name, is_uses)."""
    text = _git_show_optional(repo, commit, ".github/workflows/ci.yml")
    if text is None:
        raise ReleaseError(f"gate: .github/workflows/ci.yml not found at commit {commit[:12]}")
    raw_steps: list[dict[str, object]] = []
    in_steps = False
    steps_indent = -1
    step_indent = -1
    cur: dict[str, object] | None = None
    in_block_scalar = False
    block_min_indent = -1

    def _apply_step_field(target: dict[str, object], stripped_field: str, prop_indent: int) -> tuple[bool, int]:
        if m_name := re.match(r"^name:\s*(.+?)\s*$", stripped_field):
            target["name"] = _unquote_yaml_scalar(m_name.group(1))
        elif re.match(r"^uses:\s*\S", stripped_field):
            target["uses"] = True
        elif re.match(r"^if:\s*failure\(\)\s*$", stripped_field):
            target["fail"] = True
        elif re.match(r"^[a-zA-Z0-9_-]+:\s*(?:&[A-Za-z0-9_-]+\s+)?[|>][0-9+-]*\s*$", stripped_field):
            return True, prop_indent
        return False, -1

    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.lstrip(" ")

        if in_block_scalar:
            if indent > block_min_indent:
                continue
            in_block_scalar = False

        if not in_steps:
            if stripped == "steps:":
                in_steps = True
                steps_indent = indent
            continue

        if indent <= steps_indent:
            in_steps = False
            continue

        if stripped.startswith("- ") and (step_indent == -1 or indent == step_indent):
            if cur is not None:
                raw_steps.append(cur)
            step_indent = indent
            cur = {"name": None, "uses": False, "fail": False}
            in_block_scalar, block_min_indent = _apply_step_field(cur, stripped[2:].lstrip(" "), step_indent + 2)
            continue

        if cur is not None and indent == step_indent + 2:
            in_block_scalar, block_min_indent = _apply_step_field(cur, stripped, step_indent + 2)

    if cur is not None:
        raw_steps.append(cur)

    normal: list[tuple[str, bool]] = []
    seen_names: set[str] = set()
    for step in raw_steps:
        name = step.get("name")
        if not isinstance(name, str) or not name:
            raise ReleaseError(f"gate: unnamed step in .github/workflows/ci.yml at {commit[:12]}")
        if name in seen_names:
            raise ReleaseError(f"gate: duplicate step name {name!r} in .github/workflows/ci.yml at {commit[:12]}")
        seen_names.add(name)
        if not step.get("fail"):
            normal.append((name, bool(step.get("uses"))))
    if not normal:
        raise ReleaseError(f"gate: no non-failure step found in .github/workflows/ci.yml at {commit[:12]}")
    return normal


def _eval_const_ast(node: ast.AST, env: dict[str, object]) -> object:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        out: list[object] = []
        for elt in node.elts:
            if isinstance(elt, ast.Starred):
                val = _eval_const_ast(elt.value, env)
                if not isinstance(val, (tuple, list, dict)):
                    raise ValueError("starred non-iterable")
                out.extend(val)
            else:
                out.append(_eval_const_ast(elt, env))
        return tuple(out) if isinstance(node, ast.Tuple) else out
    if isinstance(node, ast.Dict):
        return {
            _eval_const_ast(k, env): _eval_const_ast(v, env)
            for k, v in zip(node.keys, node.values)
            if k is not None
        }
    raise ValueError("unsupported AST node")


def _ci_parts_step_counts(
    repo: Path,
    commit: str,
    ci_steps: list[tuple[str, bool]],
) -> dict[str, tuple[Counter[str], Counter[str]]] | None:
    """Compute the exact steps of each part of tests/ci/parts.py at commit.

    Returns for each part (all_steps_counts, run_only_steps_counts) where run_only excludes `uses:` steps
    (matching what `tests/ci/parts.py run PART` executes and logs), or None if tests/ci/parts.py
    does not exist at commit. The parts stay apart, because several of them have the same step names.
    """
    text = _git_show_optional(repo, commit, "tests/ci/parts.py")
    if text is None:
        return None
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise ReleaseError(f"gate: could not parse tests/ci/parts.py at {commit[:12]}: {exc}") from exc

    env: dict[str, object] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            try:
                env[stmt.targets[0].id] = _eval_const_ast(stmt.value, env)
            except ValueError:
                pass

    parts_names = env.get("PARTS")
    sections = env.get("SECTIONS")
    setup_name = env.get("SETUP")
    if not isinstance(parts_names, (tuple, list)) or not isinstance(sections, list) or not isinstance(setup_name, str):
        raise ReleaseError(f"gate: tests/ci/parts.py at {commit[:12]} is missing PARTS, SECTIONS, or SETUP")

    names = [name for name, _is_uses in ci_steps]
    begins: list[int | None] = [
        next((i for i, name in enumerate(names) if name.startswith(str(words))), None)
        for words, _who in sections
    ]
    if any(b is None for b in begins):
        raise ReleaseError(f"gate: tests/ci/parts.py SECTIONS do not match ci.yml at {commit[:12]}")
    begins_int = [int(b) for b in begins if b is not None]
    if begins_int != sorted(begins_int) or begins_int[0] != 0:
        raise ReleaseError(f"gate: tests/ci/parts.py SECTIONS are out of order for ci.yml at {commit[:12]}")

    parts_tuple = tuple(str(p) for p in parts_names)
    plans: dict[str, tuple[Counter[str], Counter[str]]] = {p: (Counter(), Counter()) for p in parts_tuple}
    for i, (name, is_uses) in enumerate(ci_steps):
        mine = next(
            tuple(str(p) for p in who)
            for (_words, who), begin in reversed(list(zip(sections, begins_int)))
            if begin <= i
        )
        if unplanned := sorted(set(mine) - set(plans)):
            raise ReleaseError(f"gate: tests/ci/parts.py SECTIONS name no part {unplanned} at {commit[:12]}")
        for part in mine:
            all_counts, run_counts = plans[part]
            all_counts[name] += 1
            if not is_uses:
                run_counts[name] += 1
        if name == setup_name:
            for part in parts_tuple:
                if part not in mine:
                    for counts in plans[part]:
                        counts[PARTS_PIXI_STEP] += 1
    return plans


def _step_list_faults(given: Counter[str], wanted: Counter[str]) -> str:
    """Say how a list of steps differs from the wanted one, or nothing when they are the same."""
    missing = sorted(name for name in wanted if given[name] == 0)
    unknown = sorted(name for name in given if name not in wanted)
    wrong_counts = sorted(
        f"{name} (got {given[name]}, expected {wanted[name]})" for name in wanted if 0 < given[name] != wanted[name]
    )
    details: list[str] = []
    if missing:
        details.append(f"missing {len(missing)} step(s): {', '.join(missing)}")
    if unknown:
        details.append(f"unknown step(s): {', '.join(unknown)}")
    if wrong_counts:
        details.append(f"wrong step count(s): {', '.join(wrong_counts)}")
    return "; ".join(details)


def _validate_ci_step_list(
    sys_name: str,
    run: GateCiRun,
    ci_steps: list[tuple[str, bool]],
    parts_plans: dict[str, tuple[Counter[str], Counter[str]]] | None,
    problems: list[str],
) -> None:
    given: Counter[str] = Counter(run.steps)
    if run.parts is None:
        if faults := _step_list_faults(given, Counter(name for name, _is_uses in ci_steps)):
            problems.append(f"gate: ci.{sys_name}.steps does not match ci.yml ({faults})")
        return
    if parts_plans is None:
        problems.append(f"gate: ci.{sys_name} has parts, and its commit has no tests/ci/parts.py")
        return

    details: list[str] = []
    if missing := [part for part in parts_plans if part not in run.parts]:
        details.append(f"missing part(s): {', '.join(missing)}")
    if unknown := sorted(set(run.parts) - set(parts_plans)):
        details.append(f"unknown part(s): {', '.join(unknown)}")
    for part, (with_uses, run_only) in parts_plans.items():
        steps = Counter(run.parts.get(part, ()))
        if part in run.parts and steps not in (with_uses, run_only):
            wanted = with_uses if any(steps[name] for name in with_uses if name not in run_only) else run_only
            details.append(f"part {part} ({_step_list_faults(steps, wanted)})")
    if details:
        problems.append(f"gate: ci.{sys_name}.parts does not match tests/ci/parts.py ({'; '.join(details)})")
    if given != Counter(name for steps in run.parts.values() for name in steps):
        problems.append(f"gate: ci.{sys_name}.steps does not have the steps of its parts")


def parse_gate_results(path: Path) -> GateResults:
    if not path.is_file():
        raise ReleaseError(f"Gate results file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"Could not read gate file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ReleaseError(f"Gate file {path} must be a JSON object.")

    problems: list[str] = []
    extra_top = sorted(set(raw.keys()) - {"ci", "writer_family", "readings"})
    if extra_top:
        problems.append(f"gate file: unknown top-level key(s): {', '.join(extra_top)}")

    writer_family_s = _canonical_family(raw.get("writer_family"), "writer_family", problems)

    ci_raw = raw.get("ci")
    ci_runs: dict[str, GateCiRun] = {}
    if not isinstance(ci_raw, dict):
        problems.append("gate file: 'ci' must be an object with keys 'ubuntu-24.04' and 'ubuntu-26.04'")
    else:
        extra_ci = sorted(set(ci_raw.keys()) - set(FAST_UBUNTU_SLOTS))
        if extra_ci:
            problems.append(f"gate file: unknown ci system(s): {', '.join(extra_ci)}")
        allowed_ci_keys = {
            "system", "commit", "result", "passed", "failed", "output_sha256", "steps", "parts",
            "from_commit", "from_parts",
        }
        for sys_name in FAST_UBUNTU_SLOTS:
            entry = ci_raw.get(sys_name)
            if not isinstance(entry, dict):
                problems.append(f"gate file: missing or invalid ci.{sys_name}")
                continue
            extra_keys = sorted(set(entry.keys()) - allowed_ci_keys)
            if extra_keys:
                problems.append(f"gate file: ci.{sys_name} has unknown key(s): {', '.join(extra_keys)}")
            entry_sys = entry.get("system")
            c = entry.get("commit")
            res = entry.get("result")
            passed = entry.get("passed")
            failed = entry.get("failed")
            out_sha = entry.get("output_sha256")
            steps_raw = entry.get("steps")
            row_bad = False
            if not is_single_line(entry_sys) or str(entry_sys).strip() != sys_name:
                problems.append(f"gate file: ci.{sys_name}.system must equal {sys_name!r}, got {entry_sys!r}")
                row_bad = True
            if not isinstance(c, str) or not COMMIT_RE.fullmatch(c):
                problems.append(f"gate file: ci.{sys_name}.commit must be a 40-char commit hash")
                row_bad = True
            if not is_single_line(res):
                problems.append(f"gate file: ci.{sys_name}.result must be a non-empty string")
                row_bad = True
            if not _is_exact_int(passed) or passed <= 0:
                problems.append(f"gate file: ci.{sys_name}.passed must be a positive integer")
                row_bad = True
            if not _is_exact_int(failed) or failed < 0:
                problems.append(f"gate file: ci.{sys_name}.failed must be a non-negative integer")
                row_bad = True
            if not isinstance(out_sha, str) or not HEX64_RE.fullmatch(out_sha):
                problems.append(f"gate file: ci.{sys_name}.output_sha256 must be a 64-char SHA-256")
                row_bad = True
            clean_steps: list[str] = []
            if not isinstance(steps_raw, list) or not steps_raw:
                problems.append(f"gate file: ci.{sys_name}.steps must be a non-empty list of passed step names")
                row_bad = True
            else:
                for s_idx, s_val in enumerate(steps_raw):
                    if not is_single_line(s_val):
                        problems.append(f"gate file: ci.{sys_name}.steps[{s_idx}] must be a non-empty single-line string")
                        row_bad = True
                    else:
                        clean_steps.append(str(s_val).strip())
            from_raw = entry.get("from_commit", "")
            if from_raw and (not isinstance(from_raw, str) or not COMMIT_RE.fullmatch(from_raw)):
                problems.append(f"gate file: ci.{sys_name}.from_commit must be a 40-char commit hash")
                row_bad = True
            parts_raw = entry.get("parts")
            clean_parts: dict[str, tuple[str, ...]] | None = None
            if "parts" in entry:
                if (
                    not isinstance(parts_raw, dict)
                    or not parts_raw
                    or not all(is_single_line(part) for part in parts_raw)
                    or not all(isinstance(names, list) and names for names in parts_raw.values())
                    or not all(is_single_line(name) for names in parts_raw.values() for name in names)
                ):
                    problems.append(f"gate file: ci.{sys_name}.parts must name each part with its passed steps")
                    row_bad = True
                else:
                    clean_parts = {part: tuple(name.strip() for name in names) for part, names in parts_raw.items()}
            from_parts_raw = entry.get("from_parts")
            clean_from_parts: dict[str, tuple[str, ...]] | None = None
            if "from_parts" in entry:
                if not from_raw:
                    problems.append(f"gate file: ci.{sys_name}.from_parts needs from_commit")
                    row_bad = True
                elif (
                    not isinstance(from_parts_raw, dict)
                    or not from_parts_raw
                    or not all(is_single_line(part) for part in from_parts_raw)
                    or not all(isinstance(names, list) and names for names in from_parts_raw.values())
                    or not all(is_single_line(name) for names in from_parts_raw.values() for name in names)
                ):
                    problems.append(f"gate file: ci.{sys_name}.from_parts must name each part with its passed steps")
                    row_bad = True
                else:
                    clean_from_parts = {
                        part: tuple(name.strip() for name in names) for part, names in from_parts_raw.items()
                    }
            if not row_bad:
                ci_runs[sys_name] = GateCiRun(
                    system=str(entry_sys).strip(),
                    commit=str(c),
                    result=str(res).strip(),
                    passed=int(passed),
                    failed=int(failed),
                    output_sha256=str(out_sha),
                    steps=tuple(clean_steps),
                    parts=clean_parts,
                    from_commit=str(from_raw) if from_raw else "",
                    from_parts=clean_from_parts,
                )

    readings_raw = raw.get("readings")
    readings: list[GateReading] = []
    if not isinstance(readings_raw, list) or not readings_raw:
        problems.append("gate file: 'readings' must be a non-empty list")
    else:
        for idx, entry in enumerate(readings_raw):
            if not isinstance(entry, dict):
                problems.append(f"gate file: readings[{idx}] must be an object")
                continue
            extra_keys = sorted(set(entry.keys()) - {"family", "commit", "verdict", "report_sha256"})
            if extra_keys:
                problems.append(f"gate file: readings[{idx}] has unknown key(s): {', '.join(extra_keys)}")
            before = len(problems)
            fam = _canonical_family(entry.get("family"), f"readings[{idx}].family", problems)
            c = entry.get("commit")
            verdict = entry.get("verdict")
            rsha = entry.get("report_sha256")
            row_bad = len(problems) > before
            if not isinstance(c, str) or not COMMIT_RE.fullmatch(c):
                problems.append(f"gate file: readings[{idx}].commit must be a 40-char commit hash")
                row_bad = True
            if not is_single_line(verdict):
                problems.append(f"gate file: readings[{idx}].verdict is missing or invalid")
                row_bad = True
            if not isinstance(rsha, str) or not HEX64_RE.fullmatch(rsha):
                problems.append(f"gate file: readings[{idx}].report_sha256 must be a 64-char SHA-256")
                row_bad = True
            if not row_bad:
                readings.append(
                    GateReading(
                        family=fam,
                        commit=str(c),
                        verdict=str(verdict).strip(),
                        report_sha256=str(rsha),
                    )
                )

    if problems:
        raise ReleaseError(problems)
    return GateResults(ci=ci_runs, writer_family=writer_family_s, readings=tuple(readings))


def _changed_paths(repo: Path, old: str, new: str) -> tuple[str, ...]:
    try:
        before = evidence.entries(repo, evidence.tree_of(repo, old))
        after = evidence.entries(repo, evidence.tree_of(repo, new))
    except evidence.Unknown:
        return ()
    return tuple(sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name)))


def _only_tests_or_pages(paths: Sequence[str]) -> bool:
    return all(path.startswith("tests/") or evidence.is_page(path) for path in paths)


def _ci_plan_of(repo: Path, commit: str) -> dict[str, list[dict[str, object]]] | None:
    """The plan of tests/ci/parts.py for ci.yml at `commit`, or None when that cannot be read."""
    try:
        workflow = evidence.git(repo, "show", f"{commit}:.github/workflows/ci.yml")
        parts_src = evidence.git(repo, "show", f"{commit}:tests/ci/parts.py")
        evidence_src = evidence.git(repo, "show", f"{commit}:packaging/evidence.py")
    except evidence.Unknown:
        return None
    with tempfile.TemporaryDirectory(prefix="sandyard-ci-plan-") as tmp:
        root = Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / "tests" / "ci").mkdir(parents=True)
        (root / "packaging").mkdir()
        (root / ".github/workflows/ci.yml").write_bytes(workflow)
        (root / "tests/ci/parts.py").write_bytes(parts_src)
        (root / "packaging/evidence.py").write_bytes(evidence_src)
        spec = importlib.util.spec_from_file_location(
            f"sandyard_ci_parts_{commit[:12]}", root / "tests/ci/parts.py"
        )
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
            _env, steps = module.the_job(workflow.decode("utf-8"))
            planned = module.plan(steps)
        except (Exception, SystemExit):
            return None
        if not isinstance(planned, dict):
            return None
        return planned


def _parts_for_changed_files(repo: Path, commit: str, paths: Sequence[str]) -> tuple[str, ...] | None:
    """The parts that hold these changed files, or None when that cannot be shown and every part must run."""
    planned = _ci_plan_of(repo, commit)
    if planned is None:
        return None
    owners: dict[str, set[str]] = {}
    for part, steps in planned.items():
        for step in steps:
            run = str(step.get("run") or "")
            for name in re.findall(r"--test\s+([A-Za-z0-9_]+)", run):
                owners.setdefault(name, set()).add(str(part))
    needed = {"checks"}
    for path in paths:
        if evidence.is_page(path):
            return None
        if not path.startswith("tests/"):
            return None
        if path.startswith(("tests/helpers/", "tests/ci/", "tests/release/")):
            return None
        match = re.fullmatch(r"tests/([a-z0-9_]+)(?:\.rs|/.*)", path)
        if match is None:
            return None
        name = match.group(1)
        held = owners.get(name)
        if not held:
            return None
        needed.update(held)
    return tuple(part for part in ("checks", "walls", "prove", "memory", "tasks", "yards") if part in needed)


def _gate_commit_counts(repo: Path, tested_commit: str, candidate_commit: str) -> str:
    """Complete checks count only for the commit they ran on."""
    if tested_commit == candidate_commit:
        return ""
    return f"the complete check is for {tested_commit[:12]}, not {candidate_commit[:12]}"


def evidence_made_for(
    repo: Path,
    commit: str,
    autos: Sequence[AutoResults],
    sessions: Sequence[SessionResults],
    measures: Sequence[MeasureResults],
    first_try: dict[str, dict] | None,
    gate: GateResults | None = None,
    arm64: Arm64Release | None = None,
) -> list[str]:
    """Page lines for each piece that was made for a commit other than the one released."""
    notes: list[str] = []
    for auto in autos:
        made = commit_of_tree(repo, auto.tests_tree, commit) if COMMIT_RE.fullmatch(auto.tests_tree) else ""
        if made and made != commit:
            notes.append(f"installed suite on {auto.system} was made for commit `{made}`")
    for sess in sessions:
        made = commit_of_tree(repo, sess.tests_tree, commit) if COMMIT_RE.fullmatch(sess.tests_tree) else ""
        if made and made != commit:
            notes.append(f"Debian session ({sess.kind}) was made for commit `{made}`")
    for measure in measures:
        made = commit_of_tree(repo, measure.source_tree, commit) if COMMIT_RE.fullmatch(measure.source_tree) else ""
        if made and made != commit:
            notes.append(f"measurement on {measure.system} was made for commit `{made}`")
    if first_try:
        made_commits = {str(rec.get("commit", "")) for rec in first_try.values()}
        for made in sorted(made_commits):
            if COMMIT_RE.fullmatch(made) and made != commit:
                notes.append(f"first try was made for commit `{made}`")
    if gate is not None:
        for sys_name, run in gate.ci.items():
            earlier = run.from_commit
            if COMMIT_RE.fullmatch(earlier) and earlier != commit:
                notes.append(f"complete check on {sys_name} was made for commit `{earlier}`")
    if arm64 is not None:
        auto = arm64.day.auto
        made = commit_of_tree(repo, auto.tests_tree, commit) if COMMIT_RE.fullmatch(auto.tests_tree) else ""
        if made and made != commit:
            notes.append(f"Arm64 installed suite on {auto.system} was made for commit `{made}`")
    return notes


def public_run_refusal(repo: Path, commit: str, version: str, run_number: str, log_path: Path) -> str:
    """Why this public six-part log does not stand for `commit`. The log file is read here; no server is asked."""
    if not PUBLIC_RUN_RE.fullmatch(run_number):
        return f"the public run number {run_number!r} is not a run number"
    if _rev(repo, f"refs/tags/v{version}"):
        return f"the public run must be named before the tag v{version}"
    if not log_path.is_file():
        return f"the public run log is missing: {log_path}"
    try:
        entry = gate_ci.parse_ci_logs([log_path], system="ubuntu-24.04", commit=commit)
    except (gate_ci.GateCiError, OSError) as exc:
        return f"public run {run_number}: {exc}"
    if entry.get("result") != "passed":
        return f"public run {run_number} is not green"
    parts = entry.get("parts")
    if not isinstance(parts, dict) or set(parts) != {"checks", "walls", "prove", "memory", "tasks", "yards"}:
        return f"public run {run_number} is not the six-part run"
    run = GateCiRun(
        system="ubuntu-24.04",
        commit=commit,
        result=str(entry.get("result", "")),
        passed=int(entry.get("passed", 0) or 0),
        failed=int(entry.get("failed", 0) or 0),
        output_sha256=str(entry.get("output_sha256", "")),
        steps=tuple(str(name) for name in entry.get("steps") or ()),
        parts={str(part): tuple(str(name) for name in names) for part, names in parts.items()},
    )
    try:
        wf_steps = _ci_workflow_steps(repo, commit)
        p_plans = _ci_parts_step_counts(repo, commit, wf_steps)
    except ReleaseError as exc:
        return f"public run {run_number}: {exc.problems[0]}"
    problems: list[str] = []
    _validate_ci_step_list("ubuntu-24.04", run, wf_steps, p_plans, problems)
    if problems:
        return f"public run {run_number}: {problems[0]}"
    return ""


def gate_exception_refusal(
    repo: Path,
    released: str,
    earlier: str,
    parts_of_released: dict[str, tuple[str, ...]] | None,
) -> str:
    """Why a whole green check of `earlier` plus parts of `released` does not stand for `released`."""
    if not COMMIT_RE.fullmatch(earlier) or not _rev(repo, f"{earlier}^{{commit}}"):
        return "the earlier complete check does not name its commit"
    if not related_commits(repo, earlier, released):
        return (
            f"commit {earlier[:12]} is not an ancestor of {released[:12]}, "
            "and they do not have the same first public parent"
        )
    try:
        if evidence.source_digest(repo, earlier) != evidence.source_digest(repo, released):
            return "the program digest differs"
    except evidence.Unknown as exc:
        return f"the program digest is not known ({exc})"
    changed = _changed_paths(repo, earlier, released)
    if not changed or not _only_tests_or_pages(changed):
        first = next((path for path in changed if not path.startswith("tests/") and not evidence.is_page(path)), changed[0] if changed else "")
        return f"more than tests or pages differ: {first}" if first else "nothing differs, so the check must be for this commit"
    wanted = _parts_for_changed_files(repo, released, changed)
    if wanted is None:
        wanted = ("checks", "walls", "prove", "memory", "tasks", "yards")
    if not parts_of_released:
        return "the parts of this commit are missing"
    missing = [part for part in wanted if part not in parts_of_released]
    if missing:
        return f"missing green part(s) of this commit: {', '.join(missing)}"
    return ""


def validate_gate_results(
    repo: Path,
    commit: str,
    gate: GateResults,
    *,
    protected_changed: bool,
) -> None:
    problems: list[str] = []
    if gate.writer_family not in GATE_MODEL_FAMILIES:
        allowed = ", ".join(GATE_MODEL_FAMILIES)
        problems.append(f"gate: writer_family {gate.writer_family!r} must be one of: {allowed}")

    plan_cache: dict[
        str, tuple[list[tuple[str, bool]], dict[str, tuple[Counter[str], Counter[str]]] | None] | None
    ] = {}
    for sys_name in FAST_UBUNTU_SLOTS:
        run = gate.ci.get(sys_name)
        if run is None:
            problems.append(f"gate: missing complete CI run for {sys_name}")
            continue
        if run.system != sys_name:
            problems.append(f"gate: ci.{sys_name}.system is {run.system!r}, expected {sys_name!r}")
        if run.result != "passed":
            problems.append(f"gate: ci.{sys_name} result is {run.result!r}, not 'passed'")
        if run.failed != 0:
            problems.append(f"gate: ci.{sys_name} has {run.failed} failed test(s)")
        if run.passed != len(run.steps):
            problems.append(f"gate: ci.{sys_name} says {run.passed} passed and names {len(run.steps)} step(s)")
        if run.from_commit:
            if run.commit != commit:
                problems.append(f"gate: ci.{sys_name} commit {run.commit[:12]} is not {commit[:12]}")
            if why := gate_exception_refusal(repo, commit, run.from_commit, run.parts):
                problems.append(f"gate: ci.{sys_name} does not count for {commit[:12]}: {why}")
        elif why := _gate_commit_counts(repo, run.commit, commit):
            problems.append(f"gate: ci.{sys_name} commit {run.commit[:12]} does not count for {commit[:12]}: {why}")
        plan_key = run.from_commit or run.commit
        if plan_key not in plan_cache:
            try:
                wf_steps = _ci_workflow_steps(repo, plan_key)
                p_plans = _ci_parts_step_counts(repo, run.commit, wf_steps)
                plan_cache[plan_key] = (wf_steps, p_plans)
            except ReleaseError as exc:
                problems.extend(exc.problems)
                plan_cache[plan_key] = None
        cached = plan_cache[plan_key]
        if cached is not None:
            wf_steps, p_plans = cached
            if run.from_commit:
                if run.from_parts:
                    earlier = GateCiRun(
                        system=run.system,
                        commit=run.from_commit,
                        result="passed",
                        passed=run.passed,
                        failed=0,
                        output_sha256=run.output_sha256,
                        steps=run.steps,
                        parts=run.from_parts,
                    )
                    try:
                        wf_earlier = _ci_workflow_steps(repo, run.from_commit)
                        plans_earlier = _ci_parts_step_counts(repo, run.from_commit, wf_earlier)
                    except ReleaseError as exc:
                        problems.extend(exc.problems)
                    else:
                        _validate_ci_step_list(sys_name, earlier, wf_earlier, plans_earlier, problems)
                else:
                    given = Counter(run.steps)
                    if faults := _step_list_faults(given, Counter(name for name, _is_uses in wf_steps)):
                        problems.append(
                            f"gate: ci.{sys_name}.steps does not match ci.yml of {run.from_commit[:12]} ({faults})"
                        )
                if p_plans is None:
                    problems.append(f"gate: ci.{sys_name} has parts, and {commit[:12]} has no tests/ci/parts.py")
                elif run.parts:
                    for part, steps_of_part in run.parts.items():
                        if part not in p_plans:
                            problems.append(f"gate: ci.{sys_name} has unknown part {part}")
                            continue
                        with_uses, run_only = p_plans[part]
                        steps = Counter(steps_of_part)
                        if steps not in (with_uses, run_only):
                            problems.append(f"gate: ci.{sys_name} part {part} does not match tests/ci/parts.py")
            else:
                _validate_ci_step_list(sys_name, run, wf_steps, p_plans, problems)

    if len(gate.ci) == 2:
        r24, r26 = gate.ci.get("ubuntu-24.04"), gate.ci.get("ubuntu-26.04")
        if r24 is not None and r26 is not None and r24.output_sha256 == r26.output_sha256:
            problems.append(
                f"gate: ci.ubuntu-24.04 and ci.ubuntu-26.04 share the same output_sha256 ({r24.output_sha256}); "
                "each Ubuntu release must have its own CI run output"
            )

    writer_norm = gate.writer_family.lower()
    independent_families: set[str] = set()
    seen_reports: set[str] = set()
    for idx, reading in enumerate(gate.readings):
        fam_norm = reading.family.lower()
        if fam_norm not in GATE_MODEL_FAMILIES:
            allowed = ", ".join(GATE_MODEL_FAMILIES)
            problems.append(f"gate: readings[{idx}].family {reading.family!r} must be one of: {allowed}")
        if reading.verdict != "READY":
            problems.append(f"gate: readings[{idx}] ({reading.family}) verdict is {reading.verdict!r}, not 'READY'")
        if why := _gate_commit_counts(repo, reading.commit, commit):
            problems.append(
                f"gate: readings[{idx}] ({reading.family}) commit {reading.commit[:12]} "
                f"does not count for {commit[:12]}: {why}"
            )
        if reading.report_sha256 in seen_reports:
            problems.append(
                f"gate: readings[{idx}] ({reading.family}) reuses report_sha256 {reading.report_sha256}; "
                "every reading must have its own report"
            )
        seen_reports.add(reading.report_sha256)
        if fam_norm in GATE_MODEL_FAMILIES and fam_norm != writer_norm and reading.verdict == "READY":
            independent_families.add(fam_norm)

    need_families = 2 if protected_changed else 1
    if len(independent_families) < need_families:
        kind = "protected part changed" if protected_changed else "fast release"
        problems.append(
            f"gate: {kind} requires READY readings from at least {need_families} model family/families "
            f"other than writer family {gate.writer_family!r}; found {len(independent_families)}"
        )

    if problems:
        raise ReleaseError(problems)


def parse_measure_results(path: Path) -> MeasureResults:
    if not path.is_file():
        raise ReleaseError(f"Measurement results file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"Could not read measurement file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ReleaseError(f"Measurement file {path} must be a JSON object.")

    wanted = raw.get("wanted")
    results = raw.get("results")
    if not isinstance(wanted, dict) or not isinstance(results, dict):
        raise ReleaseError(f"Measurement file {path.name} must contain 'wanted' and 'results' objects.")

    problems: list[str] = []
    system = wanted.get("system")
    arch = wanted.get("arch")
    source_tree = wanted.get("source_tree")
    wanted_problems_raw = wanted.get("problems")
    if not is_single_line(system) or str(system).strip() not in MEASURE_SYSTEMS:
        problems.append(f"measure ({path.name}): unknown or missing wanted.system {system!r}")
    if not is_single_line(arch):
        problems.append(f"measure ({path.name}): missing or invalid wanted.arch")
    if not isinstance(source_tree, str) or not COMMIT_RE.fullmatch(source_tree):
        problems.append(f"measure ({path.name}): missing or invalid wanted.source_tree")
    if not isinstance(wanted_problems_raw, list) or not all(isinstance(p, str) for p in wanted_problems_raw):
        problems.append(f"measure ({path.name}): wanted.problems must be a list of strings")

    versions = wanted.get("versions")
    new_v = versions.get("new") if isinstance(versions, dict) else None
    old_v = versions.get("old") if isinstance(versions, dict) else None
    if not isinstance(new_v, dict):
        problems.append(f"measure ({path.name}): missing wanted.versions.new")
        new_v = {}
    for k in ("commit", "archive_sha256", "sandyard_sha256", "wall_sha256"):
        if not is_single_line(new_v.get(k)):
            problems.append(f"measure ({path.name}): missing wanted.versions.new.{k}")
    old_commit = ""
    old_archive_sha = ""
    if old_v is not None:
        if not isinstance(old_v, dict):
            problems.append(f"measure ({path.name}): wanted.versions.old must be an object")
        else:
            oc = old_v.get("commit")
            oa = old_v.get("archive_sha256")
            if not is_single_line(oc) or not is_single_line(oa):
                problems.append(f"measure ({path.name}): wanted.versions.old missing commit or archive_sha256")
            else:
                old_commit = str(oc).strip()
                old_archive_sha = str(oa).strip()

    def read_kind(kind: str) -> tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        entry = results.get(kind)
        if not isinstance(entry, dict):
            problems.append(f"measure ({path.name}): missing results.{kind}")
            return "", (), (), ()
        verdict = entry.get("verdict")
        if not is_single_line(verdict):
            problems.append(f"measure ({path.name}): missing results.{kind}.verdict")
            verdict_s = ""
        else:
            verdict_s = str(verdict).strip()
        lists: dict[str, tuple[str, ...]] = {}
        for field_name in ("numbers", "exceeded", "problems"):
            val = entry.get(field_name)
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                problems.append(f"measure ({path.name}): results.{kind}.{field_name} must be a list of strings")
                lists[field_name] = ()
            else:
                lists[field_name] = tuple(val)
        return verdict_s, lists["numbers"], lists["exceeded"], lists["problems"]

    s_verdict, s_nums, s_exc, s_prob = read_kind("start")
    m_verdict, m_nums, m_exc, m_prob = read_kind("memory")
    if problems:
        raise ReleaseError(problems)

    return MeasureResults(
        system=str(system).strip(),
        arch=str(arch).strip(),
        source_tree=str(source_tree),
        commit=str(new_v["commit"]).strip(),
        archive_sha256=str(new_v["archive_sha256"]).strip(),
        sandyard_sha256=str(new_v["sandyard_sha256"]).strip(),
        wall_sha256=str(new_v["wall_sha256"]).strip(),
        wanted_problems=tuple(wanted_problems_raw),
        start_verdict=s_verdict,
        memory_verdict=m_verdict,
        start_numbers=s_nums,
        memory_numbers=m_nums,
        start_exceeded=s_exc,
        memory_exceeded=m_exc,
        start_problems=s_prob,
        memory_problems=m_prob,
        old_commit=old_commit,
        old_archive_sha256=old_archive_sha,
    )


def validate_measure_results(
    repo: Path,
    commit: str,
    built: BuiltArchive,
    measures: Sequence[MeasureResults],
) -> None:
    problems: list[str] = []
    seen_systems: set[str] = set()
    expected_build = built.source or built.commit
    expected_tree = run_git(repo, "rev-parse", f"{commit}^{{tree}}").strip()
    for m in measures:
        tag = f"measure ({m.system})"
        if m.system in seen_systems:
            problems.append(f"{tag}: duplicate measurement results")
        seen_systems.add(m.system)
        made = commit_of_tree(repo, m.source_tree, commit) if COMMIT_RE.fullmatch(m.source_tree) else ""
        if m.source_tree != expected_tree:
            if why := carry_refusal(
                repo,
                tag,
                made,
                commit,
                recorded_archive=m.archive_sha256,
                built_archive=built.archive_sha256,
                test_files=MEASURE_TEST_FILES,
                prefixes=(HELPER_PREFIX,),
            ):
                problems.append(why)
        if m.arch != "x86_64":
            problems.append(f"{tag}: architecture is {m.arch!r}, expected 'x86_64'")
        if m.wanted_problems:
            problems.append(f"{tag}: judge reported archive/source problems: {'; '.join(m.wanted_problems)}")
        if m.commit != expected_build:
            problems.append(f"{tag}: commit/source {m.commit!r} does not match expected {expected_build!r}")
        if m.archive_sha256 != built.archive_sha256:
            problems.append(f"{tag}: archive_sha256 mismatch ({m.archive_sha256} != {built.archive_sha256})")
        if m.sandyard_sha256 != built.sandyard_sha256:
            problems.append(f"{tag}: sandyard_sha256 mismatch ({m.sandyard_sha256} != {built.sandyard_sha256})")
        if m.wall_sha256 != built.sandyard_wall_sha256:
            problems.append(f"{tag}: wall_sha256 mismatch ({m.wall_sha256} != {built.sandyard_wall_sha256})")
        for kind, verdict, nums, exc, probs in (
            ("start", m.start_verdict, m.start_numbers, m.start_exceeded, m.start_problems),
            ("memory", m.memory_verdict, m.memory_numbers, m.memory_exceeded, m.memory_problems),
        ):
            if verdict != "passed":
                problems.append(f"{tag}: {kind} verdict is {verdict!r}, not 'passed'")
            if exc:
                problems.append(f"{tag}: {kind} exceeded limit: {'; '.join(exc)}")
            if probs:
                problems.append(f"{tag}: {kind} problems: {'; '.join(probs)}")
            if not nums:
                problems.append(f"{tag}: {kind} has no reported numbers")
    if problems:
        raise ReleaseError(problems)


def pages_of(repo: Path, commit: str) -> dict[str, str]:
    """Every page of the commit that people read: Markdown and HTML."""
    names = run_git(repo, "ls-tree", "-r", "-z", "--name-only", commit).split("\0")
    return {
        name: run_git(repo, "show", f"{commit}:{name}")
        for name in names
        if name.endswith(PAGE_ENDS)
    }


def open_places(pages: dict[str, str]) -> list[str]:
    """One line for each sentence that still waits for a result of the Arm64 server."""
    found: list[str] = []
    for name, text in pages.items():
        whole = list(OPEN_PLACE_RE.finditer(text))
        for place in whole:
            step, sentence = place[1], " ".join(place[2].split())
            line = text.count("\n", 0, place.start()) + 1
            if step in ARM64_STEPS:
                why = f"step {step}, {ARM64_STEPS[step]}"
            elif step == ARM64_ALL_STEPS:
                why = "every step of the day"
            else:
                why = f"NO SUCH STEP: {step}"
            found.append(f"{name}:{line}: open until the Arm64 server has shown it ({why}): {sentence}")
        for word in OPEN_WORD_RE.finditer(text):
            if not any(place.start() <= word.start() < place.end() for place in whole):
                line = text.count("\n", 0, word.start()) + 1
                found.append(f"{name}:{line}: an open place for Arm64 that is not written as it must be: {word[0]!r}")
    return found


def offers_arm64(pages: dict[str, str]) -> bool:
    return ARM64_HEADING in pages.get(ARM64_PAGE, "").splitlines()


def check_pages(pages: dict[str, str], *, arm64: bool) -> None:
    """No open place, and Arm64 on the pages exactly when the release has an archive for it."""
    problems = open_places(pages)
    offered = offers_arm64(pages)
    if offered and not arm64:
        problems.append(
            f"{ARM64_PAGE} offers Arm64 ({ARM64_HEADING!r}), and this release has no archive for it: "
            "pass --arm64, or take Arm64 off the pages."
        )
    if arm64 and not offered:
        problems.append(f"{ARM64_PAGE} does not offer Arm64: {ARM64_HEADING!r} is missing.")
    if problems:
        raise ReleaseError(problems)


def read_arm64_day(folder: Path, commit: str, *, rehearsal: bool, repo: Path | None = None) -> Arm64Day:
    """The results of the test day, only when every step is there, green and from this commit.

    With `repo` it can be an earlier commit, when only pages have changed since then. The steps are made from
    more than the tests, so nothing says which of them another change is for.
    """
    problems: list[str] = []
    same = {commit}

    def counts(named: object) -> bool:
        if named not in same and repo is not None and isinstance(named, str) and COMMIT_RE.fullmatch(named):
            since = evidence.again(repo, named, commit)
            if not since.everything and all(evidence.is_page(name) for name in since.changed):
                same.add(named)
        return named in same

    words: list[str] = []
    for step in ARM64_STEPS:
        path = folder / step / "end.json"
        try:
            end = json.loads(path.read_text(encoding="utf-8"))
            how = {key: end[key] for key in ("step", "commit", "result", "code", "rehearsal")}
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append(f"Arm64 step {step} has no readable result ({type(exc).__name__}: {exc})")
            continue
        if how["step"] != step:
            problems.append(f"Arm64 step {step} holds the result of {how['step']!r}")
        if not counts(how["commit"]):
            problems.append(f"Arm64 step {step} was made with commit {how['commit']!r}, not {commit}")
        if (how["result"], how["code"]) != ("success", "0") and step != ARM64_ONLY_MEASURED:
            problems.append(f"Arm64 step {step} is not green ({how['result']!r}, {how['code']!r})")
        if how["rehearsal"] != "":
            words.append(str(how["rehearsal"]))
            if not rehearsal:
                problems.append(f"Arm64 step {step} is made up or from a rehearsal ({how['rehearsal']!r})")
    if problems:
        raise ReleaseError(problems)

    auto = parse_auto_results(folder / "09-table" / "files" / "release-results.json")
    if auto.arch != "aarch64" or system_key_for(auto.os_id, auto.os_version_id) != "ubuntu-24.04":
        problems.append(f"Arm64 results are from {auto.system} ({auto.arch or 'processor not named'}), not Ubuntu 24.04 (aarch64)")
    try:
        info = (folder / "04-archive" / "files" / "build-info").read_text(encoding="utf-8")
        numbers = (folder / ARM64_ONLY_MEASURED / "files" / "numbers.txt").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReleaseError([*problems, f"Arm64 results are not complete: {exc}"]) from exc
    installers = re.findall(r"^install_sha256=([0-9a-f]{64})$", info, flags=re.M)
    if len(installers) != 1:
        problems.append("Arm64 step 04-archive does not name the installer")
    # A step can be repeated. Then the table may be about the archive of an earlier run of step 04.
    archives = re.findall(r"^archive_sha256=([0-9a-f]{64})$", info, flags=re.M)
    if len(archives) != 1:
        problems.append("Arm64 step 04-archive does not name the archive")
    elif archives[0] != auto.archive_sha256:
        problems.append(
            f"Arm64 steps 04-archive and 09-table are about two archives: 04-archive has {archives[0]}, "
            f"09-table tested {auto.archive_sha256 or 'one that it does not name'}"
        )
    verdict = numbers.strip().rsplit("\n", 1)[-1].strip()
    if not re.fullmatch(r"(Numbers inside|Numbers OUTSIDE) the limits, no verdict\.|No complete numbers, no verdict\.", verdict):
        # A trial of the measuring tool says so in its last line. It counts only where everything is a rehearsal.
        if not rehearsal:
            problems.append(f"Arm64 step {ARM64_ONLY_MEASURED} ends with {verdict!r}, which is no result")
    if problems:
        raise ReleaseError(problems)
    repeated = tuple(
        step for step in ARM64_STEPS if any(folder.glob(f"{step}.before-*"))
    )
    return Arm64Day(
        auto=auto,
        install_sha256=installers[0],
        numbers=verdict,
        repeated=repeated,
        made_up=", ".join(dict.fromkeys(words)),
    )


def parse_session_results(path: Path) -> SessionResults:
    if not path.is_file():
        raise ReleaseError(f"Session results file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"Could not read session results file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ReleaseError(f"Session results file {path} must be a JSON object.")

    problems: list[str] = []
    required = (
        "script",
        "result",
        "system",
        "os_id",
        "os_version_id",
        "kind",
        "kernel",
        "time",
        "version",
        "source",
        "tests_tree",
        "sandyard_sha256",
        "sandyard_wall_sha256",
    )
    for key in required:
        if not is_single_line(raw.get(key)):
            problems.append(f"session results ({path.name}): missing or invalid {key}")
    raw_checks = raw.get("checks")
    checks: list[str] = []
    if not isinstance(raw_checks, list) or not all(is_single_line(c) for c in raw_checks):
        problems.append(f"session results ({path.name}): 'checks' must be a list of non-empty strings")
    else:
        checks = [c.strip() for c in raw_checks]
    if problems:
        raise ReleaseError(problems)
    opt_archive = raw.get("archive_sha256")
    archive_sha = ""
    if opt_archive is not None:
        if not is_single_line(opt_archive):
            raise ReleaseError(f"session results ({path.name}): invalid archive_sha256")
        archive_sha = str(opt_archive).strip()
    return SessionResults(
        script=str(raw["script"]).strip(),
        result=str(raw["result"]).strip(),
        system=str(raw["system"]).strip(),
        os_id=str(raw["os_id"]).strip(),
        os_version_id=str(raw["os_version_id"]).strip(),
        kind=str(raw["kind"]).strip(),
        kernel=str(raw["kernel"]).strip(),
        time=str(raw["time"]).strip(),
        version=str(raw["version"]).strip(),
        source=str(raw["source"]).strip(),
        sandyard_sha256=str(raw["sandyard_sha256"]).strip(),
        sandyard_wall_sha256=str(raw["sandyard_wall_sha256"]).strip(),
        checks=tuple(checks),
        tests_tree=str(raw["tests_tree"]).strip(),
        archive_sha256=archive_sha,
    )


def parse_person_results(path: Path) -> PersonResults:
    if not path.is_file():
        raise ReleaseError(f"Person results file not found: {path}")
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ReleaseError(f"Could not read person results file {path}: {exc}") from exc

    problems: list[str] = []
    extra_top = sorted(set(raw.keys()) - PERSON_TOP_KEYS)
    if extra_top:
        problems.append(f"person results: unknown top-level key(s): {', '.join(extra_top)}")

    renewal = raw.get("sign_in_renewal")
    if renewal not in ("tested", "not tested"):
        problems.append(
            f"person results: sign_in_renewal must be 'tested' or 'not tested', got {renewal!r}"
        )

    raw_rows = raw.get("rows")
    if not isinstance(raw_rows, list):
        problems.append("person results: missing [[rows]] list")
        raise ReleaseError(problems)

    rows: dict[str, PersonRow] = {}
    for idx, entry in enumerate(raw_rows):
        if not isinstance(entry, dict):
            problems.append(f"person results: row {idx} must be a table")
            continue
        extra_keys = sorted(set(entry.keys()) - PERSON_ROW_KEYS)
        if extra_keys:
            problems.append(f"person results: row {idx} has unknown key(s): {', '.join(extra_keys)}")
        req = entry.get("requirement")
        if not is_single_line(req):
            problems.append(f"person results: row {idx} has missing or invalid requirement")
            continue
        assert isinstance(req, str)
        if req in rows:
            problems.append(f"person results: duplicate requirement: {req}")
            continue
        res = entry.get("result")
        if not isinstance(res, str):
            problems.append(f"person results: missing result for: {req}")
            continue
        seen_val = entry.get("seen")
        reason_val = entry.get("reason")
        if seen_val is None and res == "not tested" and reason_val is not None:
            seen_val = reason_val
        date_val = entry.get("date", "")
        machine_val = entry.get("machine", "")
        checksum_val = entry.get("checksum", "")
        wall_checksum_val = entry.get("wall_checksum", "")
        for field_name, val in (
            ("date", date_val),
            ("machine", machine_val),
            ("checksum", checksum_val),
            ("wall_checksum", wall_checksum_val),
            ("seen", "" if seen_val is None else seen_val),
        ):
            if not isinstance(val, str) or "\n" in val or "\r" in val:
                problems.append(f"person results: {field_name} must be a single line for: {req}")
        rows[req] = PersonRow(
            requirement=req.strip(),
            result=res.strip(),
            date=str(date_val).strip() if isinstance(date_val, str) else "",
            machine=str(machine_val).strip() if isinstance(machine_val, str) else "",
            checksum=str(checksum_val).strip() if isinstance(checksum_val, str) else "",
            wall_checksum=str(wall_checksum_val).strip() if isinstance(wall_checksum_val, str) else "",
            seen=str(seen_val).strip() if isinstance(seen_val, str) else "",
        )

    if problems:
        raise ReleaseError(problems)
    return PersonResults(sign_in_renewal=renewal, rows=rows)


def validate_results(
    requirements: list[Requirement],
    built: BuiltArchive,
    auto: AutoResults | Sequence[AutoResults],
    person: PersonResults | None,
    *,
    expected_version: str | None = None,
    expected_arch: str = "x86_64",
    sessions: Sequence[SessionResults] = (),
    shown_elsewhere: Sequence[AutoResults] = (),
    fast: bool = False,
) -> list[str]:
    """Validate all requirements against built archive checksums, source, and version.

    Returns the list of person requirements marked "not tested", or raises ReleaseError
    listing every problem found.
    """
    autos = [auto] if isinstance(auto, AutoResults) else list(auto)
    if not autos:
        raise ReleaseError("At least one automated results file is required.")
    if person is None and not fast:
        raise ReleaseError("Person results (--person) are required for an ordinary release.")

    problems: list[str] = []
    req_by_text = {r.text: r for r in requirements}
    release_run = load_release_run()
    multi = len(autos) > 1 or bool(sessions) or fast
    seen_system_kinds: set[tuple[str, str]] = set()
    seen_versions: set[str] = set()
    passed_any: dict[str, bool] = {r.text: False for r in requirements if not r.needs_person}
    any_version = any(bool(a.version) for a in autos)

    for run_auto in autos:
        tag = f" ({run_auto.system})" if multi else ""
        if run_auto.arch and run_auto.arch != expected_arch:
            problems.append(
                f"automated results{tag} architecture mismatch: "
                f"results have {run_auto.arch!r}, expected {expected_arch!r}"
            )
        if run_auto.sandyard_sha256 != built.sandyard_sha256:
            problems.append(
                f"automated results{tag} checksum mismatch for sandyard: "
                f"results have {run_auto.sandyard_sha256}, built archive has {built.sandyard_sha256}"
            )
        if run_auto.sandyard_wall_sha256 != built.sandyard_wall_sha256:
            problems.append(
                f"automated results{tag} checksum mismatch for sandyard-wall: "
                f"results have {run_auto.sandyard_wall_sha256}, built archive has {built.sandyard_wall_sha256}"
            )
        if not run_auto.archive_sha256:
            problems.append(
                f"automated results{tag} do not name the archive that was tested "
                f"(run tests/release/run.py again on {run_auto.system} with --archive of this release)"
            )
        elif run_auto.archive_sha256 != built.archive_sha256:
            problems.append(
                f"automated results{tag} checksum mismatch for the archive: "
                f"results have {run_auto.archive_sha256}, built archive has {built.archive_sha256}"
            )
        if not run_auto.source:
            problems.append(f"automated results{tag}: missing source")
        elif not source_matches(run_auto.source, built.source):
            problems.append(
                f"automated results{tag} source mismatch: "
                f"results have {run_auto.source!r}, expected {built.source}"
            )
        if (multi or any_version) and not run_auto.version:
            problems.append(f"automated results{tag}: missing version")
        elif run_auto.version:
            seen_versions.add(run_auto.version)
            if expected_version is not None and run_auto.version != expected_version:
                problems.append(
                    f"automated results{tag} version mismatch: "
                    f"results have {run_auto.version!r}, expected {expected_version!r}"
                )

        sys_key = auto_system_key(run_auto)
        kind = kind_for(run_auto.desktop_check) if run_auto.desktop_check else None
        if multi:
            if sys_key is None:
                problems.append(
                    f"automated results{tag}: unsupported or missing system identity "
                    f"(os_id={run_auto.os_id!r}, os_version_id={run_auto.os_version_id!r})"
                )
            if kind is None:
                problems.append(
                    f"automated results{tag}: missing or invalid desktop_check "
                    f"({run_auto.desktop_check!r}); expected 'desktop checked' or 'desktop not checked'"
                )
            if sys_key is not None and kind is not None:
                pair = (sys_key, kind)
                if pair in seen_system_kinds:
                    problems.append(
                        f"duplicate automated results for {slot_label(sys_key, kind)} ({kind})"
                    )
                else:
                    seen_system_kinds.add(pair)
        else:
            if run_auto.os_id and sys_key is None:
                problems.append(
                    f"automated results: unsupported system identity "
                    f"(os_id={run_auto.os_id!r}, os_version_id={run_auto.os_version_id!r})"
                )
            if run_auto.desktop_check and kind is None:
                problems.append(
                    f"automated results: invalid desktop_check ({run_auto.desktop_check!r}); "
                    "expected 'desktop checked' or 'desktop not checked'"
                )

        for req_name in run_auto.rows:
            if req_name not in req_by_text:
                problems.append(f"unknown requirement in automated results{tag}: {req_name}")

        not_here = release_run.not_on_system(run_auto.os_id) if run_auto.os_id else {}
        counterparts = release_run.test_counterparts(run_auto.os_id) if run_auto.os_id else {}

        for req in requirements:
            if req.needs_person:
                continue
            entry = run_auto.rows.get(req.text)
            if entry is None:
                problems.append(f"missing automated result{tag}: {req.text}")
                continue
            res = entry.get("result")
            if res == "not_on_system":
                if req.text not in not_here:
                    problems.append(
                        f"unexpected not_on_system{tag} for requirement: {req.text}"
                    )
                else:
                    expected_reason = not_here[req.text]
                    detail = entry.get("detail")
                    if not isinstance(detail, str) or expected_reason not in detail:
                        problems.append(
                            f"not_on_system reason mismatch{tag} for '{req.text}': "
                            f"expected {expected_reason!r}, got {detail!r}"
                        )
                continue
            if res == "skipped":
                problems.append(f"skipped automated requirement{tag}: {req.text}")
            elif res != "passed":
                detail = entry.get("detail")
                suffix = f" ({detail})" if isinstance(detail, str) and detail else ""
                problems.append(f"failed automated requirement{tag} ({res}{suffix}): {req.text}")
            else:
                passed_any[req.text] = True

            expected_tests = tuple(counterparts.get(t, t) for t in req.tests)
            tests = entry.get("tests")
            if not isinstance(tests, list) or not all(isinstance(t, str) and t.strip() for t in tests):
                problems.append(f"automated result{tag} missing test names: {req.text}")
            else:
                missing_tests = [t for t in expected_tests if t not in tests]
                if missing_tests:
                    problems.append(
                        f"automated result{tag} omitted test(s) {', '.join(missing_tests)}: {req.text}"
                    )
                if req.cases and len(tests) != req.cases:
                    problems.append(
                        f"automated result{tag} has {len(tests)} tests, not {req.cases}: {req.text}"
                    )
                test_build = entry.get("test_build")
                if not isinstance(test_build, list) or not all(t in tests for t in test_build):
                    problems.append(
                        f"automated result{tag} does not say which tests had a test build in the place of the "
                        f"installed program (run tests/release/run.py again): {req.text}"
                    )
                # A test counts only when somebody saw that it started the program of the archive, or no
                # Sandyard at all. A test build in the place of the archive counts only where the row says so.
                runs = entry.get("runs")
                runs_by_test: dict[str, list[dict[str, object]]] = {}
                for r in runs if isinstance(runs, list) else []:
                    if isinstance(r, dict) and isinstance(r.get("test"), str):
                        runs_by_test.setdefault(r["test"], []).append(r)
                built_here = test_build if isinstance(test_build, list) else []
                again = f"(run tests/release/run.py again on {run_auto.system}): {req.text}"
                for t in tests if res == "passed" else []:
                    matched_runs = runs_by_test.get(t, [])
                    run_rec = matched_runs[0] if len(matched_runs) == 1 else None
                    started = run_rec.get("started") if run_rec is not None else None
                    if len(matched_runs) > 1:
                        problems.append(f"automated result{tag} names {t} more than once in its runs {again}")
                    elif started == "unknown":
                        problems.append(f"automated result{tag}: nobody saw which program {t} started {again}")
                    elif not is_single_line(started):
                        problems.append(f"automated result{tag} does not say which program {t} started {again}")
                    elif started not in COUNTED_STARTS and not (started == "debug_build" and t in built_here):
                        problems.append(
                            f"automated result{tag}: {t} started {started!r}, which a release does not count {again}"
                        )
                    if run_rec is not None and is_single_line(started):
                        if run_rec.get("result") != "passed":
                            problems.append(
                                f"automated result{tag}: {t} run verdict is {run_rec.get('result')!r} inside a passed row {again}"
                            )
                        if "in_place_sha256" in run_rec:
                            in_place = run_rec.get("in_place_sha256")
                            if started == "archive" or t not in built_here:
                                if not isinstance(in_place, str) or in_place != built.sandyard_sha256:
                                    problems.append(
                                        f"automated result{tag}: {t} in_place_sha256 {in_place!r} does not match "
                                        f"built sandyard {built.sandyard_sha256} {again}"
                                    )
            detail = entry.get("detail")
            if req.cases and res == "passed" and detail != f"kept safe: {req.cases} of {req.cases}":
                problems.append(f"counted cases are not complete{tag} ({detail}): {req.text}")
            elif not req.cases and str(detail).startswith("kept safe:"):
                problems.append(f"automated result{tag} counts cases, and the table does not: {req.text}")

    if expected_version is None and len(seen_versions) > 1:
        problems.append(
            f"automated results version mismatch across files: {', '.join(sorted(seen_versions))}"
        )

    if fast:
        seen_sys = {sys_key for sys_key, _kind in seen_system_kinds}
        missing_ubuntu = [s for s in FAST_UBUNTU_SLOTS if s not in seen_sys]
        if missing_ubuntu:
            problems.append(
                f"fast release requires complete automated results on both Ubuntu 24.04 and Ubuntu 26.04 "
                f"(missing: {', '.join(missing_ubuntu)})"
            )

    for req in requirements:
        if not req.needs_person and not passed_any[req.text]:
            problems.append(f"automated requirement did not pass on any tested system: {req.text}")
        # A case that one system cannot show has to be shown by another one.
        passed = [e for a in (*autos, *shown_elsewhere) if (e := a.rows.get(req.text, {})).get("result") == "passed"]
        if passed and all(e.get("not_shown") for e in passed):
            what = "; ".join(passed[0]["not_shown"])
            problems.append(f"automated requirement not shown in full on any tested system ({what}): {req.text}")

    seen_session_kinds: set[str] = set()
    for sess in sessions:
        stag = f" ({sess.kind})"
        if sess.script != SESSION_SCRIPT_PATH:
            problems.append(
                f"session results{stag}: unexpected script {sess.script!r}, expected {SESSION_SCRIPT_PATH!r}"
            )
        if sess.result != "passed":
            problems.append(f"session results{stag}: result is {sess.result!r}, not 'passed'")
        if (sess.os_id, sess.os_version_id) != ("debian", "13"):
            problems.append(
                f"session results{stag}: expected Debian 13 (os_id='debian', os_version_id='13'), "
                f"got ({sess.os_id!r}, {sess.os_version_id!r})"
            )
        if sess.kind not in ("desktop", "server"):
            problems.append(f"session results: invalid kind {sess.kind!r}, expected 'desktop' or 'server'")
        elif sess.kind in seen_session_kinds:
            problems.append(f"duplicate Debian 13 session results for {sess.kind}")
        else:
            seen_session_kinds.add(sess.kind)
        if sess.sandyard_sha256 != built.sandyard_sha256:
            problems.append(
                f"session results{stag} checksum mismatch for sandyard: "
                f"results have {sess.sandyard_sha256}, built archive has {built.sandyard_sha256}"
            )
        if sess.sandyard_wall_sha256 != built.sandyard_wall_sha256:
            problems.append(
                f"session results{stag} checksum mismatch for sandyard-wall: "
                f"results have {sess.sandyard_wall_sha256}, built archive has {built.sandyard_wall_sha256}"
            )
        if sess.archive_sha256 and sess.archive_sha256 != built.archive_sha256:
            problems.append(
                f"session results{stag} checksum mismatch for the archive: "
                f"results have {sess.archive_sha256}, built archive has {built.archive_sha256}"
            )
        if not source_matches(sess.source, built.source):
            problems.append(
                f"session results{stag} source mismatch: "
                f"results have {sess.source!r}, expected {built.source}"
            )
        if expected_version is not None and sess.version != expected_version:
            problems.append(
                f"session results{stag} version mismatch: "
                f"results have {sess.version!r}, expected {expected_version!r}"
            )
        missing_checks = [c for c in SESSION_REQUIRED_CHECKS if c not in sess.checks]
        if missing_checks:
            problems.append(
                f"session results{stag}: missing required checks {', '.join(missing_checks)}"
            )

    not_tested: list[str] = []
    if person is not None:
        for req_name in person.rows:
            if req_name not in req_by_text:
                problems.append(f"unknown requirement in person results: {req_name}")
            elif not req_by_text[req_name].needs_person:
                problems.append(f"automated requirement placed in person results: {req_name}")

        for req in requirements:
            if not req.needs_person:
                continue
            row = person.rows.get(req.text)
            if row is None:
                problems.append(f"missing person result: {req.text}")
                continue
            if row.result == "skipped":
                problems.append(f"skipped person requirement: {req.text}")
            elif row.result == "failed":
                suffix = f" ({row.seen})" if row.seen else ""
                problems.append(f"failed person requirement{suffix}: {req.text}")
            elif row.result == "not tested":
                if not row.seen:
                    problems.append(f"person result marked 'not tested' without a reason: {req.text}")
                if row.checksum and row.checksum != "-" and row.checksum != built.sandyard_sha256:
                    problems.append(
                        f"person result checksum mismatch for '{req.text}': "
                        f"has {row.checksum}, built archive has {built.sandyard_sha256}"
                    )
                if (
                    row.wall_checksum
                    and row.wall_checksum != "-"
                    and row.wall_checksum != built.sandyard_wall_sha256
                ):
                    problems.append(
                        f"person result wall_checksum mismatch for '{req.text}': "
                        f"has {row.wall_checksum}, built archive has {built.sandyard_wall_sha256}"
                    )
                not_tested.append(req.text)
            elif row.result == "passed":
                if not row.date:
                    problems.append(f"person result missing date: {req.text}")
                if not row.machine:
                    problems.append(f"person result missing machine: {req.text}")
                if not row.seen:
                    problems.append(f"person result missing one-line observation: {req.text}")
                if row.checksum != built.sandyard_sha256:
                    problems.append(
                        f"person result checksum mismatch for '{req.text}': "
                        f"has {row.checksum or '(empty)'}, built archive has {built.sandyard_sha256}"
                    )
                if row.wall_checksum and row.wall_checksum != built.sandyard_wall_sha256:
                    problems.append(
                        f"person result wall_checksum mismatch for '{req.text}': "
                        f"has {row.wall_checksum}, built archive has {built.sandyard_wall_sha256}"
                    )
            else:
                problems.append(f"invalid person result {row.result!r}: {req.text}")

    if problems:
        raise ReleaseError(problems)
    return not_tested


def sign_in_renewal_not_tested(person: PersonResults) -> bool:
    if person.sign_in_renewal == "not tested":
        return True
    for row in person.rows.values():
        low = row.seen.lower()
        if "renewal: not tested" in low or "renewal of the sign-in: not tested" in low:
            return True
    return False


def md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def ordered_autos(autos: Sequence[AutoResults]) -> list[tuple[str, str, AutoResults]]:
    """Order automated runs canonically by PAGE_SYSTEM_SLOTS (desktop before server)."""
    ordered: list[tuple[str, str, AutoResults]] = []
    for slot_sys, slot_kind, label, _always in PAGE_SYSTEM_SLOTS:
        matches = [
            a
            for a in autos
            if auto_system_key(a) == slot_sys
            and (slot_kind is None or kind_for(a.desktop_check) == slot_kind)
        ]
        matches.sort(key=lambda a: 0 if kind_for(a.desktop_check) == "desktop" else 1)
        for a in matches:
            kind = kind_for(a.desktop_check) or "server"
            display = f"{label} ({kind})" if slot_kind is None and len(matches) > 1 else label
            ordered.append((display, kind, a))
    return ordered


def arm64_summary(arm64: Arm64Release, requirements: list[Requirement]) -> str:
    """The counts of the Arm64 server alone, beside those of the PCs."""
    rows = arm64.day.auto.rows
    automated = [r.text for r in requirements if not r.needs_person]
    passed = sum(rows[text].get("result") == "passed" for text in automated)
    persons = len(requirements) - len(automated)
    return (
        f"{passed} of {len(automated)} automated requirements passed, {len(automated) - passed} not on this system; "
        f"{persons - len(arm64.not_tested)} of {persons} person checks passed, {len(arm64.not_tested)} not tested yet."
    )


def arm64_section(arm64: Arm64Release, requirements: list[Requirement]) -> list[str]:
    """What was tried on the Arm64 server, and what was not."""
    auto = arm64.day.auto
    automated = [r for r in requirements if not r.needs_person]
    passed = sum(auto.rows[r.text].get("result") == "passed" for r in automated)
    lines = ["", "## Arm64", ""]
    if arm64.day.made_up:
        lines += [
            f"> **These Arm64 results prove nothing.** They are made up or from a rehearsal: {arm64.day.made_up}.",
            "",
        ]
    lines += [
        f"- **Supported:** only Ubuntu 24.04 with memory pages of 4 KiB. Every other Arm64 system is refused. "
        f"See [the limits on Arm64]({DOCS_URL}limits.md#on-arm64).",
        f"- **Tested on:** {ARM64_MACHINE} with {auto.system}, kernel `{auto.kernel}`, at `{auto.time}`, "
        f"with the archive below: {passed} of {len(automated)} automated requirements passed, "
        f"{len(automated) - passed} not on this system.",
        "- **Also there:** " + "; ".join(
            what for step, what in ARM64_STEPS.items()
            if step in ("05-refuse", "06-install", "07-yard", "08-prove", "10-presets", "13-real-work", "14-night", "16-logout", "17-after-restart")
        ) + ".",
        "- **Refused calls of 32-bit programs:** tried only in an emulated computer, because this server runs no 32-bit programs.",
        f"- **Start time and idle memory:** measured, and not judged, because nobody can watch the host of a rented server. {arm64.day.numbers}",
    ]
    for req in automated:
        if repeated := repeated_after_red(req, [auto]):
            lines.append(f"- **Ran again alone:** {req.text} ({repeated}).")
        if missed := auto.rows[req.text].get("not_shown"):
            assert isinstance(missed, list)
            lines.append(f"- **Not shown in full there:** {req.text} ({'; '.join(map(str, missed))}).")
    if arm64.day.repeated:
        lines.append(f"- **Run more than once:** {', '.join(arm64.day.repeated)}. The last result counts here.")
    lines.append("- **Checked by a person there:**")
    for req in requirements:
        if req.needs_person:
            row = arm64.person.rows[req.text]
            said = f"passed ({row.date}, {row.machine})" if row.result == "passed" else "not tested"
            lines.append(f"  - {req.text}: {said}: {row.seen}")
    return lines


def _measure_kind_for_requirement(req: Requirement) -> str | None:
    if not req.needs_person:
        return None
    if req.text == MEASURE_START_REQ or "start-time" in req.person_note.lower():
        return "start"
    if req.text == MEASURE_MEMORY_REQ or "memory runs" in req.person_note.lower():
        return "memory"
    return None


def _measure_comparison_label(m: MeasureResults, *, prev_version: str = "", prev_sha: str = "") -> str:
    if not m.old_commit:
        return "fixed limits only, not compared with an earlier version"
    if prev_version and prev_sha and m.old_archive_sha256 == prev_sha:
        return f"compared with Sandyard `{prev_version}` (`{m.old_commit[:12]}`, archive `{m.old_archive_sha256[:12]}`)"
    return f"compared with `{m.old_commit[:12]}` (archive `{m.old_archive_sha256[:12]}`)"


def fast_release_section(
    autos: Sequence[AutoResults],
    first_try: dict[str, dict],
    last_full_release: str,
    requirements: list[Requirement],
    *,
    person: PersonResults | None = None,
    gate: GateResults | None = None,
    measures: Sequence[MeasureResults] = (),
) -> list[str]:
    """Render the Fast release section describing only what the supplied evidence shows."""
    missing = [sys_name for sys_name, _label in FAST_FIRST_TRY_ORDER if sys_name not in first_try]
    if missing:
        raise ReleaseError(f"fast release page requires all five first-try systems (missing: {', '.join(missing)}).")
    if not VERSION_RE.fullmatch(last_full_release):
        raise ReleaseError(f"Invalid last full release version: {last_full_release!r}.")

    ubuntu_autos = [
        a for a in autos if auto_system_key(a) in FAST_UBUNTU_SLOTS
    ]
    ubuntu_keys = {auto_system_key(a) for a in ubuntu_autos}
    missing_ubuntu = [s for s in FAST_UBUNTU_SLOTS if s not in ubuntu_keys]
    if missing_ubuntu:
        raise ReleaseError(
            f"fast release page requires automated checks on both Ubuntu 24.04 and Ubuntu 26.04 "
            f"(missing: {', '.join(missing_ubuntu)})."
        )

    sample = first_try["ubuntu-24.04"]
    prev_version = str(sample.get("previous_version", "")).strip()
    prev_sha = str(sample.get("previous_archive_sha256", "")).strip()
    auto_reqs = [r for r in requirements if not r.needs_person]
    omarchy_line = fast_omarchy_line(autos, person_machines_of(requirements, person))

    lines = [
        "",
        "## Fast release",
        "",
        "This is a **fast release**, not a full milestone release.",
        "",
        f"- **Last full release:** Sandyard `{last_full_release}` was the last release with the full round of checks.",
    ]

    if person is None:
        omitted_bits = ["eight-hour unattended agent night", "real-account sign-in trial", "week of real use"]
        if measures:
            omitted_bits.append("person sign-off on the measured requirements below")
        else:
            omitted_bits.append("judged quiet-machine start-time and idle-memory comparison (`tests/release/measure.py`)")
        lines.append(f"- **Not run for this fast release:** {', '.join(omitted_bits)}.")
    else:
        not_tested_rows = [r.text for r in requirements if r.needs_person and person.rows[r.text].result != "passed"]
        passed_rows = [r.text for r in requirements if r.needs_person and person.rows[r.text].result == "passed"]
        lines.append(
            f"- **Person checks supplied:** {len(passed_rows)} passed, {len(not_tested_rows)} not tested "
            "(see the requirement table below)."
        )

    lines.append("- **Automated release suites on Ubuntu 24.04 and Ubuntu 26.04:**")
    for slot_sys, label in (("ubuntu-24.04", "Ubuntu 24.04"), ("ubuntu-26.04", "Ubuntu 26.04")):
        match = next(a for a in ubuntu_autos if system_key_for(a.os_id, a.os_version_id) == slot_sys)
        passed_n = sum(1 for r in auto_reqs if match.rows.get(r.text, {}).get("result") == "passed")
        applicable_n = sum(1 for r in auto_reqs if match.rows.get(r.text, {}).get("result") != "not_on_system")
        not_shown_n = sum(1 for r in auto_reqs if match.rows.get(r.text, {}).get("not_shown"))
        extra = f", {not_shown_n} with partial coverage covered elsewhere" if not_shown_n else ""
        lines.append(
            f"  - **{label}:** {match.system}, kernel `{match.kernel}`, at `{match.time}` "
            f"({passed_n} of {applicable_n} applicable automated requirements passed{extra})."
        )

    if gate is not None:
        lines.append("- **Complete CI runs (`ci.yml`) on Ubuntu 24.04 and Ubuntu 26.04:**")
        for slot_sys, label in (("ubuntu-24.04", "Ubuntu 24.04"), ("ubuntu-26.04", "Ubuntu 26.04")):
            ci_run = gate.ci[slot_sys]
            earlier = (
                f", from commit `{ci_run.from_commit[:12]}`"
                if ci_run.from_commit
                else ""
            )
            lines.append(
                f"  - **{label}:** commit `{ci_run.commit[:12]}`{earlier}, `{ci_run.result}` "
                f"({ci_run.passed} passed, {ci_run.failed} failed, {len(ci_run.steps)} CI steps), "
                f"output SHA-256 `{ci_run.output_sha256}`."
            )
        lines.append(f"- **Independent code readings (writer family: `{gate.writer_family}`):**")
        for rd in gate.readings:
            lines.append(
                f"  - **Reader family `{rd.family}`:** commit `{rd.commit[:12]}`, `{rd.verdict}`, "
                f"report SHA-256 `{rd.report_sha256}`."
            )

    if measures:
        lines.append("- **Judged start-time and idle-memory measurements (`tests/release/measure.py`):**")
        for m in sorted(measures, key=lambda x: x.system):
            s_summary = "; ".join(m.start_numbers[:2])
            m_summary = "; ".join(m.memory_numbers[:2])
            cmp_note = _measure_comparison_label(m, prev_version=prev_version, prev_sha=prev_sha)
            lines.append(
                f"  - **{m.system}:** start `{m.start_verdict}` ({s_summary}); "
                f"memory `{m.memory_verdict}` ({m_summary}); {cmp_note}."
            )

    update_note = (
        f"update from Sandyard `{prev_version}` (`{prev_sha}`) with a kept yard and going back"
        if prev_version and prev_sha
        else "update from the previous release with a kept yard and going back"
    )
    lines.extend(
        [
            f"- **First try on fresh official images (all five systems):** each machine started from the maker's untouched official image with an ordinary user account and ran prerequisite package installation, install with SHA-256 verification, `sandyard setup` (on Ubuntu) and `sandyard check`, a first yard with a plain command (no agent, no sign-in, no key), `sandyard diff` and `sandyard land`, {update_note}, and removal.",
            omarchy_line,
            "- **Debian 13 (desktop):** started from Debian's untouched official server image (`debian-13-generic-amd64.qcow2`) and installed `task-gnome-desktop` from Debian's own repositories inside the machine before Sandyard; it is not a separate maker desktop image.",
            "",
            "| System | Kernel | Official image | Verified image checksum | Result |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for sys_name, label in FAST_FIRST_TRY_ORDER:
        rec = first_try[sys_name]
        image = rec.get("image") or {}
        img_name = str(image.get("name", "")).strip()
        algo = str(image.get("checksum_algorithm", "")).strip().lower()
        checksum = str(image.get("checksum", "")).strip()
        kernel = str(rec.get("kernel", "")).strip()
        ended = str(rec.get("ended", "")).strip()
        seconds = rec.get("seconds")
        dur = f"{float(seconds):.0f}s" if isinstance(seconds, (int, float)) else "?"
        ck_cell = f"{algo}: `{checksum}`" if algo and checksum else f"`{checksum}`"
        row_label = (
            "Arch (Omarchy not tried)"
            if sys_name == "arch" and "Omarchy itself was not tried" in omarchy_line
            else label
        )
        lines.append(
            f"| {md_cell(row_label)} | `{md_cell(kernel)}` | `{md_cell(img_name)}` | {md_cell(ck_cell)} | passed ({dur}, `{md_cell(ended)}`) |"
        )
    return lines


def render_page(
    *,
    version: str,
    rehearsal: bool,
    build_os: OsInfo,
    built: BuiltArchive,
    requirements: list[Requirement],
    auto: AutoResults | Sequence[AutoResults],
    person: PersonResults | None,
    not_tested: list[str],
    install_sha256: str | None = None,
    sessions: Sequence[SessionResults] = (),
    arm64: Arm64Release | None = None,
    fast: bool = False,
    first_try: dict[str, dict] | None = None,
    last_full_release: str | None = None,
    gate: GateResults | None = None,
    measures: Sequence[MeasureResults] = (),
    made_for: Sequence[str] = (),
    public_run: str = "",
    public: bool = False,
) -> str:
    if not fast and person is None:
        raise ReleaseError("Person results are required to render an ordinary release page.")
    if fast:
        if first_try is None:
            raise ReleaseError("first_try results are required to render a fast release page.")
        if not last_full_release:
            raise ReleaseError("last_full_release is required to render a fast release page.")

    autos = [auto] if isinstance(auto, AutoResults) else list(auto)
    multi = len(autos) > 1 or bool(sessions) or fast
    passed_count = len(requirements) - len(not_tested)
    person_total = sum(1 for r in requirements if r.needs_person)
    person_machines = person_machines_of(requirements, person)

    lines: list[str] = []
    if rehearsal:
        lines.append(f"# Sandyard {version} (rehearsal)")
        lines.append("")
        lines.append(
            "> **Rehearsal only.** This page was produced in rehearsal mode and is not a published release."
        )
    else:
        lines.append(f"# Sandyard {version}")
    if made_for:
        lines.append("")
        lines.append("Evidence made for an earlier commit:")
        lines.extend(f"- {note}" for note in made_for)
    if public_run:
        lines.append("")
        lines.append(f"Public six-part run `{public_run}` on Ubuntu 24.04 passed for this commit.")

    not_tried = not_tried_line(
        autos,
        sessions=sessions,
        first_try=first_try,
        gate=gate,
        measures=measures,
        person_machines=person_machines,
    )
    lines.extend(
        [
            "",
            f"Sandyard {version} is a Linux launcher that runs an autonomous coding agent inside an isolated "
            "workspace (a yard) with its own copy of your Git project. "
            "The yard hides your home folder. The agent can use servers on your list "
            "and routes you enable for keys and pushing. Sandyard checks free disk space and sets memory, process, CPU "
            "and time limits with no virtual machine and no extra user account. "
            "Built-in presets cover Claude Code, Codex, Grok Build, and OMP, and you review and land the agent's commits "
            "onto your branch yourself with `sandyard diff` and `sandyard land`.",
            "",
            "The agent can send your Git history and its own subscription sign-in to an allowed server. "
            "Yards share your kernel and account. Low disk space can stop a run, but a yard can still fill the disk.",
            "",
            "## Try it",
            "",
            f"First [install the prerequisites]({DOCS_URL}install.md#what-you-need). "
            "In an empty folder, as your own user, install the latest release and check it:",
            "",
            "```sh",
            INSTALL_COMMAND,
            "```",
            "",
            "After a successful install, run these commands in the same terminal. "
            "On Ubuntu, repeat `sandyard setup` after every Sandyard update.",
            "",
            "```sh",
            'export PATH="$HOME/.local/bin:$PATH"',
            'if grep -qxE "ID=[\\"\']?ubuntu[\\"\']?" /etc/os-release; then sandyard setup; fi',
            "sandyard check",
            "```",
            "",
            "In a Git project on a branch with a commit, preview the access Claude Code would get.",
            "",
            "```sh",
            "sandyard run --dry-run claude",
            "```",
            "",
            "Unattended use is still being tested. Before you rely on it to protect secrets or isolate untrusted code, "
            f"read the [README]({README_URL}), the [Guide]({DOCS_URL}guide.md) and the [limits]({DOCS_URL}limits.md).",
            "",
            "## Systems",
            "",
            SUPPORTED_LINE
            + (", and Ubuntu 24.04 on 64-bit Arm64 (`aarch64`), see [Arm64](#arm64) " if arm64 else " ") +
            "(with `bubblewrap`, Git 2.43 or newer, `systemd --user`, pinned `nono` "
            f"{built.nono_version}, and pinned `pixi` {built.pixi_version}).",
            *([not_tried] if not_tried else []),
            f"- **Archive built on:** {build_os.pretty} (kernel `{build_os.kernel}`, `{build_os.arch}`), "
            f"reproduced byte-for-byte in two fresh checkouts of commit `{built.commit[:12]}`.",
        ]
    )

    if not multi:
        single = autos[0]
        lines.append(
            f"- **Automated checks run on:** {single.system} (kernel `{single.kernel}`) at `{single.time}`."
        )
    else:
        lines.append("- **Automated checks by system:**")
        for slot_sys, slot_kind, label, always_list in PAGE_SYSTEM_SLOTS:
            matches = [
                a
                for a in autos
                if auto_system_key(a) == slot_sys
                and (slot_kind is None or kind_for(a.desktop_check) == slot_kind)
            ]
            matches.sort(key=lambda a: 0 if kind_for(a.desktop_check) == "desktop" else 1)
            if not matches:
                if not always_list:
                    continue
                if fast:
                    lines.append(
                        f"  - **{label}:** first-try official-image check only (fast release; see [Fast release](#fast-release))."
                    )
                else:
                    lines.append(f"  - **{label}:** not checked automatically for this release.")
                continue
            for a in matches:
                kind = kind_for(a.desktop_check) or "server"
                passed_n = sum(
                    1
                    for r in requirements
                    if not r.needs_person and a.rows[r.text].get("result") == "passed"
                )
                not_here_n = sum(
                    1
                    for r in requirements
                    if not r.needs_person and a.rows[r.text].get("result") == "not_on_system"
                )
                not_checked_n = person_total
                lines.append(
                    f"  - **{label}:** {a.system}, {kind}, kernel `{a.kernel}`, at `{a.time}` "
                    f"({passed_n} passed, {not_here_n} not on this system, "
                    f"{not_checked_n} not checked automatically)."
                )
        sess_by_kind = {s.kind: s for s in sessions}
        lines.append(
            f"- **Debian 13 session checks (`{SESSION_SCRIPT_PATH}`, logout, linger, restart, encryption):**"
        )
        for kind, label in (("desktop", "Debian 13 (desktop)"), ("server", "Debian 13 (server)")):
            sess = sess_by_kind.get(kind)
            if sess is None:
                if fast:
                    lines.append(
                        f"  - **{label}:** not run for this fast release (last full round: Sandyard `{last_full_release}`)."
                    )
                else:
                    lines.append(
                        f"  - **{label}:** not checked by `{SESSION_SCRIPT_PATH}` for this release."
                    )
            else:
                lines.append(
                    f"  - **{label}:** passed on {sess.system}, kernel `{sess.kernel}`, at `{sess.time}`."
                )

    if person_machines:
        lines.append(f"- **Person checks run on{' PCs' if arm64 else ''}:** {', '.join(person_machines)}.")
    if arm64:
        lines.extend(arm64_section(arm64, requirements))
    if fast:
        assert first_try is not None and last_full_release is not None
        lines.extend(
            fast_release_section(
                autos,
                first_try,
                last_full_release,
                requirements,
                person=person,
                gate=gate,
                measures=measures,
            )
        )

    lines.extend(["", "## Verification results", ""])
    if fast and person is None:
        tested_labels = ", ".join(label for label, _kind, _a in ordered_autos(autos))
        measured_person_n = (
            sum(1 for r in requirements if _measure_kind_for_requirement(r) is not None) if measures else 0
        )
        unrun_person_n = person_total - measured_person_n
        if measured_person_n:
            person_part = (
                f"the {measured_person_n} measurement requirement(s) were judged by `tests/release/measure.py` "
                f"(person sign-off not run), and the remaining {unrun_person_n} person check(s) were not run "
                f"for this fast release (last full round: Sandyard `{last_full_release}`)."
            )
        else:
            person_part = (
                f"the {person_total} person check(s) were not run for this fast release "
                f"(last full round: Sandyard `{last_full_release}`)."
            )
        summary = (
            f"Every applicable automated requirement passed in the release suite(s) on {tested_labels}; "
            f"systems marked first-try only ran the official-image smoke check above, and {person_part}"
        )
    elif not multi:
        if not_tested:
            summary = (
                f"{passed_count} of {len(requirements)} requirements passed; "
                f"{len(not_tested)} person check(s) are not tested yet."
            )
        else:
            summary = f"All {len(requirements)} requirements passed."
    elif not_tested:
        summary = (
            "Every automated requirement passed on each applicable tested system listed above; "
            f"{len(not_tested)} person check(s) are not tested yet."
        )
    else:
        summary = (
            "Every automated requirement passed on each applicable tested system listed above, "
            f"and all {person_total} person checks passed."
        )
    if arm64:
        lines += [f"- **On PCs (`x86_64`):** {summary}", f"- **On Arm64 (`aarch64`):** {arm64_summary(arm64, requirements)}"]
    else:
        lines.append(summary)
    lines.append("")
    lines.append(
        "Some tests do not start `sandyard`. They check one part of it alone, such as the list of "
        "servers or the walls, with a test program built from Sandyard's source code."
    )

    if person is None:
        lines += [
            "",
            f"**Sign-in:** renewal of the sign-in: not tested (fast release; last full round: Sandyard `{last_full_release}`).",
        ]
    else:
        renewals = [("on PCs: ", person), ("on Arm64: ", arm64.person)] if arm64 else [("", person)]
        said = [f"{where}{'not tested' if sign_in_renewal_not_tested(who) else 'tested'}" for where, who in renewals]
        lines += ["", f"**Sign-in:** renewal of the sign-in: {'; '.join(said)}."]

    if any(
        a.rows[req.text].get("test_build")
        for a in autos
        for req in requirements
        if not req.needs_person and a.rows[req.text].get("result") == "passed"
    ):
        lines.append("")
        lines.append(
            "**Test build:** the tests marked (test build) in the list at the end put a test build in the "
            "place of the installed `sandyard`, for example to stop it at a chosen step. The checksum below "
            "is not of that build."
        )

    lines.extend(
        [
            "",
            TABLE_WORDS,
            "",
            "How each requirement was shown stands at the end of this page, under the same number.",
            *(["", f"{ARM64_ONLY_PCS} What the Arm64 server has shown stands under [Arm64](#arm64)."] if arm64 else []),
            "",
            "| No. | Requirement | Result |",
            "| --- | --- | --- |",
        ]
    )

    # One entry for each row of the table: how it was shown.
    evidence: list[str] = []
    canonical = ordered_autos(autos) if multi else []
    release_run = load_release_run()
    for number, req in enumerate(requirements, start=1):
        if not req.needs_person:
            # A row that only Ubuntu has: run.py names it as not on Arch and not on Debian.
            ubuntu_only = req.text in release_run.NOT_ON_ARCH and req.text in release_run.NOT_ON_DEBIAN
            result = "passed on Ubuntu" if ubuntu_only else "passed"
            if not multi:
                single = autos[0]
                tests, test_build = single.rows[req.text]["tests"], single.rows[req.text]["test_build"]
                assert isinstance(tests, list) and isinstance(test_build, list)
                # The mark tells run.py how to start the test. The test ran.
                shown = ", ".join(
                    f"`{t.removesuffix('[ignored]')}`{' (test build)' if t in test_build else ''}" for t in tests
                )
                if test_build:
                    result += ", with a test build"
                    shown = f"{sum(t in test_build for t in tests)} of {len(tests)} with a test build. {shown}"
                if req.cases:
                    shown = f"{single.rows[req.text]['detail']}. {shown}"
            else:
                passed_labels: list[str] = []
                not_on_labels: list[str] = []
                passed_families: dict[str, None] = {}
                seen_tests: list[str] = []
                any_test_build: set[str] = set()
                for label, _kind, a in canonical:
                    entry = a.rows[req.text]
                    if entry.get("result") == "not_on_system":
                        not_on_labels.append(label)
                        continue
                    passed_labels.append(label)
                    passed_families[family_name_for(a)] = None
                    tests = entry["tests"]
                    tb = entry["test_build"]
                    assert isinstance(tests, list) and isinstance(tb, list)
                    any_test_build.update(tb)
                    for t in tests:
                        if t not in seen_tests:
                            seen_tests.append(t)
                primary_tests = [t for t in req.tests if t in seen_tests]
                if primary_tests:
                    extra_tests = [t for t in seen_tests if t not in primary_tests]
                else:
                    primary_tests = seen_tests
                    extra_tests = []
                all_tests = primary_tests + extra_tests
                fmt = lambda t: f"`{t.removesuffix('[ignored]')}`{' (test build)' if t in any_test_build else ''}"
                shown = ", ".join(fmt(t) for t in primary_tests)
                if extra_tests:
                    shown += "; counterparts: " + ", ".join(fmt(t) for t in extra_tests)
                if any_test_build:
                    tb_count = sum(t in any_test_build for t in all_tests)
                    shown = f"{tb_count} of {len(all_tests)} with a test build. {shown}"
                if req.cases:
                    shown = f"kept safe: {req.cases} of {req.cases}. {shown}"
                if not_on_labels:
                    families = list(passed_families)
                    if len(families) <= 2:
                        family_text = " and ".join(families)
                    else:
                        family_text = ", ".join(families[:-1]) + " and " + families[-1]
                    result = f"passed on {family_text}"
                    shown = (
                        f"Passed on {', '.join(passed_labels)}; "
                        f"not on this system on {', '.join(not_on_labels)}. {shown}"
                    )
                if any_test_build:
                    result += ", with a test build"
            if repeated := repeated_after_red(req, autos):
                result += ", repeated after a failure"
                shown += f". Ran again alone: {repeated}"
            missed = [
                f"{label} ({'; '.join(a.rows[req.text]['not_shown'])})"
                for label, _kind, a in (canonical if multi else [(autos[0].system, "", autos[0])])
                if a.rows[req.text].get("not_shown")
            ]
            if missed:
                result += ", not in full on every system"
                shown += f". Not shown on: {', '.join(missed)}"
        else:
            if person is None:
                mkind = _measure_kind_for_requirement(req) if measures else None
                if mkind is not None:
                    sample_ft = first_try["ubuntu-24.04"] if first_try else {}
                    pv = str(sample_ft.get("previous_version", "")).strip()
                    ps = str(sample_ft.get("previous_archive_sha256", "")).strip()
                    bits: list[str] = []
                    for m in sorted(measures, key=lambda x: x.system):
                        nums = m.start_numbers if mkind == "start" else m.memory_numbers
                        cmp_note = _measure_comparison_label(m, prev_version=pv, prev_sha=ps)
                        bits.append(f"{m.system}: {'; '.join(nums[:2])} ({cmp_note})")
                    shown = (
                        f"Measured by `tests/release/measure.py` (person sign-off not run): "
                        f"{'; '.join(bits)}."
                    )
                    result = "measured (person sign-off not run)"
                else:
                    shown = f"Not run in this fast release; last full round: Sandyard {last_full_release}."
                    result = "not run (fast release)"
            else:
                row = person.rows[req.text]
                if row.result == "passed":
                    shown = f"Person check ({row.date}, {row.machine}): {row.seen}"
                else:
                    shown = f"Not tested: {row.seen}"
                result = "passed, checked by a person" if row.result == "passed" else row.result
        lines.append(f"| {number} | {md_cell(req.text)} | {md_cell(result)} |")
        evidence.append(f"{number}. {md_cell(shown)}")

    checksum_rows = [
        f"| `{ARCHIVE_NAME}` | `{built.archive_sha256}` |",
        f"| `sandyard` | `{built.sandyard_sha256}` |",
        f"| `sandyard-wall` | `{built.sandyard_wall_sha256}` |",
    ]
    if arm64:
        checksum_rows += [
            f"| `{ARM64_ARCHIVE_NAME}` | `{arm64.built.archive_sha256}` |",
            f"| `sandyard` (Arm64) | `{arm64.built.sandyard_sha256}` |",
            f"| `sandyard-wall` (Arm64) | `{arm64.built.sandyard_wall_sha256}` |",
        ]
    if install_sha256 is not None:
        checksum_rows.append(f"| `{INSTALL_SCRIPT_NAME}` | `{install_sha256}` |")

    lines.extend(
        [
            "",
            "## Checksums (SHA-256)",
            "",
            f"Built from the source with the checksum `{built.source}`. `sandyard --version` prints its first 12 digits.",
            "",
            f"The source is the public commit with the tag `v{version}`. In a clone of the repository, "
            f"`sh packaging/archive.sh --source v{version}` prints the same checksum. It covers every file that the program "
            "is built from, and no test and no other page.",
            "",
            f"The release was made from the public commit `{built.commit}`, which has the tag `v{version}`."
            if public
            else f"The release was made at commit `{built.commit}` of the development history, which is not published. "
            "The public commit names it in its `Sandyard-source` line.",
            "",
            "| File | SHA-256 |",
            "| --- | --- |",
            *checksum_rows,
            "",
            f"Required `nono` binary (`v{built.nono_version}`, downloaded and verified by `install.sh`): "
            f"`{built.nono_sha256}`.",
            "",
            f"Required `pixi` binary (`v{built.pixi_version}`, downloaded and verified by `install.sh`): "
            f"`{built.pixi_sha256}`.",
            *(
                [
                    "",
                    f"On Arm64: `nono` `{arm64.built.nono_sha256}`, `pixi` `{arm64.built.pixi_sha256}`.",
                ]
                if arm64
                else []
            ),
            "",
            "## Known limits",
            "",
            f"Every limit is described in full in [Limits of a yard]({DOCS_URL}limits.md):",
            "",
        ]
    )
    for title, href, summary in (*KNOWN_LIMITS, *([ARM64_LIMIT] if arm64 else [])):
        if arm64:
            summary = summary.replace("64-bit x86_64 Linux only", "64-bit programs only")
        lines.append(f"- [{title}]({DOCS_URL}{href}) — {summary}")

    lines.extend(["", "## How each requirement was shown", ""])
    if arm64:
        lines.extend([ARM64_ONLY_PCS, ""])
    lines.extend([*evidence, ""])
    page_text = "\n".join(lines)
    system_problems = check_page_systems(
        page_text,
        autos=autos,
        sessions=sessions,
        fast=fast,
        first_try=first_try,
        gate=gate,
        measures=measures,
        arm64=arm64,
        person_machines=person_machines,
    )
    if system_problems:
        raise ReleaseError(system_problems)
    return page_text


_FIRST_TRY_LABEL_BY_KEY: dict[str, str] = {
    "arch": "Arch",
    "debian-13-desktop": "Debian 13 (desktop)",
    "debian-13": "Debian 13 (server)",
    "ubuntu-24.04": "Ubuntu 24.04",
    "ubuntu-26.04": "Ubuntu 26.04",
}
_FIRST_TRY_KEY_BY_ROW_LABEL: dict[str, str] = {
    "Arch (official image)": "arch",
    "Arch (Omarchy not tried)": "arch",
    "Arch": "arch",
    "Debian 13 (desktop, from server image)": "debian-13-desktop",
    "Debian 13 (server)": "debian-13",
    "Ubuntu 24.04": "ubuntu-24.04",
    "Ubuntu 26.04": "ubuntu-26.04",
}
_GATE_CI_LABEL_BY_KEY: dict[str, str] = {
    "ubuntu-24.04": "Ubuntu 24.04",
    "ubuntu-26.04": "Ubuntu 26.04",
}
_BULLET_RE = re.compile(r"^  - \*\*([^*]+):\*\* (.*)$")
_ARCH_OMARCHY_RE = re.compile(r"\barch\s*/\s*omarchy\b", re.IGNORECASE)


def _split_page_sections(page_text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {"": []}
    current = ""
    for line in page_text.splitlines():
        if line.startswith("## "):
            current = line[3:].strip()
            sections.setdefault(current, [])
            continue
        sections[current].append(line)
    return sections


def _label_to_sys_key(label: str) -> tuple[str | None, str | None]:
    if label == "Arch":
        return "arch", None
    if label == "Arch (desktop)":
        return "arch", "desktop"
    if label == "Arch (server)":
        return "arch", "server"
    if label == "Omarchy":
        return "omarchy", None
    if label == "Omarchy (desktop)":
        return "omarchy", "desktop"
    if label == "Omarchy (server)":
        return "omarchy", "server"
    if label == "Debian 13 (desktop)":
        return "debian-13", "desktop"
    if label == "Debian 13 (server)":
        return "debian-13", "server"
    if label == "Ubuntu 24.04":
        return "ubuntu-24.04", None
    if label == "Ubuntu 24.04 (desktop)":
        return "ubuntu-24.04", "desktop"
    if label == "Ubuntu 24.04 (server)":
        return "ubuntu-24.04", "server"
    if label == "Ubuntu 26.04":
        return "ubuntu-26.04", None
    if label == "Ubuntu 26.04 (desktop)":
        return "ubuntu-26.04", "desktop"
    if label == "Ubuntu 26.04 (server)":
        return "ubuntu-26.04", "server"
    return None, None


def _split_family_list(text: str) -> list[str]:
    parts: list[str] = []
    for piece in text.split(","):
        for sub in piece.split(" and "):
            name = sub.strip()
            if name:
                parts.append(name)
    return parts


def _parse_not_shown_labels(text: str) -> list[str]:
    """Extract system labels from `Label (reason), Label2 (reason2)`."""
    items: list[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            items.append(text[start:i].strip())
            start = i + 1
    items.append(text[start:].strip())
    labels: list[str] = []
    for item in items:
        if not item.endswith(")"):
            continue
        d = 0
        open_idx = -1
        for i in range(len(item) - 1, -1, -1):
            if item[i] == ")":
                d += 1
            elif item[i] == "(":
                d -= 1
                if d == 0:
                    open_idx = i
                    break
        if open_idx > 0:
            label = item[:open_idx].strip()
            if label:
                labels.append(label)
    return labels


def check_page_systems(
    page_text: str,
    *,
    autos: Sequence[AutoResults],
    sessions: Sequence[SessionResults] = (),
    fast: bool = False,
    first_try: dict[str, dict] | None = None,
    gate: GateResults | None = None,
    measures: Sequence[MeasureResults] = (),
    arm64: Arm64Release | None = None,
    person_machines: Sequence[str] = (),
) -> list[str]:
    """Refuse any release page that says or suggests without matching evidence that a system was tested.

    The list of supported systems is no such claim. It has to be whole, and the line after it has to name exactly the
    systems on it that were not tried.
    """
    violations: list[str] = []
    sections = _split_page_sections(page_text)

    if _ARCH_OMARCHY_RE.search(page_text):
        violations.append("generated page combines Arch and Omarchy as 'Arch / Omarchy'")

    if arm64 is None:
        if "Arm64" in sections or re.search(r"\b(?:64-bit\s+Arm64|On Arm64)\b", page_text):
            violations.append("generated page names Arm64 without Arm64 evidence")

    auto_keys: set[str] = set()
    auto_pairs: set[tuple[str, str | None]] = set()
    auto_labels: set[str] = set()
    auto_families: set[str] = set()
    auto_systems: set[str] = {a.system for a in autos if a.system}
    for a in autos:
        key = auto_system_key(a)
        kind = kind_for(a.desktop_check) if a.desktop_check else None
        if key is None:
            continue
        auto_keys.add(key)
        auto_pairs.add((key, kind))
        auto_families.add(family_name_for(a))
        if kind is not None:
            base = slot_label(key, kind)
            auto_labels.add(base)
            if key != "debian-13":
                auto_labels.add(f"{base} ({kind})")
        else:
            auto_labels.add(slot_label(key, "server"))

    has_omarchy = "omarchy" in auto_keys
    required_slot_labels = {label for _sys, _kind, label in SUPPORTED_SYSTEM_SLOTS}
    first_try_keys = set(first_try.keys()) if first_try else set()
    first_try_labels = {
        _FIRST_TRY_LABEL_BY_KEY[k] for k in first_try_keys if k in _FIRST_TRY_LABEL_BY_KEY
    }
    session_labels = {
        f"Debian 13 ({s.kind})" for s in sessions if s.kind in ("desktop", "server")
    }
    gate_ci_labels = {
        _GATE_CI_LABEL_BY_KEY[k]
        for k in (gate.ci.keys() if gate is not None else ())
        if k in _GATE_CI_LABEL_BY_KEY
    }
    measure_keys = {m.system for m in measures}

    # 1. Systems section: the supported systems, automated checks and Debian 13 session checks.
    systems_lines = sections.get("Systems", [])
    supported_at = [i for i, line in enumerate(systems_lines) if line.startswith("- **Supported systems")]
    if len(supported_at) != 1 or not SUPPORTED_LINE_RE.fullmatch(systems_lines[supported_at[0]]):
        violations.append("generated page does not list exactly the systems that Sandyard supports")
    not_tried = not_tried_line(
        autos,
        sessions=sessions,
        first_try=first_try,
        gate=gate,
        measures=measures,
        person_machines=person_machines,
    )
    said = [line for i in supported_at for line in systems_lines[i + 1 : i + 2] if line.startswith(NOT_TRIED_START)]
    if said != ([not_tried] if not_tried else []) or page_text.count(NOT_TRIED_START) != len(said):
        violations.append(f"generated page does not say right below the supported systems what was not tried: {not_tried!r}")
    sub_block = ""
    for line in systems_lines:
        if line.startswith("- **Automated checks run on:** "):
            rest = line[len("- **Automated checks run on:** ") :]
            if not any(rest.startswith(f"{sys_name} ") for sys_name in auto_systems):
                violations.append(
                    f"generated page claims automated checks on {rest!r} without matching evidence"
                )
            sub_block = ""
            continue
        if line == "- **Automated checks by system:**":
            sub_block = "auto"
            continue
        if line.startswith("- **Debian 13 session checks"):
            sub_block = "session"
            continue
        if line.startswith("- **"):
            sub_block = ""
        else:
            m_b = _BULLET_RE.match(line)
            if m_b and sub_block == "auto":
                label, rest = m_b.group(1).strip(), m_b.group(2).strip()
                if rest == "not checked automatically for this release.":
                    if label not in required_slot_labels:
                        violations.append(
                            f"generated page lists {label!r} under automated checks without matching evidence"
                        )
                elif rest.startswith("first-try official-image check only"):
                    if not fast or label not in first_try_labels:
                        violations.append(
                            f"generated page claims first-try evidence for {label!r} without matching evidence"
                        )
                else:
                    if label not in auto_labels:
                        violations.append(
                            f"generated page claims automated checks on {label!r} without matching evidence"
                        )
                    else:
                        sys_key, label_kind = _label_to_sys_key(label)
                        m_kind = re.search(r",\s*(desktop|server),\s*kernel\s+`", rest)
                        claimed_kind = label_kind or (m_kind.group(1) if m_kind else None)
                        if (
                            sys_key is not None
                            and claimed_kind is not None
                            and (sys_key, claimed_kind) not in auto_pairs
                            and (sys_key, None) not in auto_pairs
                        ):
                            violations.append(
                                f"generated page claims {claimed_kind} automated checks on {label!r} without matching evidence"
                            )
            elif m_b and sub_block == "session":
                label, rest = m_b.group(1).strip(), m_b.group(2).strip()
                if not (
                    rest.startswith("not run for this fast release")
                    or rest.startswith("not checked by ")
                ):
                    if label not in session_labels:
                        violations.append(
                            f"generated page claims session checks on {label!r} without matching evidence"
                        )
        if (
            not has_omarchy
            and not line.startswith(("- **Person checks run on", "- **Supported systems:** ", NOT_TRIED_START))
            and "omarchy" in line.lower()
        ):
            violations.append(
                f"generated page names Omarchy in Systems without Omarchy evidence: {line.strip()!r}"
            )

    # 2. Fast release section.
    if "Fast release" in sections:
        if not fast:
            violations.append("generated page has a Fast release section without fast-release evidence")
        fast_block = ""
        for line in sections["Fast release"]:
            if line.startswith("- **Automated release suites on"):
                fast_block = "fast_auto"
            elif line.startswith("- **Complete CI runs"):
                fast_block = "fast_ci"
            elif line.startswith("- **Judged start-time and idle-memory measurements"):
                fast_block = "fast_measure"
            elif line.startswith("- **") or line.startswith("|"):
                fast_block = ""
            else:
                m_b = _BULLET_RE.match(line)
                if m_b:
                    label = m_b.group(1).strip()
                    if fast_block == "fast_auto" and label not in auto_labels:
                        violations.append(
                            f"generated page claims fast-release suite on {label!r} without matching evidence"
                        )
                    elif fast_block == "fast_ci" and label not in gate_ci_labels:
                        violations.append(
                            f"generated page claims CI run on {label!r} without matching evidence"
                        )
                    elif fast_block == "fast_measure" and label not in measure_keys:
                        violations.append(
                            f"generated page claims measurement on {label!r} without matching evidence"
                        )
            if line.startswith("| ") and not line.startswith("| System |") and not line.startswith("| --- |"):
                cells = [c.strip() for c in line.strip("|").split("|")]
                if cells:
                    row_label = cells[0]
                    ft_key = _FIRST_TRY_KEY_BY_ROW_LABEL.get(row_label)
                    if ft_key is None or ft_key not in first_try_keys:
                        violations.append(
                            f"generated page claims first-try result for {row_label!r} without matching evidence"
                        )
            if line.startswith("- **Omarchy:**") and line != fast_omarchy_line(autos, person_machines):
                violations.append(f"generated page says of Omarchy what the evidence does not show: {line.strip()!r}")
            if not has_omarchy and "omarchy" in line.lower() and "not tried" not in line.lower():
                violations.append(
                    f"generated page names Omarchy in Fast release without Omarchy evidence: {line.strip()!r}"
                )

    # 3. Verification results section: summary and table Result column.
    for line in sections.get("Verification results", []):
        m_sum = re.search(r"release suite\(s\) on ([^;]+);", line)
        if m_sum:
            for item in m_sum.group(1).split(","):
                label = item.strip()
                if label and label not in auto_labels:
                    violations.append(
                        f"generated page summary names {label!r} without matching evidence"
                    )
        if line.startswith("| "):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) >= 3 and cells[0].isdigit():
                result_cell = cells[2]
                trimmed = result_cell
                for suffix in (
                    ", not in full on every system",
                    ", repeated after a failure",
                    ", with a test build",
                ):
                    if trimmed.endswith(suffix):
                        trimmed = trimmed[: -len(suffix)]
                if trimmed.startswith("passed on "):
                    for fam in _split_family_list(trimmed[len("passed on ") :]):
                        if fam not in auto_families:
                            violations.append(
                                f"generated page claims a requirement passed on {fam!r} without matching evidence"
                            )
                if not has_omarchy and "omarchy" in result_cell.lower():
                    violations.append(
                        f"generated page names Omarchy in result column without Omarchy evidence: {result_cell!r}"
                    )
        elif not has_omarchy and "omarchy" in line.lower():
            violations.append(
                f"generated page names Omarchy in Verification results without Omarchy evidence: {line.strip()!r}"
            )

    # 4. How each requirement was shown section.
    for line in sections.get("How each requirement was shown", []):
        m_num = re.match(r"^\d+\.\s+(.+)$", line)
        if not m_num:
            continue
        body = m_num.group(1)
        m_both = re.search(r"Passed on ([^;]+?);\s*not on this system on (.+?)\.(?:\s|$)", body)
        if m_both:
            for raw_list in (m_both.group(1), m_both.group(2)):
                for item in raw_list.split(","):
                    label = item.strip()
                    if label and label not in auto_labels:
                        violations.append(
                            f"generated page cites {label!r} in requirement evidence without matching evidence"
                        )
        else:
            for pat in (r"Passed on ([^;]+?)\.(?:\s|$)", r"not on this system on (.+?)\.(?:\s|$)"):
                if m_part := re.search(pat, body):
                    for item in m_part.group(1).split(","):
                        label = item.strip()
                        if label and label not in auto_labels:
                            violations.append(
                                f"generated page cites {label!r} in requirement evidence without matching evidence"
                            )
        if m_rep := re.search(r"Ran again alone: (.+?)(?:\. Not shown on:|$)", body):
            for part in m_rep.group(1).split(";"):
                sys_name, sep, _rest = part.strip().partition(":")
                if sep and sys_name.strip() not in auto_systems:
                    violations.append(
                        f"generated page cites {sys_name.strip()!r} in Ran again alone without matching evidence"
                    )
        if m_ns := re.search(r"Not shown on: (.+)$", body):
            allowed_ns = auto_labels | auto_systems
            for lbl in _parse_not_shown_labels(m_ns.group(1)):
                if lbl not in allowed_ns:
                    violations.append(
                        f"generated page cites {lbl!r} in Not shown on without matching evidence"
                    )
        if body.startswith("Measured by `tests/release/measure.py`"):
            for sys_name in (*MEASURE_SYSTEMS, "omarchy"):
                if re.search(rf"(?:^|[;:]\s*){re.escape(sys_name)}:", body) and sys_name not in measure_keys:
                    violations.append(
                        f"generated page cites measurement for {sys_name!r} without matching evidence"
                    )
        if (
            not has_omarchy
            and not body.startswith(("Person check (", "Not tested:"))
            and "omarchy" in body.lower()
        ):
            violations.append(
                f"generated page names Omarchy in requirement evidence without Omarchy evidence: {body!r}"
            )

    # 5. All other sections (header, Try it, Checksums, Known limits, Arm64, etc.):
    # without Omarchy evidence, Omarchy may appear only in an explicit "not tried" / "not tested" note.
    if not has_omarchy:
        checked_sections = {"Systems", "Fast release", "Verification results", "How each requirement was shown"}
        for sec_name, sec_lines in sections.items():
            if sec_name in checked_sections:
                continue
            where = sec_name or "header"
            for line in sec_lines:
                low = line.lower()
                if "omarchy" in low and "not tried" not in low and "not tested" not in low:
                    violations.append(
                        f"generated page names Omarchy in {where} without Omarchy evidence: {line.strip()!r}"
                    )

    return violations


def check_no_private_words(
    text: str,
    *,
    home: str | None = None,
    user: str | None = None,
    hostname: str | None = None,
    forbidden: tuple[str, ...] = (),
) -> list[str]:
    """Return a list of privacy violations found in the generated page."""
    violations: list[str] = []
    if KEY_RE.search(text):
        violations.append("generated page contains a token or private key pattern")
    if HOME_PATH_RE.search(text):
        violations.append("generated page contains a home or root filesystem path")

    home_val = (home if home is not None else os.environ.get("HOME", "")).rstrip("/")
    if home_val and home_val != "/" and home_val in text:
        violations.append("generated page contains HOME path")

    candidates: list[tuple[str, str]] = []
    if home_val:
        base = os.path.basename(home_val)
        if base:
            candidates.append(("home folder name", base))
    user_vals = [user] if user is not None else [os.environ.get("USER", ""), getpass.getuser()]
    for u in user_vals:
        if u:
            candidates.append(("user name", u))
    host_vals = (
        [hostname]
        if hostname is not None
        else [socket.gethostname(), os.environ.get("HOSTNAME", "")]
    )
    for h in host_vals:
        if h:
            candidates.append(("computer name", h))
            short = h.split(".", 1)[0]
            if short and short != h:
                candidates.append(("computer name", short))

    seen_words: set[str] = set()
    for label, word in candidates:
        low = word.lower()
        if len(low) < 2 or low in EXEMPT_SYSTEM_WORDS or low in seen_words:
            continue
        seen_words.add(low)
        if re.search(rf"\b{re.escape(word)}\b", text, flags=re.IGNORECASE):
            violations.append(f"generated page contains {label}")
    for word in forbidden:
        if word.lower() in text.lower():
            violations.append(f"generated page contains the forbidden word {word!r}")
    return violations


def require_empty_out_dir(out_dir: Path) -> None:
    """An output folder that is there must be an empty folder, so no old file can stay in it."""
    if out_dir.is_symlink() or (out_dir.exists() and not out_dir.is_dir()):
        raise ReleaseError(f"{out_dir} is not a folder. Move it away first.")
    if out_dir.is_dir() and any(out_dir.iterdir()):
        raise ReleaseError(f"{out_dir} is not empty. Move it away or empty it first.")


def write_release_dir(
    out_dir: Path,
    built: BuiltArchive,
    page_text: str,
    install_bytes: bytes,
    install_sha256: str,
    version: str,
    tree: str,
    arm64: BuiltArchive | None = None,
) -> list[str]:
    """Writes every file into a new folder beside out_dir, and puts it in its place with one rename.

    rename(2) replaces only an empty folder, so a folder that was filled meanwhile stays as it was.
    """
    require_empty_out_dir(out_dir)
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".release-stage-", dir=out_dir.parent))
    names = [ARCHIVE_NAME, CHECKSUM_NAME, INSTALL_SCRIPT_NAME, INSTALL_CHECKSUM_NAME, page_name(version), SOURCE_NAME]
    if arm64:
        names[2:2] = [ARM64_ARCHIVE_NAME, ARM64_CHECKSUM_NAME]
    try:
        if arm64:
            (stage / ARM64_ARCHIVE_NAME).write_bytes(arm64.archive_bytes)
            (stage / ARM64_CHECKSUM_NAME).write_bytes(arm64.checksum_bytes)
        (stage / ARCHIVE_NAME).write_bytes(built.archive_bytes)
        (stage / CHECKSUM_NAME).write_bytes(built.checksum_bytes)
        (stage / INSTALL_SCRIPT_NAME).write_bytes(install_bytes)
        (stage / INSTALL_CHECKSUM_NAME).write_text(
            f"{install_sha256}  {INSTALL_SCRIPT_NAME}\n",
            encoding="utf-8",
        )
        (stage / page_name(version)).write_text(page_text, encoding="utf-8")
        (stage / SOURCE_NAME).write_text(source_text(built, version, tree), encoding="utf-8")
        for name in names:
            with open(stage / name, "rb") as written:
                os.fsync(written.fileno())
        os.chmod(stage, 0o755)
        fsync_dir(stage)
        try:
            os.rename(stage, out_dir)
        except OSError as exc:
            raise ReleaseError(f"Could not put the release folder in the place of {out_dir}: {exc}") from exc
        fsync_dir(out_dir.parent)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return names


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def run_release(
    *,
    repo: Path,
    table_path: Path | None = None,
    auto_path: Path | None = None,
    auto_paths: Sequence[Path] | None = None,
    session_paths: Sequence[Path] = (),
    person_path: Path | None = None,
    out_dir: Path,
    rehearsal: bool,
    expected_commit: str,
    forbidden: tuple[str, ...] = (),
    os_release: Path = Path("/etc/os-release"),
    arm64_day: Path | None = None,
    arm64_person: Path | None = None,
    fast: bool = False,
    first_try_dir: Path | None = None,
    previous_sha256: str | None = None,
    gate_path: Path | None = None,
    measure_paths: Sequence[Path] = (),
    public_run: str | None = None,
    public_log: Path | None = None,
) -> int:
    if auto_path is not None and auto_paths is not None:
        raise ReleaseError("Pass either auto_path or auto_paths, not both.")
    resolved_autos = tuple(auto_paths) if auto_paths is not None else ((auto_path,) if auto_path is not None else ())
    if not resolved_autos:
        raise ReleaseError("At least one automated results file is required.")
    if (arm64_day is None) != (arm64_person is None):
        raise ReleaseError("--arm64 and --arm64-person belong together.")
    if not fast and person_path is None:
        raise ReleaseError("--person is required for an ordinary release.")
    if fast and table_path is not None:
        raise ReleaseError("--fast always uses the committed tests/release/requirements.tsv and refuses --table.")
    if not fast and table_path is None:
        table_path = repo / "tests" / "release" / "requirements.tsv"
    if fast and arm64_day is not None:
        raise ReleaseError("--fast cannot be combined with --arm64.")
    if fast and first_try_dir is None:
        raise ReleaseError("--fast requires --first-try DIR.")
    if fast and gate_path is None:
        raise ReleaseError("--fast requires --gate FILE.")
    if (fast or first_try_dir is not None) and not previous_sha256:
        raise ReleaseError("--first-try requires --previous-sha256.")
    if fast and (not public_run or public_log is None):
        raise ReleaseError("--fast requires --public-run NUMBER and --public-log FILE.")

    refuse_arm64_switch_env()
    build_os = detect_os(os_release)
    if not build_os.is_ubuntu_24_04 and not rehearsal:
        raise ReleaseError(
            f"Refusing to build a release archive on {build_os.pretty} "
            f"(ID={build_os.os_id!r}, VERSION_ID={build_os.version_id!r}): "
            "build a release on Ubuntu 24.04, or pass --rehearsal for a rehearsal."
        )

    commit = require_expected_commit(repo, expected_commit)
    version = release_version(repo, commit)
    if fast:
        major, minor, _patch = _semver_tuple(version)
        if (major, minor) not in FAST_ALLOWED_MINORS:
            allowed = ", ".join(f"{a}.{b}.x" for a, b in FAST_ALLOWED_MINORS)
            raise ReleaseError(f"--fast is allowed only for {allowed} releases, not {version}.")
    check_no_trial_build_config(repo, commit)
    check_pages(pages_of(repo, commit), arm64=arm64_day is not None)
    tree = run_git(repo, "rev-parse", f"{commit}^{{tree}}").strip()
    require_empty_out_dir(out_dir)
    requirements = load_commit_requirements(repo, commit) if fast else load_requirements(table_path)  # type: ignore[arg-type]
    given = [parse_auto_results(p) for p in resolved_autos]
    # The whole table of the Arm64 server is in the folder of the day, and only its repeated rows come with --auto.
    again_there = [auto for auto in given if arm64_day is not None and auto.some_rows and auto.arch == "aarch64"]
    autos = with_repeated_rows(repo, [auto for auto in given if auto not in again_there])
    sessions = [parse_session_results(p) for p in session_paths]
    measures = [parse_measure_results(p) for p in measure_paths]
    built = build_archive_twice(repo, commit)
    check_still_counts(repo, commit, requirements, autos, sessions, built.archive_sha256)

    last_full_release: str | None = None
    last_full_sha256: str | None = None
    last_full_commit: str | None = None
    previous_version: str | None = None
    gate: GateResults | None = None
    protected_files: list[str] = []
    if fast:
        last_full_release, last_full_sha256, last_full_commit = read_last_full_release(repo, commit, version)
        previous_version, _ = find_previous_release(
            repo,
            commit,
            version,
            last_full_version=last_full_release,
            last_full_sha256=last_full_sha256,
            previous_sha256=previous_sha256,
        )
        protected_files, _measure_files = check_fast_protected_changes(
            repo, last_full_commit, commit, autos, sessions, measures
        )
        assert gate_path is not None
        gate = parse_gate_results(gate_path)
        validate_gate_results(repo, commit, gate, protected_changed=bool(protected_files))
        if why := public_run_refusal(repo, commit, version, public_run or "", public_log or Path()):
            raise ReleaseError(why)
    elif first_try_dir is not None:
        previous_version, _ = find_previous_release(repo, commit, version, previous_sha256=previous_sha256)

    person = parse_person_results(person_path) if person_path is not None else None
    install_bytes = read_commit_installer(repo, commit)
    refuse_arm64_switch_installer(install_bytes)
    day = None
    if arm64_day is not None and arm64_person is not None:
        day = read_arm64_day(arm64_day, commit, rehearsal=rehearsal, repo=repo)
        try:
            day = replace(day, auto=with_repeated_rows(repo, [day.auto, *again_there])[0])
            check_still_counts(repo, commit, requirements, [day.auto])
        except ReleaseError as exc:
            raise ReleaseError([f"Arm64: {problem}" for problem in exc.problems]) from exc
        there = parse_person_results(arm64_person)
        install_bytes = installer_for_both(install_bytes)
        check_installer_for_both(install_bytes)
        if day.install_sha256 != sha256_bytes(install_bytes):
            raise ReleaseError(f"The Arm64 server was tested with another {INSTALL_SCRIPT_NAME} ({day.install_sha256}).")
    install_sha256 = sha256_bytes(install_bytes)

    if measures:
        validate_measure_results(repo, commit, built, measures)
    first_try_records: dict[str, dict] | None = None
    if first_try_dir is not None:
        assert previous_version is not None and previous_sha256 is not None
        first_try_records = validate_first_try_results(
            repo,
            commit,
            built,
            install_sha256,
            first_try_dir,
            previous_version,
            previous_sha256,
            expected_version=version,
        )
    not_tested = validate_results(
        requirements,
        built,
        autos,
        person,
        expected_version=version,
        expected_arch="x86_64",
        sessions=sessions,
        fast=fast,
    )
    arm64 = None
    if day is not None:
        arm64_built = build_archive_twice(repo, commit, arm64_installer=install_bytes)
        made = commit_of_tree(repo, day.auto.tests_tree, commit) if COMMIT_RE.fullmatch(day.auto.tests_tree) else ""
        if made and made != commit and day.auto.archive_sha256 and day.auto.archive_sha256 != arm64_built.archive_sha256:
            raise ReleaseError("Arm64: installed suite: the archive bytes differ")
        try:
            open_there = validate_results(
                requirements,
                arm64_built,
                day.auto,
                there,
                expected_version=version,
                expected_arch="aarch64",
                shown_elsewhere=autos,
            )
        except ReleaseError as exc:
            raise ReleaseError([f"Arm64: {problem}" for problem in exc.problems]) from exc
        arm64 = Arm64Release(arm64_built, day, there, tuple(open_there))
    if not fast and not rehearsal and (missing_slots := _missing_supported_slots(autos)):
        raise ReleaseError("missing --auto for " + ", ".join(missing_slots))
    if not fast and not rehearsal and (missing_sessions := _missing_debian_sessions(sessions)):
        raise ReleaseError("missing Debian 13 --session for " + ", ".join(missing_sessions))
    page_text = render_page(
        version=version,
        rehearsal=rehearsal,
        build_os=build_os,
        built=built,
        requirements=requirements,
        auto=autos,
        person=person,
        not_tested=not_tested,
        install_sha256=install_sha256,
        sessions=sessions,
        arm64=arm64,
        fast=fast,
        first_try=first_try_records,
        last_full_release=last_full_release,
        gate=gate,
        measures=measures,
        made_for=evidence_made_for(
            repo, commit, autos, sessions, measures, first_try_records, gate=gate, arm64=arm64
        ),
        public_run=public_run or "",
        public=made_in_public(repo, commit),
    )
    check_page_version(page_text, version, rehearsal)
    system_problems = check_page_systems(
        page_text,
        autos=autos,
        sessions=sessions,
        fast=fast,
        first_try=first_try_records,
        gate=gate,
        measures=measures,
        arm64=arm64,
        person_machines=person_machines_of(requirements, person),
    )
    if system_problems:
        raise ReleaseError(system_problems)
    privacy_problems = check_no_private_words(page_text, forbidden=forbidden)
    if privacy_problems:
        raise ReleaseError(privacy_problems)

    for name in write_release_dir(
        out_dir, built, page_text, install_bytes, install_sha256, version, tree, arm64.built if arm64 else None
    ):
        print(f"Wrote {out_dir / name}")
    if arm64 and arm64.day.repeated:
        print(f"Arm64 steps that ran more than once: {', '.join(arm64.day.repeated)}.", file=sys.stderr)
    if fast and rehearsal:
        print("Rehearsal only: fast-release rehearsal cannot be published (exit 4).", file=sys.stderr)
        return EXIT_REHEARSAL
    if not_tested or (arm64 and arm64.not_tested):
        print(
            f"Incomplete: {len(not_tested)} person requirement(s) marked 'not tested'"
            + (f", and {len(arm64.not_tested)} on Arm64." if arm64 else "."),
            file=sys.stderr,
        )
        return EXIT_INCOMPLETE
    return EXIT_OK


class ListOpenPlaces(argparse.Action):
    """Like --help: it needs no other option and ends the program."""

    def __init__(self, option_strings: list[str], dest: str, **kwargs: object) -> None:
        super().__init__(option_strings, dest, nargs=0, **kwargs)  # type: ignore[arg-type]

    def __call__(self, parser: argparse.ArgumentParser, *_args: object, **_kwargs: object) -> None:
        try:
            found = open_places(pages_of(Path.cwd(), "HEAD"))
        except ReleaseError as exc:
            parser.exit(EXIT_ERROR, f"{exc}\n")
        print("\n".join([*found, f"{len(found)} open places for Arm64 in HEAD."]))
        parser.exit(EXIT_ERROR if found else EXIT_OK)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="packaging/release.py",
        description=(
            "Build the Sandyard release archive of the expected commit twice, verify all results, "
            "and write target/release/, which must be missing or empty."
        ),
        epilog=(
            "Exit codes: 0 = everything is shown; 3 = written with one or more 'not tested' person rows; "
            "1 = refused or validation failed (nothing written)."
        ),
    )
    ap.add_argument(
        "--open-places",
        action=ListOpenPlaces,
        help=(
            "Only list the sentences on the pages of HEAD that wait for the Arm64 server, "
            "with the step that closes each one. Exit code 1 when there is one."
        ),
    )
    ap.add_argument(
        "--commit",
        required=True,
        help="The full hash of the commit to release. Refused when HEAD is another one.",
    )
    ap.add_argument(
        "--auto",
        type=Path,
        action="append",
        default=None,
        help=(
            "JSON results written by tests/release/run.py; repeat once per system, and once more for each "
            "run with --rows (default: <repo>/target/release-results.json)."
        ),
    )
    ap.add_argument(
        "--session",
        type=Path,
        action="append",
        default=[],
        help=(
            "JSON results written by tests/release/debian_session.py after-restart; "
            "repeat for Debian 13 desktop and server. An ordinary release needs both."
        ),
    )
    ap.add_argument(
        "--person",
        type=Path,
        default=None,
        help="TOML file with results for requirements that need a person (required unless --fast is set).",
    )
    ap.add_argument(
        "--arm64",
        metavar="DAY",
        type=Path,
        default=None,
        help=(
            "Release the Arm64 archive too, with Arm64 support switched on. DAY is the folder with the "
            "results of every step on the Arm64 server. Needs --arm64-person."
        ),
    )
    ap.add_argument(
        "--arm64-person",
        metavar="FILE",
        type=Path,
        default=None,
        help="As --person, for the checks that a person made on the Arm64 server.",
    )
    ap.add_argument(
        "--fast",
        action="store_true",
        help=(
            "Fast release gate (0.7.x and 0.8.x only): reads the last full release from "
            "packaging/last-full-release.txt and Git tags, requires Ubuntu 24.04 and 26.04 --auto "
            "results, --first-try DIR, --previous-sha256, and --gate FILE; omits --person and "
            "--session unless a protected part changed."
        ),
    )
    ap.add_argument(
        "--first-try",
        metavar="DIR",
        type=Path,
        default=None,
        help=(
            "Directory holding exactly the five official-image first-try JSON files written by "
            "packaging/first_try.py. Required with --fast."
        ),
    )
    ap.add_argument(
        "--previous-sha256",
        default=None,
        help="SHA-256 of the previous public release archive verified in --first-try.",
    )
    ap.add_argument(
        "--gate",
        metavar="FILE",
        type=Path,
        default=None,
        help=(
            "JSON file recording the complete ci.yml runs (Ubuntu 24.04 and 26.04), writer family, "
            "and independent READY readings. Required with --fast."
        ),
    )
    ap.add_argument(
        "--public-run",
        default=None,
        help="Run number of the green public six-part run for this commit. Required with --fast, before the tag.",
    )
    ap.add_argument(
        "--public-log",
        type=Path,
        default=None,
        help="Log file of that public run. The tool reads this file and asks no server.",
    )
    ap.add_argument(
        "--measure",
        metavar="FILE",
        type=Path,
        action="append",
        default=[],
        help=(
            "JSON results written by tests/release/measure.py judge --out FILE; required for all "
            "five systems under --fast when a resource-limit or measurement-sensitive file changed."
        ),
    )
    ap.add_argument(
        "--rehearsal",
        action="store_true",
        help="Allow another OS than Ubuntu 24.04 and results of fewer systems, and mark the page as a rehearsal.",
    )
    ap.add_argument(
        "--forbid",
        metavar="WORD",
        action="append",
        default=[],
        help="Refuse a page that holds this word, such as the name of another computer. Can be given more than once.",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output folder, missing or empty (default: <repo>/target/release).",
    )
    ap.add_argument(
        "--table",
        type=Path,
        default=None,
        help="Path to requirements.tsv (default: <repo>/tests/release/requirements.tsv; refused with --fast).",
    )
    ap.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Clean checkout to build from (default: current directory).",
    )
    args = ap.parse_args(argv)
    if not args.fast and args.person is None:
        ap.error("the following arguments are required: --person")
    if args.fast and args.table is not None:
        ap.error("--table cannot be used with --fast")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo = (args.repo or Path.cwd()).resolve()
    table_path = None if args.fast else (args.table or repo / "tests" / "release" / "requirements.tsv").resolve()
    auto_paths = tuple(p.resolve() for p in (args.auto or [repo / "target" / "release-results.json"]))
    session_paths = tuple(p.resolve() for p in args.session)
    measure_paths = tuple(p.resolve() for p in args.measure)
    person_path = args.person.resolve() if args.person else None
    out_dir = (args.out or repo / "target" / "release").resolve()

    try:
        return run_release(
            repo=repo,
            table_path=table_path,
            auto_paths=auto_paths,
            session_paths=session_paths,
            person_path=person_path,
            out_dir=out_dir,
            rehearsal=args.rehearsal,
            expected_commit=args.commit,
            forbidden=tuple(word for word in args.forbid if word),
            arm64_day=args.arm64.resolve() if args.arm64 else None,
            arm64_person=args.arm64_person.resolve() if args.arm64_person else None,
            fast=args.fast,
            first_try_dir=args.first_try.resolve() if args.first_try else None,
            previous_sha256=args.previous_sha256,
            gate_path=args.gate.resolve() if args.gate else None,
            measure_paths=measure_paths,
            public_run=args.public_run,
            public_log=args.public_log.resolve() if args.public_log else None,
        )
    except ReleaseError as exc:
        print("release.py refused:", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
