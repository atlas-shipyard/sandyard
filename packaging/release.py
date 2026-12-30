#!/usr/bin/env python3
"""Build a verified Sandyard release archive and write the release page.

The version comes from one place, the package version in Cargo.toml of the commit that is built.

Between two releases it is the coming one with `-dev`, such as 1.2.0-dev, and nothing is released from
there. The commit that is released changes only these lines, and it comes before all release tests:

  - `-dev` goes in every line that `git grep -n -F 1.2.0-dev` finds: in Cargo.toml, Cargo.lock, README.md,
    docs/design.md, docs/threat-model.md, docs/index.html (3 lines) and docs/_layouts/default.html (2).
  - ` (unreleased)` goes from the top section of CHANGELOG.md.

The next change after the release puts a new section with ` (unreleased)` on top of CHANGELOG.md and its
number with `-dev` in the same places. The test `the_version_says_whether_it_is_released` in
tests/docs.rs is red until these lines fit together.

Pass `--auto` once per tested system (default: one file, `<repo>/target/release-results.json`),
and `--session` for JSON result files written by `tests/release/debian_session.py after-restart`.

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
from collections.abc import Sequence
from dataclasses import dataclass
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
SOURCE_KEYS = ("commit", "version", "archive_sha256", "tree")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
COMMIT_PREFIX_RE = re.compile(r"^[0-9a-f]{12}$")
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
    ("arch", None, "Arch / Omarchy"),
    ("debian-13", "desktop", "Debian 13 (desktop)"),
    ("debian-13", "server", "Debian 13 (server)"),
    ("ubuntu-24.04", None, "Ubuntu 24.04"),
    ("ubuntu-26.04", None, "Ubuntu 26.04"),
)
SESSION_SCRIPT_PATH = "tests/release/debian_session.py"
SESSION_REQUIRED_CHECKS = ("logout", "linger", "restart", "encryption")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INCOMPLETE = 3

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
    commit: str = ""
    version: str = ""
    arch: str = ""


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
    commit: str
    sandyard_sha256: str
    sandyard_wall_sha256: str
    checks: tuple[str, ...]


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
SYSTEM_FAMILY_NAMES = {"arch": "Arch / Omarchy", "omarchy": "Arch / Omarchy", "debian": "Debian 13", "ubuntu": "Ubuntu"}


def system_key_for(os_id: str, os_version_id: str) -> str | None:
    if os_id in ("arch", "omarchy"):
        return "arch"
    if os_id == "debian" and os_version_id == "13":
        return "debian-13"
    if os_id == "ubuntu" and os_version_id == "24.04":
        return "ubuntu-24.04"
    if os_id == "ubuntu" and os_version_id == "26.04":
        return "ubuntu-26.04"
    return None


def kind_for(desktop_check: str) -> str | None:
    if desktop_check == "desktop checked":
        return "desktop"
    if desktop_check == "desktop not checked":
        return "server"
    return None


def slot_label(sys_key: str, kind: str) -> str:
    if sys_key == "arch":
        return "Arch / Omarchy"
    if sys_key == "debian-13":
        return "Debian 13 (desktop)" if kind == "desktop" else "Debian 13 (server)"
    if sys_key == "ubuntu-24.04":
        return "Ubuntu 24.04"
    if sys_key == "ubuntu-26.04":
        return "Ubuntu 26.04"
    return sys_key


def commit_matches(recorded: str, expected_commit: str) -> bool:
    if COMMIT_RE.fullmatch(recorded):
        return recorded == expected_commit
    if COMMIT_PREFIX_RE.fullmatch(recorded):
        return recorded == expected_commit[:12]
    return False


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
    env = os.environ.copy()
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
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


def check_page_version(page_text: str, version: str, rehearsal: bool) -> None:
    heading = f"# Sandyard {version}" + (" (rehearsal)" if rehearsal else "")
    first = page_text.split("\n", 1)[0]
    if first != heading:
        raise ReleaseError(f"The release page begins with {first!r}, not {heading!r}.")


def source_text(built: "BuiltArchive", version: str, tree: str) -> str:
    """The small file that publish.py takes: what was built, and from which source."""
    values = dict(zip(SOURCE_KEYS, (built.commit, version, built.archive_sha256, tree)))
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


def load_requirements(path: Path) -> list[Requirement]:
    if not path.is_file():
        raise ReleaseError(f"Requirements table not found: {path}")
    lines = [
        line.rstrip("\n")
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    if len(lines) < 2:
        raise ReleaseError(f"Requirements table has no rows: {path}")
    rows: list[Requirement] = []
    seen: set[str] = set()
    for line in lines[1:]:
        parts = line.split("\t")
        req = parts[0].strip()
        tests_str = parts[1].strip() if len(parts) > 1 else ""
        if not req:
            raise ReleaseError(f"Empty requirement in {path}")
        if req in seen:
            raise ReleaseError(f"Duplicate requirement in {path}: {req}")
        seen.add(req)
        if tests_str.startswith("needs a person:"):
            note = tests_str.partition(":")[2].strip()
            rows.append(Requirement(text=req, tests=(), needs_person=True, person_note=note))
        else:
            tests = tuple(t.strip() for t in tests_str.split(",") if t.strip())
            if not tests:
                raise ReleaseError(f"Requirement has no test names in {path}: {req}")
            twice = sorted({t for t in tests if tests.count(t) > 1})
            if twice:
                raise ReleaseError(f"Requirement names a test twice in {path}: {', '.join(twice)}: {req}")
            tags = [t.strip() for t in parts[2].split(",")] if len(parts) > 2 else []
            counts = [t.removeprefix("cases:") for t in tags if t.startswith("cases:")]
            if counts and counts != [str(len(tests))]:
                raise ReleaseError(
                    f"Requirement says {', '.join(counts)} cases and names {len(tests)} tests in {path}: {req}"
                )
            cases = len(tests) if counts else 0
            rows.append(Requirement(text=req, tests=tests, needs_person=False, person_note="", cases=cases))
    return rows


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
    )


def inspect_arm64_archive(archive_bytes: bytes, checksum_bytes: bytes, commit: str) -> BuiltArchive:
    """Demand an archive for Arm64, with support switched on, from exactly this commit."""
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
    commit_mark = f"SANDYARD_BUILD_COMMIT:{commit}\0".encode()
    for name in ("sandyard", "sandyard-wall"):
        data = members[name]
        if len(data) < 20 or data[4] != 2 or _elf_machine(data) != ELF_EM_AARCH64:
            problems.append(f"{name} is not a 64-bit Arm64 program")
        if data.count(b"SANDYARD_BUILD_COMMIT:") != 1 or data.count(commit_mark) != 1:
            problems.append(f"{name} does not carry the commit {commit}")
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
    )


def build_archive_twice(repo: Path, commit: str, *, arm64_installer: bytes | None = None) -> BuiltArchive:
    """Build the release archive twice in two fresh checkout folders and compare bytes.

    With `arm64_installer` it is the archive for Arm64, and archive.sh must put exactly this installer beside it.
    """
    arm64 = arm64_installer is not None
    archive_name = ARM64_ARCHIVE_NAME if arm64 else ARCHIVE_NAME
    checksum_name = f"{archive_name}.sha256"
    refuse_arm64_switch_env()
    build_env = os.environ.copy()
    # The time of the commit, which publish.py records for `archive.sh --reproduce`.
    build_env.pop("SOURCE_DATE_EPOCH", None)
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
    return inspect_arm64_archive(arc1, sum1, commit) if arm64 else inspect_archive(arc1, sum1, commit)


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
    for key in ("archive_sha256", "os_id", "os_version_id", "desktop_check", "commit", "version", "arch"):
        val = raw.get(key)
        if val is None:
            optional_str[key] = ""
        elif key == "os_version_id" and val == "":
            optional_str[key] = ""
        elif is_single_line(val):
            assert isinstance(val, str)
            optional_str[key] = val.strip()
        else:
            problems.append(f"automated results: invalid {key}")
            optional_str[key] = ""
    raw_rows = raw.get("results")
    if not isinstance(raw_rows, list):
        problems.append("automated results: 'results' must be a list")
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
        commit=optional_str["commit"],
        version=optional_str["version"],
        arch=optional_str["arch"],
    )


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


def read_arm64_day(folder: Path, commit: str, *, rehearsal: bool) -> Arm64Day:
    """The results of the test day, only when every step is there, green and from this commit."""
    problems: list[str] = []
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
        if how["commit"] != commit:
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
        "commit",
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
        commit=str(raw["commit"]).strip(),
        sandyard_sha256=str(raw["sandyard_sha256"]).strip(),
        sandyard_wall_sha256=str(raw["sandyard_wall_sha256"]).strip(),
        checks=tuple(checks),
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
    person: PersonResults,
    *,
    expected_version: str | None = None,
    sessions: Sequence[SessionResults] = (),
    shown_elsewhere: Sequence[AutoResults] = (),
) -> list[str]:
    """Validate all requirements against built archive checksums, commit, and version.

    Returns the list of person requirements marked "not tested", or raises ReleaseError
    listing every problem found.
    """
    autos = [auto] if isinstance(auto, AutoResults) else list(auto)
    if not autos:
        raise ReleaseError("At least one automated results file is required.")

    problems: list[str] = []
    req_by_text = {r.text: r for r in requirements}
    release_run = load_release_run()
    multi = len(autos) > 1 or bool(sessions)
    seen_system_kinds: set[tuple[str, str]] = set()
    seen_versions: set[str] = set()
    passed_any: dict[str, bool] = {r.text: False for r in requirements if not r.needs_person}
    any_commit = any(bool(a.commit) for a in autos)
    any_version = any(bool(a.version) for a in autos)

    for run_auto in autos:
        tag = f" ({run_auto.system})" if multi else ""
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
        if (multi or any_commit) and not run_auto.commit:
            problems.append(f"automated results{tag}: missing commit")
        elif run_auto.commit and not commit_matches(run_auto.commit, built.commit):
            problems.append(
                f"automated results{tag} commit mismatch: "
                f"results have {run_auto.commit!r}, expected {built.commit}"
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

        sys_key = system_key_for(run_auto.os_id, run_auto.os_version_id) if run_auto.os_id else None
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
                started_by: dict[str, list[object]] = {}
                for r in runs if isinstance(runs, list) else []:
                    if isinstance(r, dict) and isinstance(r.get("test"), str):
                        started_by.setdefault(r["test"], []).append(r.get("started"))
                built_here = test_build if isinstance(test_build, list) else []
                again = f"(run tests/release/run.py again on {run_auto.system}): {req.text}"
                for t in tests if res == "passed" else []:
                    said = started_by.get(t, [])
                    started = said[0] if len(said) == 1 else None
                    if len(said) > 1:
                        problems.append(f"automated result{tag} names {t} more than once in its runs {again}")
                    elif started == "unknown":
                        problems.append(f"automated result{tag}: nobody saw which program {t} started {again}")
                    elif not is_single_line(started):
                        problems.append(f"automated result{tag} does not say which program {t} started {again}")
                    elif started not in COUNTED_STARTS and not (started == "debug_build" and t in built_here):
                        problems.append(
                            f"automated result{tag}: {t} started {started!r}, which a release does not count {again}"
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
        if not commit_matches(sess.commit, built.commit):
            problems.append(
                f"session results{stag} commit mismatch: "
                f"results have {sess.commit!r}, expected {built.commit}"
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

    for req_name in person.rows:
        if req_name not in req_by_text:
            problems.append(f"unknown requirement in person results: {req_name}")
        elif not req_by_text[req_name].needs_person:
            problems.append(f"automated requirement placed in person results: {req_name}")

    not_tested: list[str] = []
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
    """Order automated runs canonically by SUPPORTED_SYSTEM_SLOTS (desktop before server)."""
    ordered: list[tuple[str, str, AutoResults]] = []
    for slot_sys, slot_kind, label in SUPPORTED_SYSTEM_SLOTS:
        matches = [
            a
            for a in autos
            if system_key_for(a.os_id, a.os_version_id) == slot_sys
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


def render_page(
    *,
    version: str,
    rehearsal: bool,
    build_os: OsInfo,
    built: BuiltArchive,
    requirements: list[Requirement],
    auto: AutoResults | Sequence[AutoResults],
    person: PersonResults,
    not_tested: list[str],
    install_sha256: str | None = None,
    sessions: Sequence[SessionResults] = (),
    arm64: Arm64Release | None = None,
) -> str:
    autos = [auto] if isinstance(auto, AutoResults) else list(auto)
    multi = len(autos) > 1 or bool(sessions)
    passed_count = len(requirements) - len(not_tested)
    person_total = sum(1 for r in requirements if r.needs_person)
    person_machines: list[str] = []
    for req in requirements:
        if req.needs_person:
            row = person.rows[req.text]
            if row.result == "passed" and row.machine and row.machine not in person_machines:
                person_machines.append(row.machine)

    lines: list[str] = []
    if rehearsal:
        lines.append(f"# Sandyard {version} (rehearsal)")
        lines.append("")
        lines.append(
            "> **Rehearsal only.** This page was produced in rehearsal mode and is not a published release."
        )
    else:
        lines.append(f"# Sandyard {version}")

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
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 and Ubuntu 26.04"
            + (", and Ubuntu 24.04 on 64-bit Arm64 (`aarch64`), see [Arm64](#arm64) " if arm64 else " ") +
            "(with `bubblewrap`, Git 2.43 or newer, `systemd --user`, pinned `nono` "
            f"{built.nono_version}, and pinned `pixi` {built.pixi_version}).",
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
        for slot_sys, slot_kind, label in SUPPORTED_SYSTEM_SLOTS:
            matches = [
                a
                for a in autos
                if system_key_for(a.os_id, a.os_version_id) == slot_sys
                and (slot_kind is None or kind_for(a.desktop_check) == slot_kind)
            ]
            matches.sort(key=lambda a: 0 if kind_for(a.desktop_check) == "desktop" else 1)
            if not matches:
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

    lines.extend(["", "## Verification results", ""])
    if not multi:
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
                    passed_families[SYSTEM_FAMILY_NAMES[a.os_id]] = None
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
                    result = f"passed on {' and '.join(passed_families)}"
                    shown = (
                        f"Passed on {', '.join(passed_labels)}; "
                        f"not on this system on {', '.join(not_on_labels)}. {shown}"
                    )
                if any_test_build:
                    result += ", with a test build"
            missed = [
                f"{label} ({'; '.join(a.rows[req.text]['not_shown'])})"
                for label, _kind, a in (canonical if multi else [(autos[0].system, "", autos[0])])
                if a.rows[req.text].get("not_shown")
            ]
            if missed:
                result += ", not in full on every system"
                shown += f". Not shown on: {', '.join(missed)}"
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
            f"Built from commit `{built.commit}`.",
            "",
            "That commit is in the development history, which is not published. The public commit of this release "
            "names it in its `Sandyard-source` line, and `sandyard --version` prints its first 12 characters.",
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
    return "\n".join(lines)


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
    table_path: Path,
    auto_path: Path | None = None,
    auto_paths: Sequence[Path] | None = None,
    session_paths: Sequence[Path] = (),
    person_path: Path,
    out_dir: Path,
    rehearsal: bool,
    expected_commit: str,
    forbidden: tuple[str, ...] = (),
    os_release: Path = Path("/etc/os-release"),
    arm64_day: Path | None = None,
    arm64_person: Path | None = None,
) -> int:
    if auto_path is not None and auto_paths is not None:
        raise ReleaseError("Pass either auto_path or auto_paths, not both.")
    resolved_autos = tuple(auto_paths) if auto_paths is not None else ((auto_path,) if auto_path is not None else ())
    if not resolved_autos:
        raise ReleaseError("At least one automated results file is required.")
    if (arm64_day is None) != (arm64_person is None):
        raise ReleaseError("--arm64 and --arm64-person belong together.")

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
    check_no_trial_build_config(repo, commit)
    check_pages(pages_of(repo, commit), arm64=arm64_day is not None)
    tree = run_git(repo, "rev-parse", f"{commit}^{{tree}}").strip()
    require_empty_out_dir(out_dir)
    requirements = load_requirements(table_path)
    autos = [parse_auto_results(p) for p in resolved_autos]
    sessions = [parse_session_results(p) for p in session_paths]
    person = parse_person_results(person_path)
    install_bytes = read_commit_installer(repo, commit)
    refuse_arm64_switch_installer(install_bytes)
    day = None
    if arm64_day is not None and arm64_person is not None:
        day = read_arm64_day(arm64_day, commit, rehearsal=rehearsal)
        there = parse_person_results(arm64_person)
        install_bytes = installer_for_both(install_bytes)
        check_installer_for_both(install_bytes)
        if day.install_sha256 != sha256_bytes(install_bytes):
            raise ReleaseError(f"The Arm64 server was tested with another {INSTALL_SCRIPT_NAME} ({day.install_sha256}).")
    install_sha256 = sha256_bytes(install_bytes)

    built = build_archive_twice(repo, commit)
    not_tested = validate_results(
        requirements,
        built,
        autos,
        person,
        expected_version=version,
        sessions=sessions,
    )
    arm64 = None
    if day is not None:
        arm64_built = build_archive_twice(repo, commit, arm64_installer=install_bytes)
        try:
            open_there = validate_results(
                requirements, arm64_built, day.auto, there, expected_version=version, shown_elsewhere=autos
            )
        except ReleaseError as exc:
            raise ReleaseError([f"Arm64: {problem}" for problem in exc.problems]) from exc
        arm64 = Arm64Release(arm64_built, day, there, tuple(open_there))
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
    )
    check_page_version(page_text, version, rehearsal)
    privacy_problems = check_no_private_words(page_text, forbidden=forbidden)
    if privacy_problems:
        raise ReleaseError(privacy_problems)

    for name in write_release_dir(
        out_dir, built, page_text, install_bytes, install_sha256, version, tree, arm64.built if arm64 else None
    ):
        print(f"Wrote {out_dir / name}")
    if arm64 and arm64.day.repeated:
        print(f"Arm64 steps that ran more than once: {', '.join(arm64.day.repeated)}.", file=sys.stderr)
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
            "JSON results written by tests/release/run.py; repeat once per system "
            "(default: <repo>/target/release-results.json)."
        ),
    )
    ap.add_argument(
        "--session",
        type=Path,
        action="append",
        default=[],
        help=(
            "JSON results written by tests/release/debian_session.py after-restart; "
            "repeat for Debian 13 desktop and server."
        ),
    )
    ap.add_argument(
        "--person",
        type=Path,
        required=True,
        help="TOML file with results for requirements that need a person.",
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
        "--rehearsal",
        action="store_true",
        help="Allow running on an OS other than Ubuntu 24.04 and mark the page as a rehearsal.",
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
        help="Path to requirements.tsv (default: <repo>/tests/release/requirements.tsv).",
    )
    ap.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Clean checkout to build from (default: current directory).",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo = (args.repo or Path.cwd()).resolve()
    table_path = (args.table or repo / "tests" / "release" / "requirements.tsv").resolve()
    auto_paths = tuple(p.resolve() for p in (args.auto or [repo / "target" / "release-results.json"]))
    session_paths = tuple(p.resolve() for p in args.session)
    person_path = args.person.resolve()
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
        )
    except ReleaseError as exc:
        print("release.py refused:", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
