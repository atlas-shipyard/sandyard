#!/usr/bin/env python3
"""Build a verified Sandyard 0.2 release archive and write the release page.

Never tags, never pushes, and never publishes a GitHub release.

Exit codes:
  0  Everything is shown and target/release/ was written.
  1  Refused or failed validation; nothing was written.
  2  Invalid command-line arguments.
  3  target/release/ was written, but one or more person checks are "not tested".
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import hashlib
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
import tomllib

ARCHIVE_NAME = "sandyard-x86_64-linux.tar.gz"
CHECKSUM_NAME = f"{ARCHIVE_NAME}.sha256"
INSTALL_SCRIPT_NAME = "install.sh"
INSTALL_CHECKSUM_NAME = f"{INSTALL_SCRIPT_NAME}.sha256"
PAGE_NAME = "release-v0.2.md"
EXPECTED_ARCHIVE_MEMBERS = (
    "LICENSE",
    "README.md",
    "THIRD-PARTY-LICENSES.txt",
    "nono-needed",
    "pixi-needed",
    "sandyard",
    "sandyard-wall",
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_RE = re.compile(
    r"gh[pousr]_[a-zA-Z0-9]{16,}|"
    r"(?:github_pat_|sk-|xox[baprs]-|glpat-)[a-zA-Z0-9_-]{16,}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----"
)
HOME_PATH_RE = re.compile(r"(?<![\w.])/(?:home|Users|root)/[^\s)`\"']+")
EXEMPT_SYSTEM_WORDS = frozenset({"sandyard", "ubuntu", "arch", "omarchy", "linux", "root"})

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
        "The server list does not mean only these sites; allowed CONNECT connections are not decrypted or inspected beyond the opening check.",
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
        "0.1 was tried with Claude and ChatGPT subscriptions; Grok Build was tried with a real account in 0.2 (one small task, no long work or sign-in renewal tried), OMP has not been tried with a real account, 0.2 API-key routes were tested only against local stand-ins, and GitHub pushing was tried against the real GitHub with one private test repository.",
    ),
    (
        "Starting Sandyard inside another sandbox",
        "limits.md#10-starting-sandyard-inside-another-sandbox",
        "Must start from an ordinary host terminal, not inside another sandbox or container.",
    ),
    (
        "Pushing to GitHub and repository rules",
        "limits.md#11-pushing-to-github-and-repository-rules",
        "Tried against the real GitHub with one private test repository; protected branches stay put only when GitHub's active ruleset restricts updates without App bypass.",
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
        "`pixi` does not provide root or system packages, and does not enable system services or named sockets, Docker, or packages absent from conda-forge.",
    ),
    (
        "Checkpoints and live server rules",
        "limits.md#16-checkpoints-and-live-server-rules",
        "Checkpoints cover only the project copy of a stopped yard; `sandyard deny` does not close key or push routes, and preset default servers return at the next start.",
    ),
    (
        "Other practical limits",
        "limits.md#other-practical-limits",
        "Landed code runs normally outside the yard, disk reserve is an early stop rather than a hard quota, "
        "nono uses space in `/tmp`, mounted tool folders reflect new submounts, and strict socket filtering "
        "blocks local Unix sockets.",
    ),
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
            rows.append(Requirement(text=req, tests=tests, needs_person=False, person_note=""))
    return rows


def inspect_archive(archive_bytes: bytes, checksum_bytes: bytes, commit: str) -> BuiltArchive:
    actual_sha = sha256_bytes(archive_bytes)
    try:
        checksum_text = checksum_bytes.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ReleaseError(f"{CHECKSUM_NAME} is not valid UTF-8: {exc}") from exc
    parts = checksum_text.split()
    if len(parts) != 2 or parts[0] != actual_sha or parts[1] != ARCHIVE_NAME:
        raise ReleaseError(
            f"{CHECKSUM_NAME} does not match {ARCHIVE_NAME} ({actual_sha}): {checksum_text!r}"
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
    if tuple(sorted(names)) != EXPECTED_ARCHIVE_MEMBERS:
        raise ReleaseError(
            f"Archive members {sorted(names)} do not match expected {list(EXPECTED_ARCHIVE_MEMBERS)}."
        )

    nono_line = members["nono-needed"].decode("utf-8", errors="replace").strip().split()
    if len(nono_line) != 2 or not HEX64_RE.fullmatch(nono_line[1]):
        raise ReleaseError(f"Invalid nono-needed inside archive: {members['nono-needed']!r}")
    pixi_line = members["pixi-needed"].decode("utf-8", errors="replace").strip().split()
    if len(pixi_line) != 2 or not HEX64_RE.fullmatch(pixi_line[1]):
        raise ReleaseError(f"Invalid pixi-needed inside archive: {members['pixi-needed']!r}")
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


def build_archive_twice(repo: Path, commit: str) -> BuiltArchive:
    """Build the release archive twice in two fresh checkout folders and compare bytes."""
    build_env = os.environ.copy()
    build_env.pop("CARGO_TARGET_DIR", None)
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
                ["sh", "packaging/archive.sh", str(out_dir)],
                cwd=src_dir,
                env=build_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()
                raise ReleaseError(f"archive.sh build {idx} failed (exit {proc.returncode}): {detail}")
            arc_path = out_dir / ARCHIVE_NAME
            sum_path = out_dir / CHECKSUM_NAME
            if not arc_path.is_file() or not sum_path.is_file():
                raise ReleaseError(
                    f"archive.sh build {idx} did not produce {ARCHIVE_NAME} and {CHECKSUM_NAME}."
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
    return inspect_archive(arc1, sum1, commit)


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
    auto: AutoResults,
    person: PersonResults,
) -> list[str]:
    """Validate all requirements against built archive checksums.

    Returns the list of person requirements marked "not tested", or raises ReleaseError
    listing every problem found.
    """
    problems: list[str] = []
    req_by_text = {r.text: r for r in requirements}

    # Checksums of the automated test run.
    if auto.sandyard_sha256 != built.sandyard_sha256:
        problems.append(
            "automated results checksum mismatch for sandyard: "
            f"results have {auto.sandyard_sha256}, built archive has {built.sandyard_sha256}"
        )
    if auto.sandyard_wall_sha256 != built.sandyard_wall_sha256:
        problems.append(
            "automated results checksum mismatch for sandyard-wall: "
            f"results have {auto.sandyard_wall_sha256}, built archive has {built.sandyard_wall_sha256}"
        )

    # Unknown requirements in either file.
    for req in auto.rows:
        if req not in req_by_text:
            problems.append(f"unknown requirement in automated results: {req}")
    for req in person.rows:
        if req not in req_by_text:
            problems.append(f"unknown requirement in person results: {req}")
        elif not req_by_text[req].needs_person:
            problems.append(f"automated requirement placed in person results: {req}")

    not_tested: list[str] = []

    for req in requirements:
        if not req.needs_person:
            entry = auto.rows.get(req.text)
            if entry is None:
                problems.append(f"missing automated result: {req.text}")
                continue
            res = entry.get("result")
            if res == "skipped":
                problems.append(f"skipped automated requirement: {req.text}")
            elif res != "passed":
                detail = entry.get("detail")
                suffix = f" ({detail})" if isinstance(detail, str) and detail else ""
                problems.append(f"failed automated requirement ({res}{suffix}): {req.text}")
            tests = entry.get("tests")
            if not isinstance(tests, list) or not all(isinstance(t, str) and t.strip() for t in tests):
                problems.append(f"automated result missing test names: {req.text}")
            else:
                missing_tests = [t for t in req.tests if t not in tests]
                if missing_tests:
                    problems.append(
                        f"automated result omitted test(s) {', '.join(missing_tests)}: {req.text}"
                    )
        else:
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


def render_page(
    *,
    rehearsal: bool,
    build_os: OsInfo,
    built: BuiltArchive,
    requirements: list[Requirement],
    auto: AutoResults,
    person: PersonResults,
    not_tested: list[str],
    install_sha256: str | None = None,
) -> str:
    passed_count = len(requirements) - len(not_tested)
    person_machines: list[str] = []
    for req in requirements:
        if req.needs_person:
            row = person.rows[req.text]
            if row.result == "passed" and row.machine and row.machine not in person_machines:
                person_machines.append(row.machine)

    lines: list[str] = []
    if rehearsal:
        lines.append("# Sandyard 0.2 (rehearsal)")
        lines.append("")
        lines.append(
            "> **Rehearsal only.** This page was produced in rehearsal mode and is not a published release."
        )
    else:
        lines.append("# Sandyard 0.2")

    lines.extend(
        [
            "",
            "Sandyard 0.2 is a Linux launcher that runs an autonomous coding agent inside an isolated "
            "workspace (a yard) with its own copy of your Git project. "
            "The agent cannot see your home folder or other projects, can reach only the HTTPS servers "
            "on a list you control, and runs under memory, process, CPU, disk-reserve, and time limits "
            "without a virtual machine or a second user account. "
            "Built-in presets cover Claude Code, Codex, Grok Build, and OMP, and you review and land the agent's commits "
            "onto your branch yourself with `sandyard diff` and `sandyard land`.",
            "",
            "## Systems",
            "",
            "- **Supported systems:** 64-bit PC Linux (`x86_64`) on Arch, Omarchy, and Ubuntu 24.04 "
            "(with `bubblewrap`, Git 2.43 or newer, `systemd --user`, pinned `nono` "
            f"{built.nono_version}, and pinned `pixi` {built.pixi_version}).",
            f"- **Archive built on:** {build_os.pretty} (kernel `{build_os.kernel}`, `{build_os.arch}`), "
            f"reproduced byte-for-byte in two fresh checkouts of commit `{built.commit[:12]}`.",
            f"- **Automated checks run on:** {auto.system} (kernel `{auto.kernel}`) at `{auto.time}`.",
        ]
    )
    if person_machines:
        lines.append(f"- **Person checks run on:** {', '.join(person_machines)}.")

    lines.extend(["", "## Verification results", ""])
    if not_tested:
        lines.append(
            f"{passed_count} of {len(requirements)} requirements passed; "
            f"{len(not_tested)} person check(s) are not tested yet."
        )
    else:
        lines.append(f"All {len(requirements)} requirements passed.")

    if sign_in_renewal_not_tested(person):
        lines.append("")
        lines.append("**Sign-in:** renewal of the sign-in: not tested.")
    elif person.sign_in_renewal == "tested":
        lines.append("")
        lines.append("**Sign-in:** renewal of the sign-in: tested.")

    lines.extend(
        [
            "",
            "| Requirement | Result | How it was shown |",
            "| --- | --- | --- |",
        ]
    )

    for req in requirements:
        if not req.needs_person:
            tests = auto.rows[req.text]["tests"]
            assert isinstance(tests, list)
            # The mark tells run.py how to start the test. The test ran.
            shown = ", ".join(f"`{t.removesuffix('[ignored]')}`" for t in tests)
            lines.append(f"| {md_cell(req.text)} | passed | {md_cell(shown)} |")
        else:
            row = person.rows[req.text]
            if row.result == "passed":
                shown = f"Person check ({row.date}, {row.machine}): {row.seen}"
            else:
                shown = f"Not tested: {row.seen}"
            lines.append(f"| {md_cell(req.text)} | {md_cell(row.result)} | {md_cell(shown)} |")

    checksum_rows = [
        f"| `{ARCHIVE_NAME}` | `{built.archive_sha256}` |",
        f"| `sandyard` | `{built.sandyard_sha256}` |",
        f"| `sandyard-wall` | `{built.sandyard_wall_sha256}` |",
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
            "| File | SHA-256 |",
            "| --- | --- |",
            *checksum_rows,
            "",
            f"Required `nono` binary (`v{built.nono_version}`, downloaded and verified by `install.sh`): "
            f"`{built.nono_sha256}`.",
            "",
            f"Required `pixi` binary (`v{built.pixi_version}`, downloaded and verified by `install.sh`): "
            f"`{built.pixi_sha256}`.",
            "",
            "## Known limits",
            "",
            "Every limit is described in full in [Limits of a yard](limits.md):",
            "",
        ]
    )
    for title, href, summary in KNOWN_LIMITS:
        lines.append(f"- [{title}]({href}) — {summary}")

    lines.append("")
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


def write_release_dir(
    out_dir: Path,
    repo: Path,
    built: BuiltArchive,
    page_text: str,
    install_sha256: str,
) -> None:
    install_src = repo / "packaging" / INSTALL_SCRIPT_NAME
    if not install_src.is_file():
        raise ReleaseError(f"install.sh not found: {install_src}")

    out_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".release-stage-", dir=out_dir.parent))
    try:
        (stage / ARCHIVE_NAME).write_bytes(built.archive_bytes)
        (stage / CHECKSUM_NAME).write_bytes(built.checksum_bytes)
        shutil.copy2(install_src, stage / INSTALL_SCRIPT_NAME)
        (stage / INSTALL_CHECKSUM_NAME).write_text(
            f"{install_sha256}  {INSTALL_SCRIPT_NAME}\n",
            encoding="utf-8",
        )
        (stage / PAGE_NAME).write_text(page_text, encoding="utf-8")

        out_dir.mkdir(parents=True, exist_ok=True)
        for name in (
            ARCHIVE_NAME,
            CHECKSUM_NAME,
            INSTALL_SCRIPT_NAME,
            INSTALL_CHECKSUM_NAME,
            PAGE_NAME,
        ):
            os.replace(stage / name, out_dir / name)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def run_release(
    *,
    repo: Path,
    table_path: Path,
    auto_path: Path,
    person_path: Path,
    out_dir: Path,
    rehearsal: bool,
    forbidden: tuple[str, ...] = (),
    os_release: Path = Path("/etc/os-release"),
) -> int:
    build_os = detect_os(os_release)
    if not build_os.is_ubuntu_24_04 and not rehearsal:
        raise ReleaseError(
            f"Refusing to build a release archive on {build_os.pretty} "
            f"(ID={build_os.os_id!r}, VERSION_ID={build_os.version_id!r}): "
            "build a release on Ubuntu 24.04, or pass --rehearsal for a rehearsal."
        )

    commit = require_clean_checkout(repo)
    requirements = load_requirements(table_path)
    auto = parse_auto_results(auto_path)
    person = parse_person_results(person_path)
    install_src = repo / "packaging" / INSTALL_SCRIPT_NAME
    if not install_src.is_file():
        raise ReleaseError(f"install.sh not found: {install_src}")
    install_sha256 = sha256_bytes(install_src.read_bytes())

    built = build_archive_twice(repo, commit)
    not_tested = validate_results(requirements, built, auto, person)
    page_text = render_page(
        rehearsal=rehearsal,
        build_os=build_os,
        built=built,
        requirements=requirements,
        auto=auto,
        person=person,
        not_tested=not_tested,
        install_sha256=install_sha256,
    )
    privacy_problems = check_no_private_words(page_text, forbidden=forbidden)
    if privacy_problems:
        raise ReleaseError(privacy_problems)

    write_release_dir(out_dir, repo, built, page_text, install_sha256)
    print(f"Wrote {out_dir / ARCHIVE_NAME}")
    print(f"Wrote {out_dir / CHECKSUM_NAME}")
    print(f"Wrote {out_dir / INSTALL_SCRIPT_NAME}")
    print(f"Wrote {out_dir / INSTALL_CHECKSUM_NAME}")
    print(f"Wrote {out_dir / PAGE_NAME}")
    if not_tested:
        print(
            f"Incomplete: {len(not_tested)} person requirement(s) marked 'not tested'.",
            file=sys.stderr,
        )
        return EXIT_INCOMPLETE
    return EXIT_OK


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="packaging/release.py",
        description="Build the Sandyard 0.2 release archive twice, verify all results, and write target/release/.",
        epilog=(
            "Exit codes: 0 = everything is shown; 3 = written with one or more 'not tested' person rows; "
            "1 = refused or validation failed (nothing written)."
        ),
    )
    ap.add_argument(
        "--auto",
        type=Path,
        default=None,
        help="JSON results written by tests/release/run.py (default: <repo>/target/release-results.json).",
    )
    ap.add_argument(
        "--person",
        type=Path,
        required=True,
        help="TOML file with results for requirements that need a person.",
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
        help="Output folder (default: <repo>/target/release).",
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
    auto_path = (args.auto or repo / "target" / "release-results.json").resolve()
    person_path = args.person.resolve()
    out_dir = (args.out or repo / "target" / "release").resolve()

    try:
        return run_release(
            repo=repo,
            table_path=table_path,
            auto_path=auto_path,
            person_path=person_path,
            out_dir=out_dir,
            rehearsal=args.rehearsal,
            forbidden=tuple(word for word in args.forbid if word),
        )
    except ReleaseError as exc:
        print("release.py refused:", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
