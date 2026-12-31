#!/usr/bin/env python3
"""Build one CI system entry for `packaging/release.py --fast --gate FILE` from CI logs.

Reads either:
  1. A whole-job log of `.github/workflows/ci.yml` (`=== step N: success, exit code 0, ...: <name>`), or
  2. One or more logs of the split parts run by `tests/ci/parts.py` / `.github/workflows/parts.yml`
     (`ok, exit code 0, ...: <name>`, with or without the GitHub Actions `<job>\\t<step>\\t<ts> ` prefix).
     Each part says its name in its log (`Part <name> of ci.yml begins.`), because several parts have the same
     step names. A log without it, and a second log of the same part, are refused.

Outputs a single JSON object suitable for `ci["ubuntu-24.04"]` or `ci["ubuntu-26.04"]` in `--gate FILE`:
  {
    "system": "ubuntu-24.04",
    "commit": "<40-hex>",
    "result": "passed",
    "passed": 61,
    "failed": 0,
    "output_sha256": "<64-hex>",
    "steps": ["Checkout repository", ...]
  }
From the logs of parts it has one more key, with the steps of each part: "parts": {"checks": [...], ...}
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import hashlib
import json
from pathlib import Path
import re
import sys

SYSTEMS: tuple[str, ...] = ("ubuntu-24.04", "ubuntu-26.04")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")

# Optional prefix printed by `gh run view --log`: <job>\t<step>\t<ISO-8601-UTC> <line>
GH_PREFIX_RE = re.compile(
    r"^([^\t]+)\t([^\t]+)\t\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z (.*)$"
)
GH_JOB_SYSTEM_RE = re.compile(r"\((ubuntu-[0-9.]+)\)$")
GH_JOB_PART_RE = re.compile(r"^Part (\S+) \(")

# Whole-job runner markers (`=== step N: ...` and `=== the job passed|failed`).
CI_STEP_OUTCOME_RE = re.compile(
    r"^=== step \d+: (success|failure|skipped), exit code (-?\d+), [^:]+: (.+)$"
)
CI_STEP_NOT_RUN_RE = re.compile(r"^=== step \d+: not run, [^:]+: (.+)$")
CI_JOB_RESULT_RE = re.compile(r"^=== the job (passed|failed)\s*$")
CI_RUNNER_ABORT_RE = re.compile(r"^=== .* cannot do this:")

# Split-part runner markers (`tests/ci/parts.py`).
PART_BEGINS_RE = re.compile(r"^Part (\S+) of ci\.yml begins\.$")
PART_STEP_RE = re.compile(r"^(ok|red), exit code (-?\d+), [^:]+: (.+)$")
PART_RED_ANNOTATION_RE = re.compile(r"^::error title=Red step::(.+)$")
GH_PROCESS_ERROR_RE = re.compile(r"^##\[error\]Process completed with exit code (\d+)\b")


class GateCiError(Exception):
    pass


def parse_ci_logs(paths: Sequence[Path], *, system: str, commit: str) -> dict[str, object]:
    if system not in SYSTEMS:
        raise GateCiError(f"unsupported system {system!r}; expected one of: {', '.join(SYSTEMS)}")
    if not COMMIT_RE.fullmatch(commit):
        raise GateCiError(f"commit must be a 40-char lowercase hex hash, got {commit!r}")
    if not paths:
        raise GateCiError("at least one log file is required")

    seen_files: set[Path] = set()
    hasher = hashlib.sha256()
    passed_steps: list[str] = []
    failed_steps: list[str] = []
    parts: dict[str, list[str]] = {}
    saw_whole_any = False
    saw_parts_any = False
    extra_failure = False

    for raw_path in paths:
        resolved = raw_path.resolve()
        if resolved in seen_files:
            raise GateCiError(f"duplicate log file: {raw_path}")
        seen_files.add(resolved)
        if not raw_path.is_file():
            raise GateCiError(f"log file not found: {raw_path}")
        data = raw_path.read_bytes()
        hasher.update(data)

        file_saw_whole = False
        file_saw_parts = False
        file_job_passed = False
        file_job_failed = False
        # The part that is speaking, for each job of a combined log of GitHub. A raw log has only the job "".
        part_of_job: dict[str, str] = {}

        for raw_line in data.decode("utf-8", errors="replace").splitlines():
            line = raw_line.rstrip("\r")
            text = line
            job_name = ""
            m_gh = GH_PREFIX_RE.match(line)
            if m_gh:
                job_name, gh_step, payload = m_gh.group(1), m_gh.group(2), m_gh.group(3)
                m_sys = GH_JOB_SYSTEM_RE.search(job_name.strip())
                if m_sys and m_sys.group(1) != system:
                    raise GateCiError(
                        f"{raw_path}: log belongs to system {m_sys.group(1)!r}, not {system!r} (job {job_name!r})"
                    )
                if gh_step.strip() == "Every part has passed" and "All parts together:" in payload:
                    if "All parts together: success." not in payload:
                        extra_failure = True
                text = payload

            if m_ci := CI_STEP_OUTCOME_RE.match(text):
                file_saw_whole = True
                outcome, code_s, name = m_ci.group(1), m_ci.group(2), m_ci.group(3).strip()
                if outcome == "success" and int(code_s) == 0:
                    passed_steps.append(name)
                elif outcome != "skipped":
                    failed_steps.append(name)
                continue

            if m_not_run := CI_STEP_NOT_RUN_RE.match(text):
                file_saw_whole = True
                failed_steps.append(m_not_run.group(1).strip())
                continue

            if m_job := CI_JOB_RESULT_RE.match(text):
                file_saw_whole = True
                if m_job.group(1) == "passed":
                    file_job_passed = True
                else:
                    file_job_failed = True
                continue

            if CI_RUNNER_ABORT_RE.match(text):
                file_saw_whole = True
                file_job_failed = True
                continue

            if m_begins := PART_BEGINS_RE.match(text):
                file_saw_parts = True
                part = m_begins.group(1)
                m_job_part = GH_JOB_PART_RE.match(job_name)
                if job_name and (m_job_part is None or m_job_part.group(1) != part):
                    raise GateCiError(f"{raw_path}: the job {job_name!r} ran the part {part!r}")
                if part in parts:
                    raise GateCiError(f"{raw_path}: part {part} is there twice; each part counts once")
                parts[part] = []
                part_of_job[job_name] = part
                continue

            if m_part := PART_STEP_RE.match(text):
                file_saw_parts = True
                status, code_s, name = m_part.group(1), m_part.group(2), m_part.group(3).strip()
                if job_name not in part_of_job:
                    raise GateCiError(f"{raw_path}: the log does not say which part ran the step {name!r}")
                if status == "ok" and int(code_s) == 0:
                    passed_steps.append(name)
                    parts[part_of_job[job_name]].append(name)
                else:
                    failed_steps.append(name)
                continue

            if PART_RED_ANNOTATION_RE.match(text):
                file_saw_parts = True
                extra_failure = True
                continue

            if m_err := GH_PROCESS_ERROR_RE.match(text):
                if int(m_err.group(1)) != 0:
                    extra_failure = True
                continue

        if not file_saw_whole and not file_saw_parts:
            raise GateCiError(f"{raw_path}: no recognized CI or parts step lines found")
        if file_saw_whole and file_saw_parts:
            raise GateCiError(f"{raw_path}: mixes whole-CI log markers and parts log markers")
        if file_saw_whole:
            saw_whole_any = True
            if file_job_failed or not file_job_passed:
                extra_failure = True
        if file_saw_parts:
            saw_parts_any = True

    if saw_whole_any and saw_parts_any:
        raise GateCiError("cannot mix whole-CI logs and parts logs in one CI entry")

    failed_count = len(failed_steps)
    if extra_failure and failed_count == 0:
        failed_count = 1
    result = "passed" if failed_count == 0 and len(passed_steps) > 0 else "failed"

    entry: dict[str, object] = {
        "system": system,
        "commit": commit,
        "result": result,
        "passed": len(passed_steps),
        "failed": failed_count,
        "output_sha256": hasher.hexdigest(),
        "steps": passed_steps,
    }
    if saw_parts_any:
        entry["parts"] = parts
    return entry


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="packaging/gate_ci.py",
        description="Write a --gate CI system JSON entry from whole-CI or parts run logs.",
    )
    ap.add_argument(
        "--system",
        required=True,
        choices=SYSTEMS,
        help="Ubuntu release for this CI entry.",
    )
    ap.add_argument(
        "--commit",
        required=True,
        help="Full 40-character lowercase hex commit hash tested by the log(s).",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Write JSON to this file instead of stdout.",
    )
    ap.add_argument(
        "logs",
        nargs="+",
        type=Path,
        help="One whole-CI log file or the log file(s) of the six parts.",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        entry = parse_ci_logs(args.logs, system=args.system, commit=args.commit)
    except (GateCiError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    rendered = json.dumps(entry, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
