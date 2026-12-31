#!/usr/bin/env python3
"""Judge the five official-image first-try JSON results for a Sandyard release archive.

  python3 packaging/first_try_judge.py \
    --commit SHA \
    (--archive PATH | --archive-sha256 SHA) \
    (--install-script PATH | --install-sha256 SHA) \
    --previous-version VER \
    --previous-sha256 SHA \
    [--source-digest SHA] [--max-age-days 3] [--json] PATH [PATH ...]

Each PATH is either a per-system JSON result written by packaging/first_try.py or a directory
containing exactly the five per-system JSON files (no extra files or subdirectories).

Exit codes:
  0  GREEN: all five systems are present, fresh, every step passed with proof, and commit,
     archive, install.sh, and previous release all match.
  1  RED: any system is missing or duplicated, any extra file exists in the result directory,
     any result is stale or has inverted timestamps, any step failed or was skipped, an output
     is empty, a command could not run, offline tools were used, or any digest disagrees.
  2  Invalid command-line arguments.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tarfile

FORMAT_VERSION = 1
SCRIPT_PATH = "packaging/first_try.py"
JUDGE_PATH = "packaging/first_try_judge.py"
TOOL_FILES = (SCRIPT_PATH, JUDGE_PATH)
ARCHIVE_NAME = "sandyard-x86_64-linux.tar.gz"


def tool_digest_of(files: dict[str, bytes]) -> str:
    """SHA-256 of the first-try tool files, in a fixed order, with each name."""
    hasher = hashlib.sha256()
    for name in TOOL_FILES:
        hasher.update(name.encode("ascii") + b"\0")
        hasher.update(files[name])
        hasher.update(b"\0")
    return hasher.hexdigest()
TRIAL_BUILD_MARKER = b"SANDYARD_PRIVATE_TRIAL_BUILD_DO_NOT_RELEASE"
DEFAULT_MAX_AGE_DAYS = 3
MAX_FUTURE_SKEW_SECONDS = 300

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
UTC_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
KERNEL_RE = re.compile(r"^\d+\.\d+\.\S+$")
SKIPPED_RE = re.compile(r"\bSKIPPED\b")
# Matches both 0.7+ `sandyard X.Y.Z (source 0123456789ab)` and 0.6 `sandyard X.Y.Z (0123456789ab)`.
INSTALLED_VERSION_RE = re.compile(
    r"^sandyard ([0-9]+\.[0-9]+\.[0-9]+(?:-dev)?) \((?:(source )?([0-9a-f]{12}))\)$"
)

COMMON_STEPS = (
    "system_packages",
    "install",
    "setup_and_check",
    "first_yard",
    "diff_and_land",
    "update_and_back",
    "remove",
)
DESKTOP_STEPS = ("desktop_packages", *COMMON_STEPS)


@dataclass(frozen=True)
class SystemSpec:
    name: str
    os_id: str
    os_version_id: str | None
    official_host: str
    expected_image_name: str
    expected_image_url: str
    expected_packages: tuple[str, ...]
    image_origin: str
    steps: tuple[str, ...]
    needs_setup: bool
    is_desktop: bool = False
    needs_omarchy_note: bool = False


SYSTEM_SPECS: dict[str, SystemSpec] = {
    "ubuntu-24.04": SystemSpec(
        name="ubuntu-24.04",
        os_id="ubuntu",
        os_version_id="24.04",
        official_host="cloud-images.ubuntu.com",
        expected_image_name="noble-server-cloudimg-amd64.img",
        expected_image_url="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
        expected_packages=("bubblewrap", "git", "curl", "ca-certificates", "apparmor"),
        image_origin="official-cloud-image",
        steps=COMMON_STEPS,
        needs_setup=True,
    ),
    "ubuntu-26.04": SystemSpec(
        name="ubuntu-26.04",
        os_id="ubuntu",
        os_version_id="26.04",
        official_host="cloud-images.ubuntu.com",
        expected_image_name="resolute-server-cloudimg-amd64.img",
        expected_image_url="https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img",
        expected_packages=("bubblewrap", "git", "curl", "ca-certificates", "apparmor"),
        image_origin="official-cloud-image",
        steps=COMMON_STEPS,
        needs_setup=True,
    ),
    "debian-13": SystemSpec(
        name="debian-13",
        os_id="debian",
        os_version_id="13",
        official_host="cloud.debian.org",
        expected_image_name="debian-13-generic-amd64.qcow2",
        expected_image_url="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        expected_packages=("bubblewrap", "git", "curl", "ca-certificates", "dbus-user-session"),
        image_origin="official-cloud-image",
        steps=COMMON_STEPS,
        needs_setup=False,
    ),
    "debian-13-desktop": SystemSpec(
        name="debian-13-desktop",
        os_id="debian",
        os_version_id="13",
        official_host="cloud.debian.org",
        expected_image_name="debian-13-generic-amd64.qcow2",
        expected_image_url="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        expected_packages=("bubblewrap", "git", "curl", "ca-certificates", "dbus-user-session"),
        image_origin="official-debian-13-generic-plus-task-gnome-desktop",
        steps=DESKTOP_STEPS,
        needs_setup=False,
        is_desktop=True,
    ),
    "arch": SystemSpec(
        name="arch",
        os_id="arch",
        os_version_id=None,
        official_host="geo.mirror.pkgbuild.com",
        expected_image_name="Arch-Linux-x86_64-cloudimg.qcow2",
        expected_image_url="https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2",
        expected_packages=("bubblewrap", "git", "curl", "ca-certificates"),
        image_origin="official-cloud-image",
        steps=COMMON_STEPS,
        needs_setup=False,
        needs_omarchy_note=True,
    ),
}

REQUIRED_SYSTEMS: tuple[str, ...] = tuple(SYSTEM_SPECS.keys())


def is_non_negative_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_utc_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not UTC_TIME_RE.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def inspect_archive_bytes(archive_path: Path) -> dict[str, str]:
    """Read archive, sandyard, and sandyard-wall SHA-256 without executing anything."""
    raw = archive_path.read_bytes()
    archive_sha = hashlib.sha256(raw).hexdigest()
    result = {"archive_sha256": archive_sha}
    with tarfile.open(archive_path, "r:gz") as tar:
        names = set(tar.getnames())
        for binary in ("sandyard", "sandyard-wall"):
            if binary not in names:
                raise ValueError(f"archive {archive_path} is missing {binary}")
            member = tar.getmember(binary)
            if not member.isfile():
                raise ValueError(f"archive member {binary} is not a regular file")
            extracted = tar.extractfile(member)
            if extracted is None:
                raise ValueError(f"could not read {binary} from archive")
            data = extracted.read()
            if data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00":
                raise ValueError(f"archive member {binary} is not an x86_64 ELF binary")
            if TRIAL_BUILD_MARKER in data:
                raise ValueError(f"archive member {binary} carries the trial build marker")
            result[binary.replace("-", "_") + "_sha256"] = hashlib.sha256(data).hexdigest()
    return result


def validate_image(image: object, spec: SystemSpec, prefix: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(image, dict):
        return [f"{prefix}: image must be a JSON object"]

    if image.get("name") != spec.expected_image_name:
        errors.append(
            f"{prefix}: image.name must be {spec.expected_image_name!r}, got {image.get('name')!r}"
        )

    if image.get("url") != spec.expected_image_url:
        errors.append(
            f"{prefix}: image.url must be {spec.expected_image_url!r}, got {image.get('url')!r}"
        )

    algo = image.get("checksum_algorithm")
    checksum = image.get("checksum")
    if algo == "sha256":
        if not isinstance(checksum, str) or not HEX64_RE.fullmatch(checksum):
            errors.append(f"{prefix}: image.checksum must be a 64-hex sha256 digest")
    elif algo == "sha512":
        if not isinstance(checksum, str) or not HEX128_RE.fullmatch(checksum):
            errors.append(f"{prefix}: image.checksum must be a 128-hex sha512 digest")
    else:
        errors.append(f"{prefix}: unsupported image.checksum_algorithm {algo!r}")

    sha256 = image.get("sha256")
    if not isinstance(sha256, str) or not HEX64_RE.fullmatch(sha256):
        errors.append(f"{prefix}: image.sha256 must be a 64-hex digest")
    elif algo == "sha256" and isinstance(checksum, str) and sha256 != checksum:
        errors.append(f"{prefix}: image.sha256 does not match image.checksum")

    verification = image.get("verification")
    if not isinstance(verification, str) or not verification.strip():
        errors.append(f"{prefix}: image.verification is missing or empty")

    origin = image.get("origin")
    if origin != spec.image_origin:
        errors.append(f"{prefix}: image.origin must be {spec.image_origin!r}, got {origin!r}")

    note = image.get("note")
    if not isinstance(note, str) or not note.strip():
        errors.append(f"{prefix}: image.note is missing or empty")
    elif spec.is_desktop:
        low = note.lower()
        if "task-gnome-desktop" not in low or "generic" not in low:
            errors.append(
                f"{prefix}: image.note must state plainly that task-gnome-desktop was installed "
                "on top of the official Debian 13 generic image"
            )
    return errors


def validate_installed_version(
    record: dict,
    prefix: str,
    *,
    expected_source_digest: str | None = None,
    expected_version: str | None = None,
) -> list[str]:
    errors: list[str] = []
    installed_version = record.get("installed_version")
    if not isinstance(installed_version, str):
        return [f"{prefix}: installed_version must be a string, got {installed_version!r}"]
    match = INSTALLED_VERSION_RE.fullmatch(installed_version.strip())
    if not match:
        return [
            f"{prefix}: installed_version must match 'sandyard X.Y.Z (<12-hex>)' or "
            f"'sandyard X.Y.Z (source <12-hex>)', got {installed_version!r}"
        ]
    ver, source_tag, short_hex = match.groups()
    if expected_version is not None and ver != expected_version:
        errors.append(
            f"{prefix}: installed_version {ver!r} does not match expected version {expected_version!r}"
        )
    if source_tag:
        src = record.get("source_digest")
        if not isinstance(src, str) or not HEX40_RE.fullmatch(src):
            errors.append(
                f"{prefix}: installed_version names source {short_hex}, but source_digest is missing or invalid"
            )
        elif src[:12] != short_hex:
            errors.append(
                f"{prefix}: installed_version source {short_hex} does not match source_digest {src[:12]}"
            )
        if expected_source_digest and src != expected_source_digest:
            errors.append(
                f"{prefix}: source_digest {src!r} does not match expected {expected_source_digest!r}"
            )
    else:
        commit = record.get("commit")
        if isinstance(commit, str) and HEX40_RE.fullmatch(commit) and commit[:12] != short_hex:
            errors.append(
                f"{prefix}: installed_version commit {short_hex} does not match commit {commit[:12]}"
            )
        if expected_source_digest:
            errors.append(
                f"{prefix}: expected source-digest version ({expected_source_digest[:12]}), "
                f"got legacy version {installed_version!r}"
            )
    return errors


def validate_step_checks(step_name: str, checks: object, record: dict, spec: SystemSpec, prefix: str) -> list[str]:
    if not isinstance(checks, dict):
        return [f"{prefix}: checks must be a JSON object"]

    errors: list[str] = []

    def require_true(key: str) -> None:
        if checks.get(key) is not True:
            errors.append(f"{prefix}: checks.{key} must be true, got {checks.get(key)!r}")

    def require_empty_list(key: str) -> None:
        val = checks.get(key)
        if not isinstance(val, list) or len(val) != 0:
            errors.append(f"{prefix}: checks.{key} must be an empty list, got {val!r}")

    if step_name == "desktop_packages":
        require_true("display_active")
        require_true("graphical_target")
    elif step_name == "system_packages":
        pkgs = checks.get("packages_installed")
        if not isinstance(pkgs, list) or not pkgs or not all(isinstance(p, str) and "=" in p for p in pkgs):
            errors.append(
                f"{prefix}: checks.packages_installed must be a non-empty list of 'package=version' strings"
            )
        else:
            parsed: dict[str, str] = {}
            for item in pkgs:
                pkg_name, _, pkg_ver = item.partition("=")
                if pkg_name.strip() and pkg_ver.strip():
                    parsed[pkg_name.strip()] = pkg_ver.strip()
            missing_pkgs = [p for p in spec.expected_packages if p not in parsed]
            if missing_pkgs:
                errors.append(
                    f"{prefix}: checks.packages_installed is missing required package(s): {', '.join(missing_pkgs)}"
                )
    elif step_name == "install":
        require_true("install_script_sha256_verified")
        require_true("archive_sha256_verified")
        require_true("version_commit_verified")
        if checks.get("installed_sandyard_sha256") != record.get("sandyard_sha256"):
            errors.append(f"{prefix}: installed sandyard binary SHA-256 does not match archive")
        if checks.get("installed_wall_sha256") != record.get("sandyard_wall_sha256"):
            errors.append(f"{prefix}: installed sandyard-wall binary SHA-256 does not match archive")
    elif step_name == "setup_and_check":
        require_true("check_passed")
        if spec.needs_setup:
            require_true("setup_ran")
            require_true("userns_restricted")
        else:
            require_true("setup_skipped_cleanly")
    elif step_name == "first_yard":
        require_true("yard_created")
        require_true("host_repo_unchanged")
        require_true("terminal_attached")
    elif step_name == "diff_and_land":
        require_true("diff_showed_change")
        require_true("host_repo_updated")
        require_true("terminal_attached")
    elif step_name == "update_and_back":
        require_true("clean_before_old")
        require_true("old_version_ran")
        require_true("updated_to_new")
        require_true("kept_yard_opened")
        require_true("checkpoint_saved")
        require_true("undo_restored")
        require_true("downgrade_opened_kept_yard")
    elif step_name == "remove":
        require_true("binary_gone")
        require_true("lib_dir_gone")
        require_true("setup_files_gone")
        require_true("settings_kept_after_remove")
        require_true("logs_kept_after_remove")
        require_true("yards_kept_after_remove")
        require_true("systemctl_checked")
        require_true("pgrep_checked")
        require_true("remove_everything_clean")
        require_empty_list("unexpected_leftovers")
        require_empty_list("leftover_units")
        require_empty_list("leftover_processes")
    return errors


def validate_timestamps(
    started_raw: object,
    ended_raw: object,
    prefix: str,
    *,
    now: datetime,
    max_age_days: float | None = None,
) -> list[str]:
    errors: list[str] = []
    started = parse_utc_time(started_raw)
    ended = parse_utc_time(ended_raw)
    if started is None:
        errors.append(f"{prefix}: started must be UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ), got {started_raw!r}")
    if ended is None:
        errors.append(f"{prefix}: ended must be UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ), got {ended_raw!r}")
    if started is not None and ended is not None:
        if ended < started:
            errors.append(f"{prefix}: ended ({ended_raw}) is earlier than started ({started_raw})")
        if ended > now + timedelta(seconds=MAX_FUTURE_SKEW_SECONDS):
            errors.append(f"{prefix}: ended ({ended_raw}) is in the future")
        if max_age_days is not None and (now - ended) > timedelta(days=max_age_days):
            age_hours = (now - ended).total_seconds() / 3600.0
            errors.append(
                f"{prefix}: result is too old ({age_hours:.1f} h old, limit is {max_age_days:g} days)"
            )
    return errors


def validate_record(
    record: object,
    *,
    source_name: str = "<record>",
    expected_commit: str | None = None,
    expected_archive_sha256: str | None = None,
    expected_binaries: dict[str, str] | None = None,
    expected_install_sha256: str | None = None,
    expected_previous_version: str | None = None,
    expected_previous_sha256: str | None = None,
    expected_source_digest: str | None = None,
    expected_version: str | None = None,
    max_age_days: float | None = DEFAULT_MAX_AGE_DAYS,
    now: datetime | None = None,
) -> tuple[str | None, list[str]]:
    """Validate one per-system JSON object. Returns (system_name, errors)."""
    if not isinstance(record, dict):
        return None, [f"{source_name}: top-level JSON must be an object"]

    check_now = now or datetime.now(timezone.utc)
    errors: list[str] = []
    system = record.get("system")
    if not isinstance(system, str) or system not in SYSTEM_SPECS:
        return None, [f"{source_name}: unknown or missing system {system!r}"]
    spec = SYSTEM_SPECS[system]
    prefix = f"{system} ({source_name})"

    if record.get("format_version") != FORMAT_VERSION:
        errors.append(f"{prefix}: format_version must be {FORMAT_VERSION}, got {record.get('format_version')!r}")
    if record.get("script") != SCRIPT_PATH:
        errors.append(f"{prefix}: script must be {SCRIPT_PATH!r}, got {record.get('script')!r}")
    if record.get("arch") != "x86_64":
        errors.append(f"{prefix}: arch must be 'x86_64', got {record.get('arch')!r}")
    if record.get("os_id") != spec.os_id:
        errors.append(f"{prefix}: os_id must be {spec.os_id!r}, got {record.get('os_id')!r}")
    if spec.os_version_id is not None and record.get("os_version_id") != spec.os_version_id:
        errors.append(
            f"{prefix}: os_version_id must be {spec.os_version_id!r}, got {record.get('os_version_id')!r}"
        )

    kernel = record.get("kernel")
    if not isinstance(kernel, str) or not KERNEL_RE.fullmatch(kernel.strip()):
        errors.append(f"{prefix}: kernel is missing or malformed: {kernel!r}")

    commit = record.get("commit")
    if not isinstance(commit, str) or not HEX40_RE.fullmatch(commit):
        errors.append(f"{prefix}: commit must be a 40-char lowercase hex SHA, got {commit!r}")
    elif expected_commit and commit != expected_commit:
        errors.append(f"{prefix}: commit {commit} does not match expected {expected_commit}")

    first_try_commit = record.get("first_try_commit")
    if not isinstance(first_try_commit, str) or not HEX64_RE.fullmatch(first_try_commit):
        errors.append(
            f"{prefix}: first_try_commit must be the 64-char digest of the tool files, got {first_try_commit!r}"
        )

    if record.get("archive_name") != ARCHIVE_NAME:
        errors.append(f"{prefix}: archive_name must be {ARCHIVE_NAME!r}, got {record.get('archive_name')!r}")

    for field in (
        "archive_sha256",
        "sandyard_sha256",
        "sandyard_wall_sha256",
        "install_script_sha256",
        "previous_archive_sha256",
    ):
        val = record.get(field)
        if not isinstance(val, str) or not HEX64_RE.fullmatch(val):
            errors.append(f"{prefix}: {field} must be a 64-char lowercase hex SHA-256, got {val!r}")

    if (
        isinstance(record.get("archive_sha256"), str)
        and isinstance(record.get("previous_archive_sha256"), str)
        and record["archive_sha256"] == record["previous_archive_sha256"]
    ):
        errors.append(f"{prefix}: previous_archive_sha256 equals archive_sha256 (update was not from an earlier release)")

    if expected_archive_sha256 and record.get("archive_sha256") != expected_archive_sha256:
        errors.append(
            f"{prefix}: archive_sha256 {record.get('archive_sha256')!r} does not match expected {expected_archive_sha256!r}"
        )
    if expected_binaries:
        for field, digest in expected_binaries.items():
            if record.get(field) != digest:
                errors.append(f"{prefix}: {field} {record.get(field)!r} does not match archive {digest!r}")
    if expected_install_sha256 and record.get("install_script_sha256") != expected_install_sha256:
        errors.append(
            f"{prefix}: install_script_sha256 {record.get('install_script_sha256')!r} "
            f"does not match expected {expected_install_sha256!r}"
        )

    if record.get("offline_tools_used") is not False:
        errors.append(
            f"{prefix}: offline_tools_used must be false (live nono/pixi download required), "
            f"got {record.get('offline_tools_used')!r}"
        )

    errors.extend(
        validate_installed_version(
            record,
            prefix,
            expected_source_digest=expected_source_digest,
            expected_version=expected_version,
        )
    )

    previous_version = record.get("previous_version")
    if not isinstance(previous_version, str) or not SEMVER_RE.fullmatch(previous_version):
        errors.append(f"{prefix}: previous_version must be a release version X.Y.Z, got {previous_version!r}")
    elif expected_previous_version and previous_version != expected_previous_version:
        errors.append(
            f"{prefix}: previous_version {previous_version!r} does not match expected {expected_previous_version!r}"
        )

    if expected_previous_sha256 and record.get("previous_archive_sha256") != expected_previous_sha256:
        errors.append(
            f"{prefix}: previous_archive_sha256 {record.get('previous_archive_sha256')!r} "
            f"does not match expected {expected_previous_sha256!r}"
        )

    errors.extend(
        validate_timestamps(
            record.get("started"),
            record.get("ended"),
            prefix,
            now=check_now,
            max_age_days=max_age_days,
        )
    )

    if not is_non_negative_number(record.get("seconds")):
        errors.append(f"{prefix}: seconds must be a finite non-negative number, got {record.get('seconds')!r}")

    if record.get("result") != "passed":
        errors.append(f"{prefix}: top-level result must be 'passed', got {record.get('result')!r}")

    if spec.needs_omarchy_note:
        note = record.get("omarchy_note")
        if not isinstance(note, str) or "omarchy" not in note.lower() or "not tried" not in note.lower():
            errors.append(f"{prefix}: omarchy_note must state plainly that Omarchy itself was not tried")

    errors.extend(validate_image(record.get("image"), spec, prefix))

    steps = record.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append(f"{prefix}: steps must be a non-empty list")
        return system, errors

    seen_names: list[str] = []
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            errors.append(f"{prefix}: steps[{idx}] must be an object")
            continue
        name = step.get("name")
        step_prefix = f"{prefix} step {name!r}"
        if not isinstance(name, str) or not name:
            errors.append(f"{prefix}: steps[{idx}].name is missing or empty")
            continue
        seen_names.append(name)

        if step.get("result") != "passed":
            errors.append(f"{step_prefix}: result must be 'passed', got {step.get('result')!r}")
        if not is_exact_int(step.get("returncode")) or step.get("returncode") != 0:
            errors.append(f"{step_prefix}: returncode must be 0, got {step.get('returncode')!r}")
        errors.extend(
            validate_timestamps(
                step.get("started"),
                step.get("ended"),
                step_prefix,
                now=check_now,
                max_age_days=max_age_days,
            )
        )
        if not is_non_negative_number(step.get("seconds")):
            errors.append(f"{step_prefix}: seconds must be a finite non-negative number, got {step.get('seconds')!r}")
        output = step.get("output")
        if not isinstance(output, str) or not output.strip():
            errors.append(f"{step_prefix}: output is empty")
        elif SKIPPED_RE.search(output):
            errors.append(f"{step_prefix}: output contains SKIPPED")

        errors.extend(validate_step_checks(name, step.get("checks"), record, spec, step_prefix))

    if tuple(seen_names) != spec.steps:
        missing = [s for s in spec.steps if s not in seen_names]
        extra = [s for s in seen_names if s not in spec.steps]
        detail = []
        if missing:
            detail.append(f"missing {missing}")
        if extra:
            detail.append(f"unexpected {extra}")
        if not detail:
            detail.append(f"wrong order {seen_names} (expected {list(spec.steps)})")
        errors.append(f"{prefix}: step list mismatch: {', '.join(detail)}")

    return system, errors


def collect_paths(inputs: list[Path]) -> tuple[list[Path], list[str]]:
    expected_names = {f"{s}.json" for s in REQUIRED_SYSTEMS}
    files: list[Path] = []
    errors: list[str] = []
    for path in inputs:
        if path.is_dir():
            entries = sorted(path.iterdir(), key=lambda p: p.name)
            if not entries:
                errors.append(f"directory {path} contains no result files")
                continue
            for entry in entries:
                if entry.is_symlink() or not entry.is_file():
                    errors.append(f"directory {path} contains unexpected non-file entry: {entry.name}")
                elif entry.name not in expected_names:
                    errors.append(f"directory {path} contains unexpected extra file: {entry.name}")
                else:
                    files.append(entry)
        elif path.is_file():
            files.append(path)
        else:
            errors.append(f"result path does not exist: {path}")
    return files, errors


def judge_files(
    inputs: list[Path],
    *,
    expected_commit: str | None = None,
    expected_archive_sha256: str | None = None,
    archive_path: Path | None = None,
    expected_binaries: dict[str, str] | None = None,
    expected_install_sha256: str | None = None,
    install_script_path: Path | None = None,
    expected_previous_version: str | None = None,
    expected_previous_sha256: str | None = None,
    expected_source_digest: str | None = None,
    expected_version: str | None = None,
    max_age_days: float | None = DEFAULT_MAX_AGE_DAYS,
    now: datetime | None = None,
) -> tuple[bool, list[str], dict[str, dict]]:
    """Judge all provided JSON files (or directories of JSON files).

    Returns (green, errors, records_by_system).
    """
    errors: list[str] = []
    binaries = dict(expected_binaries) if expected_binaries else None
    if archive_path is not None:
        try:
            inspected = inspect_archive_bytes(archive_path)
        except (OSError, ValueError, tarfile.TarError) as exc:
            return False, [f"cannot inspect archive {archive_path}: {exc}"], {}
        if expected_archive_sha256 and inspected["archive_sha256"] != expected_archive_sha256:
            return False, [
                f"archive {archive_path} SHA-256 {inspected['archive_sha256']} "
                f"does not match --archive-sha256 {expected_archive_sha256}"
            ], {}
        expected_archive_sha256 = inspected["archive_sha256"]
        binaries = inspected

    if install_script_path is not None:
        try:
            install_digest = hashlib.sha256(install_script_path.read_bytes()).hexdigest()
        except OSError as exc:
            return False, [f"cannot read install script {install_script_path}: {exc}"], {}
        if expected_install_sha256 and install_digest != expected_install_sha256:
            return False, [
                f"install script {install_script_path} SHA-256 {install_digest} "
                f"does not match --install-sha256 {expected_install_sha256}"
            ], {}
        expected_install_sha256 = install_digest

    files, path_errors = collect_paths(inputs)
    errors.extend(path_errors)

    records: dict[str, dict] = {}
    check_now = now or datetime.now(timezone.utc)
    for file_path in files:
        try:
            raw = file_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"{file_path}: cannot parse JSON: {exc}")
            continue
        system, rec_errors = validate_record(
            data,
            source_name=file_path.name,
            expected_commit=expected_commit,
            expected_archive_sha256=expected_archive_sha256,
            expected_binaries=binaries,
            expected_install_sha256=expected_install_sha256,
            expected_previous_version=expected_previous_version,
            expected_previous_sha256=expected_previous_sha256,
            expected_source_digest=expected_source_digest,
            expected_version=expected_version,
            max_age_days=max_age_days,
            now=check_now,
        )
        errors.extend(rec_errors)
        if system is not None:
            if system in records:
                errors.append(f"duplicate result for system {system!r} ({file_path.name})")
            else:
                records[system] = data

    missing_systems = [s for s in REQUIRED_SYSTEMS if s not in records]
    if missing_systems:
        errors.append(f"missing required systems: {', '.join(missing_systems)}")

    if len(records) >= 2:
        for field in (
            "commit",
            "first_try_commit",
            "archive_sha256",
            "sandyard_sha256",
            "sandyard_wall_sha256",
            "install_script_sha256",
            "installed_version",
            "previous_version",
            "previous_archive_sha256",
        ):
            values = {sys_name: rec.get(field) for sys_name, rec in records.items()}
            if len(set(values.values())) > 1:
                summary = ", ".join(f"{s}={v!r}" for s, v in sorted(values.items()))
                errors.append(f"mismatch across systems for {field}: {summary}")

    return len(errors) == 0, errors, records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="packaging/first_try_judge.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--commit", required=True, help="Expected 40-char lowercase commit SHA.")
    archive_group = parser.add_mutually_exclusive_group(required=True)
    archive_group.add_argument("--archive", type=Path, help="Archive file whose bytes all results must match.")
    archive_group.add_argument("--archive-sha256", help="Expected 64-char lowercase archive SHA-256.")
    install_group = parser.add_mutually_exclusive_group(required=True)
    install_group.add_argument("--install-script", type=Path, help="install.sh whose SHA-256 all results must match.")
    install_group.add_argument("--install-sha256", help="Expected 64-char lowercase SHA-256 of install.sh.")
    parser.add_argument("--previous-version", required=True, help="Expected previous public release version (e.g. 0.5.0).")
    parser.add_argument("--previous-sha256", required=True, help="Expected 64-char lowercase SHA-256 of the previous release archive.")
    parser.add_argument("--source-digest", help="Optional expected 40-char lowercase source digest (for 0.7+ builds).")
    parser.add_argument("--version", help="Optional expected numeric release version (e.g. 0.7.0).")
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=DEFAULT_MAX_AGE_DAYS,
        help=f"Maximum allowed age of results in days (default: {DEFAULT_MAX_AGE_DAYS}).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print the verdict as JSON.")
    parser.add_argument("paths", nargs="+", type=Path, metavar="PATH", help="JSON files or a directory with the five JSON files.")
    args = parser.parse_args(argv)

    if not HEX40_RE.fullmatch(args.commit):
        parser.error("--commit must be a 40-character lowercase hexadecimal SHA")
    if args.archive_sha256 and not HEX64_RE.fullmatch(args.archive_sha256):
        parser.error("--archive-sha256 must be a 64-character lowercase hexadecimal SHA-256")
    if args.install_sha256 and not HEX64_RE.fullmatch(args.install_sha256):
        parser.error("--install-sha256 must be a 64-character lowercase hexadecimal SHA-256")
    if not SEMVER_RE.fullmatch(args.previous_version):
        parser.error("--previous-version must have the form X.Y.Z")
    if not HEX64_RE.fullmatch(args.previous_sha256):
        parser.error("--previous-sha256 must be a 64-character lowercase hexadecimal SHA-256")
    if args.source_digest and not HEX40_RE.fullmatch(args.source_digest):
        parser.error("--source-digest must be a 40-character lowercase hexadecimal SHA")
    if args.version and not SEMVER_RE.fullmatch(args.version):
        parser.error("--version must have the form X.Y.Z")
    if not math.isfinite(args.max_age_days) or args.max_age_days <= 0:
        parser.error("--max-age-days must be a positive finite number")

    green, errors, records = judge_files(
        args.paths,
        expected_commit=args.commit,
        expected_archive_sha256=args.archive_sha256,
        archive_path=args.archive,
        expected_install_sha256=args.install_sha256,
        install_script_path=args.install_script,
        expected_previous_version=args.previous_version,
        expected_previous_sha256=args.previous_sha256,
        expected_source_digest=args.source_digest,
        expected_version=args.version,
        max_age_days=args.max_age_days,
    )

    sample = next(iter(records.values())) if green and records else {}
    verdict = {
        "verdict": "green" if green else "red",
        "systems_checked": sorted(records.keys()),
        "required_systems": list(REQUIRED_SYSTEMS),
        "commit": sample.get("commit"),
        "first_try_commit": sample.get("first_try_commit"),
        "archive_sha256": sample.get("archive_sha256"),
        "install_script_sha256": sample.get("install_script_sha256"),
        "installed_version": sample.get("installed_version"),
        "previous_version": sample.get("previous_version"),
        "previous_archive_sha256": sample.get("previous_archive_sha256"),
        "omarchy_note": records.get("arch", {}).get("omarchy_note", "Omarchy itself was not tried."),
        "desktop_note": records.get("debian-13-desktop", {}).get("image", {}).get("note", ""),
        "seconds_by_system": {s: records[s].get("seconds") for s in REQUIRED_SYSTEMS if s in records},
        "errors": errors,
    }

    if args.as_json:
        print(json.dumps(verdict, indent=2))
    elif green:
        print(f"GREEN: all {len(REQUIRED_SYSTEMS)} official-image first tries passed.")
        print(f"  commit:           {verdict['commit']}")
        print(f"  installed:        {verdict['installed_version']}")
        print(f"  archive sha256:   {verdict['archive_sha256']}")
        print(f"  install.sh sha256:{verdict['install_script_sha256']}")
        print(f"  previous release: {verdict['previous_version']} ({verdict['previous_archive_sha256']})")
        for system in REQUIRED_SYSTEMS:
            rec = records[system]
            print(f"  {system:18} {rec['seconds']:6.1f} s  kernel {rec['kernel']}  image {rec['image']['name']}")
        print(f"  note: {verdict['omarchy_note']}")
        print(f"  note: {verdict['desktop_note']}")
    else:
        print("RED: official-image first-try gate failed.", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)

    return 0 if green else 1


if __name__ == "__main__":
    raise SystemExit(main())
