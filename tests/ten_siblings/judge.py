#!/usr/bin/env python3
"""Independent plain-Git judge for sibling-yard comparisons.

Never calls Sandyard's own `compare`. Compares Sandyard's `diff`, `diff --json`, `land`,
`result --json`, and `ls --waiting --json` answers against independent plain-Git truth.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any


class JudgmentError(AssertionError):
    """Raised when Sandyard's answer disagrees with plain-Git truth."""


@dataclass
class ExpectedOther:
    """Plain-Git expectation for one other yard of the same project."""

    yard: str
    # "known" = MUST come out known; "unknown" = MUST come out unknown; "either" = allowed either way.
    status: str  # "known" | "unknown" | "either"
    # Proven files this yard shares with the target (committed + uncommitted if known; landed always).
    proven_files: set[str] = field(default_factory=set)
    # Optional per-category breakdown when verified explicitly.
    proven_committed: set[str] | None = None
    proven_uncommitted: set[str] | None = None
    proven_landed: set[str] | None = None
    # Extra files allowed ONLY when Sandyard's stored base is older than plain-Git merge-base
    # (counted in `JudgeStats.older_base_overwarnings`, never silently hidden).
    older_base_allowed_files: set[str] = field(default_factory=set)
    # Optional expected `unknown` reason(s) in `diff --json` kebab-case (e.g. {"runs-now"}).
    expected_reasons: set[str] = field(default_factory=set)
    # Optional substring(s) expected in plain-text reason.
    expected_text_reasons: set[str] = field(default_factory=set)
    # Optional expected worktree path (absolute string) for this sibling yard's copy.
    expected_worktree: str | None = None


@dataclass
class ExpectedComparison:
    """Full plain-Git truth for one check of a target yard."""

    target_yard: str
    # Optional absolute worktree path of the target yard itself (used to verify `(worktree ...)` text).
    target_worktree: str | None = None
    # Files changed on the target's owner branch since the target yard's base commit.
    on_branch: set[str] = field(default_factory=set)
    # Expectations for every other yard in the SAME project (keyed by yard name).
    others: dict[str, ExpectedOther] = field(default_factory=dict)
    # Yards belonging to OTHER projects (must NEVER appear anywhere).
    other_project_yards: set[str] = field(default_factory=set)
    # Names (yard IDs and file paths) that must NEVER appear in `result --json`.
    forbidden_in_result: set[str] = field(default_factory=set)
    # What plain Git counts for the target's own row in `ls --waiting` (checked when given).
    commits: int | None = None
    branch_moved: bool | None = None

    @property
    def all_clear_allowed(self) -> bool:
        if self.on_branch:
            return False
        for other in self.others.values():
            if other.status == "unknown":
                return False
            if other.proven_files:
                return False
        return True

    @property
    def must_be_all_clear(self) -> bool:
        if self.on_branch:
            return False
        for other in self.others.values():
            if other.status != "known":
                return False
            if other.proven_files:
                return False
        return True

    def expected_numbers(self) -> tuple[int, int, int] | None:
        """Exact `(yards, files, not_known)` when no yard has status `'either'`."""
        if any(o.status == "either" for o in self.others.values()):
            return None
        proven_yards: set[str] = set()
        proven_files: set[str] = set()
        unknown_yards: set[str] = set()
        for other in self.others.values():
            if other.status == "unknown":
                unknown_yards.add(other.yard)
            if other.proven_files:
                proven_yards.add(other.yard)
                proven_files |= other.proven_files
        return (len(proven_yards), len(proven_files), len(unknown_yards))


@dataclass
class JudgeStats:
    checks: int = 0
    all_clears: int = 0
    known_expected: int = 0
    known_actual: int = 0
    unneeded_unknown: int = 0
    older_base_overwarnings: int = 0
    land_checks: int = 0
    diff_text_checks: int = 0
    waiting_checks: int = 0
    waiting_text_checks: int = 0
    result_checks: int = 0


def _fail(step: str, msg: str, truth: ExpectedComparison, got: Any) -> None:
    raise JudgmentError(
        f"[{step}] {msg}\n"
        f"  truth: target={truth.target_yard} on_branch={sorted(truth.on_branch)} "
        f"others={[(o.yard, o.status, sorted(o.proven_files), sorted(o.expected_reasons)) for o in truth.others.values()]}\n"
        f"  got:   {got}"
    )


def judge_diff_json(
    payload: dict[str, Any],
    truth: ExpectedComparison,
    step: str,
    stats: JudgeStats | None = None,
    *,
    strict_known: bool = True,
) -> None:
    """Validate `sandyard diff --json` output against independent plain-Git truth."""
    if stats is not None:
        stats.checks += 1
    oy = payload.get("other_yards")
    if oy is None:
        _fail(step, "diff --json omitted `other_yards` for a yard with own commits", truth, payload)

    no_other = oy.get("no_other")
    if no_other is True and not truth.all_clear_allowed:
        _fail(step, "FALSE ALL-CLEAR: `no_other: true` when overlap or unknown yard exists", truth, oy)
    if no_other is True and stats is not None:
        stats.all_clears += 1

    got_on_branch = set(oy.get("on_branch") or [])
    if truth.on_branch and not truth.on_branch.issubset(got_on_branch) and (oy.get("on_branch_more") or 0) == 0:
        _fail(step, f"missing on_branch files {sorted(truth.on_branch - got_on_branch)}", truth, oy)

    # Group `oy["others"]` copies by yard name.
    got_by_yard: dict[str, list[dict[str, Any]]] = {}
    for entry in oy.get("others") or []:
        got_by_yard.setdefault(entry["yard"], []).append(entry)

    # Other-project yards must NEVER leak into `others`.
    leaked = set(got_by_yard) & truth.other_project_yards
    if leaked:
        _fail(step, f"other-project yard leaked into diff --json: {sorted(leaked)}", truth, oy)

    for name, exp in truth.others.items():
        entries = got_by_yard.get(name, [])
        got_unknown_reasons = {e["unknown"] for e in entries if e.get("unknown") is not None}
        is_unknown = bool(got_unknown_reasons)

        if exp.status == "known":
            if stats is not None:
                stats.known_expected += 1
            if is_unknown:
                if stats is not None:
                    stats.unneeded_unknown += 1
                if strict_known:
                    _fail(
                        step,
                        f"yard `{name}` MUST be known, but diff --json marked it unknown: {sorted(got_unknown_reasons)}",
                        truth,
                        oy,
                    )
            else:
                if stats is not None:
                    stats.known_actual += 1
                got_comm: set[str] = set()
                got_uncom: set[str] = set()
                got_landed: set[str] = set()
                has_more = False
                for e in entries:
                    got_comm |= set(e.get("committed") or [])
                    got_uncom |= set(e.get("uncommitted") or [])
                    got_landed |= set(e.get("landed") or [])
                    if (
                        (e.get("committed_more") or 0)
                        + (e.get("uncommitted_more") or 0)
                        + (e.get("landed_more") or 0)
                    ) > 0:
                        has_more = True
                got_files = got_comm | got_uncom | got_landed
                if not has_more:
                    missing = exp.proven_files - got_files
                    extra = got_files - exp.proven_files
                    if missing:
                        _fail(
                            step,
                            f"yard `{name}` missing overlap files {sorted(missing)} (expected {sorted(exp.proven_files)}, got {sorted(got_files)})",
                            truth,
                            oy,
                        )
                    if extra:
                        if extra.issubset(exp.older_base_allowed_files):
                            if stats is not None:
                                stats.older_base_overwarnings += 1
                        else:
                            _fail(
                                step,
                                f"yard `{name}` unexpected extra overlap files {sorted(extra)} (expected {sorted(exp.proven_files)}, got {sorted(got_files)})",
                                truth,
                                oy,
                            )
                    if exp.proven_committed is not None and not exp.proven_committed.issubset(got_comm):
                        _fail(
                            step,
                            f"yard `{name}` committed files mismatch: expected {sorted(exp.proven_committed)}, got {sorted(got_comm)}",
                            truth,
                            oy,
                        )
                    if exp.proven_uncommitted is not None and got_uncom != exp.proven_uncommitted:
                        _fail(
                            step,
                            f"yard `{name}` uncommitted files mismatch: expected {sorted(exp.proven_uncommitted)}, got {sorted(got_uncom)}",
                            truth,
                            oy,
                        )
                    if exp.proven_landed is not None and got_landed != exp.proven_landed:
                        _fail(
                            step,
                            f"yard `{name}` landed files mismatch: expected {sorted(exp.proven_landed)}, got {sorted(got_landed)}",
                            truth,
                            oy,
                        )
                elif not got_files.issubset(exp.proven_files | exp.older_base_allowed_files):
                    _fail(
                        step,
                        f"yard `{name}` unexpected extra files in capped list: {sorted(got_files - exp.proven_files)}",
                        truth,
                        oy,
                    )
                if exp.expected_worktree is not None and exp.proven_files:
                    matching_wts = {
                        e.get("worktree")
                        for e in entries
                        if (
                            set(e.get("committed") or [])
                            | set(e.get("uncommitted") or [])
                            | set(e.get("landed") or [])
                        )
                        & exp.proven_files
                    }
                    if exp.expected_worktree not in matching_wts:
                        _fail(
                            step,
                            f"yard `{name}` wrong worktree in diff --json: expected {exp.expected_worktree!r}, got {sorted(w for w in matching_wts if w is not None)}",
                            truth,
                            oy,
                        )
        elif exp.status == "unknown":
            if not is_unknown:
                _fail(
                    step,
                    f"yard `{name}` MUST be unknown ({sorted(exp.expected_reasons)}), but diff --json treated it as known",
                    truth,
                    oy,
                )
            if exp.expected_reasons and not (got_unknown_reasons & exp.expected_reasons):
                _fail(
                    step,
                    f"yard `{name}` wrong unknown reason: expected one of {sorted(exp.expected_reasons)}, got {sorted(got_unknown_reasons)}",
                    truth,
                    oy,
                )
            if exp.expected_worktree is not None:
                got_wts = {e.get("worktree") for e in entries if e.get("unknown") is not None}
                if exp.expected_worktree not in got_wts:
                    _fail(
                        step,
                        f"unknown yard `{name}` wrong worktree in diff --json: expected {exp.expected_worktree!r}, got {sorted(w for w in got_wts if w is not None)}",
                        truth,
                        oy,
                    )
            if exp.proven_files:
                got_proven: set[str] = set()
                for e in entries:
                    if e.get("unknown") is None:
                        got_proven |= set(e.get("committed") or [])
                        got_proven |= set(e.get("uncommitted") or [])
                        got_proven |= set(e.get("landed") or [])
                    else:
                        got_proven |= set(e.get("landed") or [])
                if not exp.proven_files.issubset(got_proven):
                    _fail(
                        step,
                        f"yard `{name}` lost proven overlap files {sorted(exp.proven_files - got_proven)}",
                        truth,
                        oy,
                    )

    if truth.must_be_all_clear and no_other is not True and strict_known:
        _fail(step, "expected `no_other: true` when all other yards are known and disjoint", truth, oy)

    exp_nums = truth.expected_numbers()
    if exp_nums is not None and strict_known:
        got_nums = oy.get("numbers")
        has_overwarn = any(o.older_base_allowed_files for o in truth.others.values())
        expected_obj = {"yards": exp_nums[0], "files": exp_nums[1], "not_known": exp_nums[2]}
        if not has_overwarn:
            if got_nums != expected_obj:
                _fail(step, f"diff --json numbers mismatch: expected {expected_obj}, got {got_nums}", truth, oy)
        else:
            # Older-base over-warning may increase yards/files (never decrease below plain-Git truth, never change not_known).
            max_yards = len({o.yard for o in truth.others.values() if o.proven_files or o.older_base_allowed_files})
            max_files = len(set().union(*(o.proven_files | o.older_base_allowed_files for o in truth.others.values())) if truth.others else set())
            if (
                not isinstance(got_nums, dict)
                or got_nums.get("not_known") != exp_nums[2]
                or not (exp_nums[0] <= got_nums.get("yards", -1) <= max_yards)
                or not (exp_nums[1] <= got_nums.get("files", -1) <= max_files)
            ):
                _fail(step, f"diff --json numbers out of older-base bounds: plain={expected_obj}, max=({max_yards},{max_files}), got={got_nums}", truth, oy)


def _parse_text_sections(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """Parse Sandyard's plain-text comparison block into `(proven_blocks, unknown_blocks)` per yard.

    Recognizes both `diff` and `land` (`Before landing:`) formatting:
    - Under `Other yards also changed these files (not on your branch):`, `  Yard <name>:` blocks
      (plus any nested `    Not known:` lines under that yard).
    - Under `Other yards not known:`, single-yard lines (`  <name>: ...`), worktree-qualified lines
      (`  <name> (worktree ...): ...`), and grouped lines (`  <n1>, <n2>: ...`).
    """
    proven: dict[str, list[str]] = {}
    unknown: dict[str, list[str]] = {}
    section: str | None = None
    cur_yard: str | None = None
    in_nested_unknown = False

    for raw in text.splitlines():
        if raw.startswith("Other yards also changed these files"):
            section = "proven"
            cur_yard = None
            in_nested_unknown = False
            continue
        if raw.startswith("Other yards not known:"):
            section = "unknown"
            cur_yard = None
            in_nested_unknown = False
            continue
        if raw and not raw.startswith(" "):
            # New top-level section (e.g. `Changed on your branch`, `This yard ...`, `Diff:`).
            section = None
            cur_yard = None
            in_nested_unknown = False
            continue

        if section == "proven":
            if raw.startswith("  Yard ") and not raw.startswith("   "):
                rest = raw[len("  Yard "):]
                name = rest.split(" ", 1)[0].rstrip(":")
                cur_yard = name
                in_nested_unknown = False
                proven.setdefault(name, []).append(raw)
            elif cur_yard is not None:
                if raw.startswith("    Not known"):
                    in_nested_unknown = True
                    unknown.setdefault(cur_yard, []).append(raw)
                elif in_nested_unknown:
                    unknown.setdefault(cur_yard, []).append(raw)
                else:
                    proven.setdefault(cur_yard, []).append(raw)
        elif section == "unknown":
            if raw.startswith("  ") and not raw.startswith("   "):
                body = raw[2:]
                head = body.split(":", 1)[0]
                # Strip optional `(worktree ...)` suffix.
                head = head.split(" (worktree ", 1)[0]
                names = [n.strip() for n in head.split(",") if n.strip()]
                cur_yard = names[0] if len(names) == 1 else None
                for n in names:
                    unknown.setdefault(n, []).append(raw)
            elif cur_yard is not None:
                unknown.setdefault(cur_yard, []).append(raw)

    return (
        {k: "\n".join(v) for k, v in proven.items()},
        {k: "\n".join(v) for k, v in unknown.items()},
    )


def _parse_on_branch_block(text: str) -> str:
    """Extract the `Changed on your branch since this yard began` section from plain text."""
    lines: list[str] = []
    in_section = False
    for raw in text.splitlines():
        if raw.startswith("Changed on your branch since this yard began"):
            in_section = True
            lines.append(raw)
            continue
        if in_section:
            if raw and not raw.startswith(" "):
                break
            lines.append(raw)
    return "\n".join(lines)


def judge_text_comparison(
    text: str,
    truth: ExpectedComparison,
    step: str,
    *,
    is_land: bool = False,
    strict_known: bool = True,
    stats: JudgeStats | None = None,
) -> None:
    """Validate plain-text `diff` or `land` comparison output (per-yard attribution, worktrees, tags, on_branch)."""
    if stats is not None:
        if is_land:
            stats.land_checks += 1
        else:
            stats.diff_text_checks += 1
    all_clear_phrase = (
        "Before landing, no other yard changed these files."
        if is_land
        else "No other yard changed these files."
    )
    has_all_clear = all_clear_phrase in text
    if has_all_clear and not truth.all_clear_allowed:
        _fail(step, f"FALSE ALL-CLEAR in text (`{all_clear_phrase}`)", truth, text)
    if truth.must_be_all_clear and not has_all_clear and strict_known:
        has_overwarn = any(o.older_base_allowed_files for o in truth.others.values())
        if not has_overwarn:
            _fail(step, f"missing expected all-clear (`{all_clear_phrase}`)", truth, text)

    if truth.on_branch:
        on_branch_block = _parse_on_branch_block(text)
        if not on_branch_block:
            _fail(step, "missing `Changed on your branch since this yard began` section in text output", truth, text)
        for fname in truth.on_branch:
            if f'"{fname}"' not in on_branch_block:
                _fail(step, f"missing on_branch file `{fname}` in `Changed on your branch` section", truth, text)

    for foreign in truth.other_project_yards:
        if foreign in text:
            _fail(step, f"other-project yard `{foreign}` leaked into text output", truth, text)

    proven_blocks, unknown_blocks = _parse_text_sections(text)

    if strict_known:
        allowed_proven = {
            name
            for name, exp in truth.others.items()
            if exp.proven_files or exp.older_base_allowed_files
        }
        unexpected_proven = set(proven_blocks) - allowed_proven
        if unexpected_proven:
            _fail(step, f"unexpected proven yard(s) in text output: {sorted(unexpected_proven)}", truth, text)
        allowed_unknown = {name for name, exp in truth.others.items() if exp.status != "known"}
        unexpected_unknown = set(unknown_blocks) - allowed_unknown
        if unexpected_unknown:
            _fail(step, f"unexpected unknown yard(s) in text output: {sorted(unexpected_unknown)}", truth, text)

    for name, exp in truth.others.items():
        pblock = proven_blocks.get(name, "")
        ublock = unknown_blocks.get(name, "")
        if exp.proven_files:
            if not pblock:
                _fail(step, f"missing proven yard `{name}` block in text output", truth, text)
            for fname in exp.proven_files:
                if f'"{fname}"' not in pblock:
                    _fail(step, f"missing proven file `{fname}` under Yard {name} in text output", truth, text)
            if (
                exp.expected_worktree is not None
                and truth.target_worktree is not None
                and exp.expected_worktree != truth.target_worktree
            ):
                want_single = f'(worktree "{exp.expected_worktree}")'
                want_multi = f'Worktree "{exp.expected_worktree}":'
                if want_single not in pblock and want_multi not in pblock:
                    _fail(
                        step,
                        f"missing worktree `{exp.expected_worktree}` beside Yard {name} in text output",
                        truth,
                        text,
                    )
            if exp.proven_uncommitted:
                for fname in exp.proven_uncommitted:
                    if f'"{fname}" (uncommitted)' not in pblock and f'"{fname}" (committed, uncommitted' not in pblock:
                        _fail(step, f"missing (uncommitted) tag for `{fname}` under Yard {name}", truth, text)
            if exp.proven_landed:
                for fname in exp.proven_landed:
                    if f'"{fname}" (landed, missing from this branch)' not in pblock and "landed, missing from this branch" not in pblock:
                        _fail(
                            step,
                            f"missing (landed, missing from this branch) tag for `{fname}` under Yard {name}",
                            truth,
                            text,
                        )
        if exp.status == "unknown":
            if not ublock:
                _fail(step, f"missing unknown yard `{name}` under Other yards not known", truth, text)
            if exp.expected_text_reasons and not any(phrase in ublock for phrase in exp.expected_text_reasons):
                _fail(
                    step,
                    f"missing expected reason (any of {sorted(exp.expected_text_reasons)}) beside yard `{name}`",
                    truth,
                    text,
                )
            if (
                exp.expected_worktree is not None
                and truth.target_worktree is not None
                and exp.expected_worktree != truth.target_worktree
            ):
                if exp.expected_worktree not in ublock:
                    _fail(
                        step,
                        f"missing worktree `{exp.expected_worktree}` beside unknown yard `{name}` in text output",
                        truth,
                        text,
                    )


def judge_result_json(
    raw_text: str,
    truth: ExpectedComparison,
    step: str,
    *,
    strict_known: bool = True,
    stats: JudgeStats | None = None,
) -> None:
    """Validate `sandyard result --json`: exact counts and ZERO leaked yard or file names."""
    if stats is not None:
        stats.result_checks += 1
    for forbidden in truth.forbidden_in_result:
        if forbidden in raw_text:
            _fail(step, f"FORBIDDEN NAME `{forbidden}` leaked into result --json", truth, raw_text)
    payload = json.loads(raw_text)
    oy = payload.get("data", {}).get("other_yards")
    if oy is None:
        _fail(step, "result --json returned `other_yards: null` for a valid yard", truth, payload)
    exp_nums = truth.expected_numbers()
    if exp_nums is not None and strict_known:
        expected_obj = {"yards": exp_nums[0], "files": exp_nums[1], "not_known": exp_nums[2]}
        has_overwarn = any(o.older_base_allowed_files for o in truth.others.values())
        if not has_overwarn:
            if oy != expected_obj:
                _fail(step, f"result --json numbers mismatch: expected {expected_obj}, got {oy}", truth, oy)
        else:
            max_yards = len({o.yard for o in truth.others.values() if o.proven_files or o.older_base_allowed_files})
            max_files = len(set().union(*(o.proven_files | o.older_base_allowed_files for o in truth.others.values())) if truth.others else set())
            if (
                not isinstance(oy, dict)
                or oy.get("not_known") != exp_nums[2]
                or not (exp_nums[0] <= oy.get("yards", -1) <= max_yards)
                or not (exp_nums[1] <= oy.get("files", -1) <= max_files)
            ):
                _fail(step, f"result --json numbers out of older-base bounds: plain={expected_obj}, max=({max_yards},{max_files}), got={oy}", truth, oy)
    elif not truth.all_clear_allowed and oy == {"yards": 0, "files": 0, "not_known": 0}:
        _fail(step, "FALSE ALL-CLEAR in result --json: `{yards: 0, files: 0, not_known: 0}`", truth, oy)


def judge_waiting_json(
    payload: dict[str, Any],
    truth: ExpectedComparison,
    step: str,
    *,
    strict_known: bool = True,
    stats: JudgeStats | None = None,
) -> None:
    """Validate `sandyard ls --waiting --json` entry for `truth.target_yard`."""
    if stats is not None:
        stats.waiting_checks += 1
    entries = [
        e
        for group in ("with_commits", "uncommitted_only")
        for e in payload.get(group, [])
        if e.get("yard") == truth.target_yard
    ]
    if not entries:
        _fail(step, f"target yard `{truth.target_yard}` missing from ls --waiting", truth, payload)
    entry = entries[0]
    if entry.get("comparison_error") is not None:
        _fail(step, f"ls --waiting had comparison_error: {entry['comparison_error']}", truth, entry)
    if truth.commits is not None and entry.get("commits") != truth.commits:
        _fail(step, f"ls --waiting counted {entry.get('commits')} commits, plain Git {truth.commits}", truth, entry)
    if truth.branch_moved is not None:
        # The next step belongs to the count: `--resolve` only when the branch has commits the copy lacks.
        next_step = "--resolve" in str(entry.get("next"))
        if entry.get("branch_moved") != truth.branch_moved or (truth.commits and next_step != truth.branch_moved):
            _fail(step, f"ls --waiting wrong branch_moved or next step (expected {truth.branch_moved})", truth, entry)

    by_yard: dict[str, list[dict[str, Any]]] = {}
    for sh in entry.get("shared", []):
        by_yard.setdefault(sh["yard"], []).append(sh)

    leaked = set(by_yard) & truth.other_project_yards
    if leaked:
        _fail(step, f"other-project yard leaked into ls --waiting: {sorted(leaked)}", truth, entry)

    for name, exp in truth.others.items():
        rows = by_yard.get(name, [])
        reasons = {r["reason"] for r in rows if r.get("reason") is not None}
        if exp.status == "unknown":
            if not reasons:
                _fail(step, f"ls --waiting missed unknown yard `{name}`", truth, entry)
            if exp.expected_text_reasons and not any(
                phrase in r for phrase in exp.expected_text_reasons for r in reasons
            ):
                _fail(
                    step,
                    f"ls --waiting wrong reason for `{name}`: expected any of {sorted(exp.expected_text_reasons)}, got {sorted(reasons)}",
                    truth,
                    entry,
                )
        elif exp.status == "known" and strict_known:
            if reasons:
                _fail(step, f"ls --waiting marked known yard `{name}` unknown: {sorted(reasons)}", truth, entry)
            got_files = {f for r in rows for f in r.get("files", [])}
            has_more = any((r.get("more") or 0) > 0 for r in rows)
            if not has_more:
                missing = exp.proven_files - got_files
                extra = got_files - exp.proven_files
                if missing or (extra and not extra.issubset(exp.older_base_allowed_files)):
                    _fail(
                        step,
                        f"ls --waiting files mismatch for `{name}`: expected {sorted(exp.proven_files)}, got {sorted(got_files)}",
                        truth,
                        entry,
                    )


def judge_waiting_text(
    text: str,
    truth: ExpectedComparison,
    step: str,
    *,
    strict_known: bool = True,
    stats: JudgeStats | None = None,
) -> None:
    """Validate plain-text `sandyard ls --waiting` row for `truth.target_yard`."""
    if stats is not None:
        stats.waiting_text_checks += 1
    section: str | None = None
    target_line: str | None = None
    prefix = f"  {truth.target_yard}  "
    for raw in text.splitlines():
        if raw in ("With commits", "Uncommitted work only", "Not checked"):
            section = raw
            continue
        if section in ("With commits", "Uncommitted work only") and raw.startswith(prefix):
            target_line = raw
            break
    if target_line is None:
        _fail(step, f"target yard `{truth.target_yard}` missing from ls --waiting text", truth, text)

    for foreign in truth.other_project_yards:
        if f"also in {foreign}:" in target_line or f"overlap not checked ({foreign} " in target_line:
            _fail(step, f"other-project yard `{foreign}` leaked into ls --waiting text", truth, target_line)

    for name, exp in truth.others.items():
        if exp.proven_files:
            marker = f"  also in {name}: "
            if marker not in target_line:
                _fail(step, f"ls --waiting text missing `also in {name}:` on `{truth.target_yard}` row", truth, target_line)
            seg = target_line.split(marker, 1)[1].split("  ", 1)[0]
            if " and " not in seg or " more" not in seg:
                for fname in exp.proven_files:
                    if fname not in seg:
                        _fail(step, f"ls --waiting text missing file `{fname}` under `also in {name}:`", truth, target_line)
        if exp.status == "unknown":
            umarker = f"  overlap not checked ({name} "
            if umarker not in target_line:
                _fail(
                    step,
                    f"ls --waiting text missing unknown yard `{name}` (`overlap not checked ({name} ...)`)",
                    truth,
                    target_line,
                )
            if exp.expected_text_reasons:
                reason_seg = target_line.split(umarker, 1)[1].split(")", 1)[0]
                if not any(phrase in reason_seg for phrase in exp.expected_text_reasons):
                    _fail(
                        step,
                        f"ls --waiting text wrong reason for `{name}`: expected any of {sorted(exp.expected_text_reasons)}, got {reason_seg!r}",
                        truth,
                        target_line,
                    )
        elif exp.status == "known" and strict_known:
            if f"  overlap not checked ({name} " in target_line:
                _fail(
                    step,
                    f"ls --waiting text marked known yard `{name}` as unknown",
                    truth,
                    target_line,
                )
            if not exp.proven_files and not exp.older_base_allowed_files and f"  also in {name}: " in target_line:
                _fail(
                    step,
                    f"ls --waiting text listed unexpected overlap for `{name}`",
                    truth,
                    target_line,
                )
