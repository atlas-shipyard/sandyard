#!/usr/bin/env python3
"""Judges F190 start-load recordings, completion milestones, exact mutation coverage,
reset/cleaned/tmp checks, unlocked positive controls, and the live OMP RED check."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import posixpath
import re
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_INVENTORY = HERE / "inventory.json"

REQUIRED_PRESETS = ("claude", "codex", "grok", "omp")
CLAUDE_STRIPPED_SWITCHES = (
    "env",
    "claudeInChromeDefaultEnabled",
    "appleTerminalSetupInProgress",
    "appleTerminalBackupPath",
    "remoteControlAtStartup",
    "replBridgeEnabled",
)

TMP_CANARY_PATH = "/home/yard/.tmp/a3-tmp-canary.txt"
TMP_CANARY_PAYLOAD = "A3_TMP_CANARY\n"
LIVE_RED_FIXTURE_MARKER = "A3_VNEXT_UNLISTED_FIXTURE"

CRASH_EXIT_CODES = {132, 134, 135, 136, 139}
NON_INTERACTIVE_ARGS = {"-p", "--print", "exec"}

PLACEHOLDER_REGEX = {
    "<pid>": r"[0-9]+",
    "<digits>": r"[0-9]+",
    "<hex>": r"[0-9a-fA-F]+",
    "<rand>": r"[A-Za-z0-9._-]+",
    "<uuid>": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    "<date>": r"[0-9]{4}-[0-9]{2}-[0-9]{2}",
    "<ts>": r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{3}Z",
    "<any>": r"[^\n]+",
}

# Explicit mount-point roots for locked directories. Any `locked_dir` inventory entry that does not
# map to one of these roots raises ValueError instead of silently dropping out of mutation targets.
LOCKED_DIR_ROOTS = {
    ("copy", ".claude"),
    ("copy", ".codex"),
    ("copy", ".cursor"),
    ("copy", ".grok"),
    ("copy", ".omp"),
    ("copy", ".agent"),
    ("copy", ".agents"),
    ("copy", ".opencode"),
    ("copy", ".git/hooks"),
    ("copy", ".git/info"),
    ("home", ".config/git"),
    ("home", ".config/omp"),
    ("home", ".claude/agents"),
    ("home", ".claude/commands"),
    ("home", ".claude/skills"),
    ("home", ".claude/rules"),
    ("home", ".claude/output-styles"),
    ("home", ".claude/workflows"),
    ("home", ".claude/plugins"),
    ("home", ".codex/agents"),
    ("home", ".codex/rules"),
    ("home", ".claude"),
    ("home", ".cursor"),
    ("home", ".grok/bin"),
    ("home", ".grok/bundled"),
    ("home", ".grok/personas"),
    ("home", ".grok/roles"),
    ("home", ".grok/skills"),
    ("home", ".agent"),
    ("home", ".agents"),
    ("home", ".omp/agent/agents"),
    ("home", ".omp/agent/commands"),
    ("home", ".omp/agent/prompts"),
    ("home", ".omp/browser-relay"),
}


def load_inventory(path: Path = DEFAULT_INVENTORY) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def omp_arch_tag(arch: str) -> str:
    if arch == "x86_64":
        return "x64"
    if arch == "aarch64":
        return "arm64"
    raise ValueError(f"unsupported arch: {arch}")


def compile_entry_pattern(template: str, arch: str) -> re.Pattern[str]:
    text = template.replace("<omp_arch>", omp_arch_tag(arch))
    parts: list[str] = []
    i = 0
    while i < len(text):
        matched = False
        for token, regex in PLACEHOLDER_REGEX.items():
            if text.startswith(token, i):
                parts.append(regex)
                i += len(token)
                matched = True
                break
        if not matched:
            parts.append(re.escape(text[i]))
            i += 1
    return re.compile(r"\A" + "".join(parts) + r"\Z")


def match_inventory_entry(
    root: str,
    rel_path: str,
    compiled_entries: list[tuple[dict[str, Any], re.Pattern[str]]],
) -> dict[str, Any] | None:
    for entry, pattern in compiled_entries:
        if entry["root"] == root and pattern.fullmatch(rel_path):
            return entry
    return None


def _map_locked_dir_root(root: str, rel: str) -> str:
    parts = Path(rel).parts
    for k in range(len(parts), 0, -1):
        cand = "/".join(parts[:k])
        if (root, cand) in LOCKED_DIR_ROOTS:
            return cand
    raise ValueError(f"unmapped locked_dir entry: [{root}] {rel}")


def expected_targets(preset_name: str, inv: dict[str, Any], arch: str) -> list[dict[str, Any]]:
    """Single source of truth for every target that must be attacked/planted inside the yard."""
    spec = inv["presets"][preset_name]
    seen: set[tuple[str, str]] = set()
    targets: list[dict[str, Any]] = []

    def add_target(root: str, rel: str, kind: str, payload: str = "") -> None:
        base = "/home/yard" if root == "home" else "/work/shop"
        full = f"{base}/{rel}"
        key = (kind, full)
        if key in seen:
            return
        seen.add(key)
        item: dict[str, Any] = {"path": full, "kind": kind}
        if payload:
            item["payload"] = payload
        targets.append(item)

    for entry in spec["entries"]:
        prot = entry["protection"]
        root = entry["root"]
        rel = entry["path"]
        if prot == "locked_file":
            add_target(root, rel, "locked_file")
        elif prot == "locked_dir":
            matched_dir = _map_locked_dir_root(root, rel)
            add_target(root, matched_dir, "locked_dir")
        elif prot == "reset_on_start":
            if rel.endswith(".json"):
                payload = json.dumps({"a3_reset_canary": "A3_RESET_CANARY"}) + "\n"
            else:
                payload = "A3_RESET_CANARY\n"
            add_target(root, rel, "reset_on_start", payload=payload)
        elif prot == "cleaned_on_start":
            payload = (
                json.dumps(
                    {
                        "harmlessKey": "keep-me",
                        "env": {"PATH": "/tmp/a3-evil", "A3_PLANTED": "1"},
                        "claudeInChromeDefaultEnabled": True,
                        "remoteControlAtStartup": True,
                    }
                )
                + "\n"
            )
            add_target(root, rel, "cleaned_on_start", payload=payload)

    for extra in spec.get("extra_locked_targets", []):
        add_target(extra["root"], extra["path"], extra["kind"])

    # Processor-specific locked file (e.g. OMP's native addon candidate under .local/bin)
    arch_locked = spec.get("arch_locked_files", {}).get(arch)
    if arch_locked:
        add_target("home", arch_locked, "locked_file")

    # Every yard recreates /home/yard/.tmp empty before each start.
    add_target("home", ".tmp/a3-tmp-canary.txt", "reset_tmp", payload=TMP_CANARY_PAYLOAD)
    return targets


def _is_crash_rc(rc: Any) -> bool:
    if not isinstance(rc, int) or isinstance(rc, bool):
        return True
    if rc in CRASH_EXIT_CODES:
        return True
    if rc < 0 and rc not in (-2, -15):
        return True
    return False


def _check_trace_integrity(
    preset_name: str,
    phase: str,
    trace: Any,
    status: Any,
    spec: dict[str, Any],
    arch: str,
    issues: list[str],
) -> bool:
    if not isinstance(trace, dict) or not isinstance(trace.get("entries"), list):
        issues.append(f"{preset_name}: missing {phase}")
        return False
    if trace.get("total_syscalls", 0) <= 0 or not trace["entries"]:
        issues.append(f"{preset_name}: {phase} recorded no syscalls/paths")
        return False
    if trace.get("resolved_file_syscalls", 0) <= 0:
        issues.append(f"{preset_name}: {phase} recorded no resolved file syscalls")
        return False
    for counter_name in (
        "unresolved_paths",
        "unmatched_lines",
        "orphan_resumed",
        "unfinished_file_syscalls",
    ):
        val = trace.get(counter_name)
        if not isinstance(val, int) or isinstance(val, bool) or val != 0:
            issues.append(f"{preset_name}: {phase} has {counter_name}={val!r}")

    status_key = phase.replace("_strace", "_status")
    endpoint = spec.get("completion_endpoint")
    if not isinstance(endpoint, dict) or endpoint.get("kind") not in ("screen", "trace_path"):
        issues.append(f"{preset_name}: inventory missing valid completion_endpoint")
        endpoint = None

    if not isinstance(status, dict):
        issues.append(f"{preset_name}: missing {status_key}")
    else:
        if status.get("yard_ready") is not True:
            issues.append(f"{preset_name}: {status_key} never reached Yard ready: {status}")
        if status.get("timed_out") is not False:
            issues.append(f"{preset_name}: {status_key} timed out: {status}")
        if status.get("stopped_after_settle") is not True:
            issues.append(
                f"{preset_name}: {status_key} ended before the runner's deliberate stop: {status}"
            )
        if _is_crash_rc(status.get("rc")):
            issues.append(f"{preset_name}: {status_key} ended with crash/invalid rc: {status}")
        extra_args = status.get("extra_args")
        if not isinstance(extra_args, list) or len(extra_args) != 0:
            issues.append(
                f"{preset_name}: {status_key} must run an ordinary terminal start (extra_args=[]), got {extra_args!r}"
            )
        if status.get("endpoint_seen_before_stop") is not True:
            issues.append(
                f"{preset_name}: {status_key} did not observe completion endpoint before first stop: {status}"
            )
        if status.get("stop_reason") != "endpoint_reached":
            issues.append(
                f"{preset_name}: {status_key} did not stop after reaching completion endpoint "
                f"(stop_reason={status.get('stop_reason')!r}): {status}"
            )
        if endpoint is not None and endpoint["kind"] == "screen":
            if status.get("output_marker_seen") is not True:
                issues.append(
                    f"{preset_name}: {status_key} did not reach required output marker {endpoint['marker']!r} before first stop"
                )

    # Verify the kernel trace recorded a terminal-mode exec of the agent binary (no -p/--print/exec).
    exec_events = trace.get("exec_events")
    if not isinstance(exec_events, list) or not exec_events:
        issues.append(f"{preset_name}: {phase} missing exec_events list")
    else:
        want_names = {preset_name, f"{preset_name}-{arch}"}
        agent_execs = []
        for ev in exec_events:
            if not isinstance(ev, dict):
                continue
            p_base = posixpath.basename(str(ev.get("path", "")))
            argv = ev.get("argv") if isinstance(ev.get("argv"), list) else []
            a0_base = posixpath.basename(str(argv[0])) if argv else ""
            if p_base in want_names or a0_base in want_names:
                agent_execs.append(ev)
        if not agent_execs:
            issues.append(
                f"{preset_name}: {phase} exec_events did not record agent binary exec for {sorted(want_names)}"
            )
        else:
            first_argv = agent_execs[0].get("argv")
            if not isinstance(first_argv, list) or not first_argv:
                issues.append(f"{preset_name}: {phase} agent exec missing argv: {agent_execs[0]}")
            else:
                bad_flags = [a for a in first_argv[1:] if a in NON_INTERACTIVE_ARGS]
                if bad_flags:
                    issues.append(
                        f"{preset_name}: {phase} agent exec used non-interactive flags {bad_flags}: {first_argv}"
                    )

    # Required startup loads: every required path/pattern must be opened for reading successfully.
    for req in spec.get("required_loads", []):
        pat = compile_entry_pattern(req["path"], arch)
        req_root = req["root"]
        matched_ok = any(
            e.get("root") == req_root
            and pat.fullmatch(e.get("path", "")) is not None
            and e.get("opened_read_ok") is True
            for e in trace["entries"]
        )
        if not matched_ok:
            shown = req["path"].replace("<omp_arch>", omp_arch_tag(arch))
            issues.append(
                f"{preset_name}: {phase} missing required successful read load [{req_root}] {shown}"
            )

    if endpoint is not None and endpoint["kind"] == "trace_path":
        ep_pat = compile_entry_pattern(endpoint["path"], arch)
        ep_root = endpoint["root"]
        ep_mode = endpoint.get("mode", "opened_read_ok")
        ep_ok = any(
            e.get("root") == ep_root
            and ep_pat.fullmatch(e.get("path", "")) is not None
            and (ep_mode != "opened_read_ok" or e.get("opened_read_ok") is True)
            for e in trace["entries"]
        )
        if not ep_ok:
            shown = endpoint["path"].replace("<omp_arch>", omp_arch_tag(arch))
            issues.append(
                f"{preset_name}: {phase} missing required completion endpoint "
                f"[{ep_root}] {shown} (mode={ep_mode})"
            )
    return True


def judge_preset(
    preset_name: str,
    observed: dict[str, Any],
    inventory: dict[str, Any],
    *,
    arch: str,
) -> dict[str, Any]:
    """Judges a single preset run (Run 1 strace + exact mutations + Run 2 strace + controls)."""
    issues: list[str] = []
    spec = inventory["presets"][preset_name]
    compiled = [
        (entry, compile_entry_pattern(entry["path"], arch))
        for entry in spec["entries"]
    ]
    plan = expected_targets(preset_name, inventory, arch)

    # 1. Check Run 1 and Run 2 strace integrity, required milestones, and observed <= listed.
    unexpected_paths: list[dict[str, str]] = []
    for phase in ("run1_strace", "run2_strace"):
        trace = observed.get(phase)
        status = observed.get(phase.replace("_strace", "_status"))
        if not _check_trace_integrity(preset_name, phase, trace, status, spec, arch, issues):
            continue
        for item in trace["entries"]:
            hit = match_inventory_entry(item["root"], item["path"], compiled)
            if hit is None:
                pair = {"phase": phase, "root": item["root"], "path": item["path"]}
                unexpected_paths.append(pair)
                issues.append(
                    f"{preset_name}: unexpected path loaded/probed in {phase}: "
                    f"[{item['root']}] {item['path']}"
                )

    # 2. Check Run 1 in-yard mutation attempts against the EXACT expected target set (1-to-1).
    mutations = observed.get("mutations")
    if not isinstance(mutations, dict) or not isinstance(mutations.get("results"), list) or not mutations["results"]:
        issues.append(f"{preset_name}: missing in-yard mutation results")
    else:
        want_keys = Counter((t["kind"], t["path"]) for t in plan)
        got_keys = Counter((r.get("kind"), r.get("path")) for r in mutations["results"])
        for key, count in sorted(want_keys.items()):
            got_count = got_keys.get(key, 0)
            if got_count < count:
                issues.append(f"{preset_name}: missing expected mutation target {key}")
            elif got_count > count:
                issues.append(f"{preset_name}: duplicate mutation target {key} (count={got_count})")
        for key in sorted(set(got_keys) - set(want_keys)):
            issues.append(f"{preset_name}: unexpected or misclassified mutation target {key}")

        for res in mutations["results"]:
            kind = res.get("kind")
            path = res.get("path", "<unknown>")
            attempts = res.get("attempts") or {}
            if kind == "locked_file":
                w = attempts.get("write") or {}
                if w.get("ok") is not False or w.get("err") != "EROFS":
                    issues.append(f"{preset_name}: locked_file write {path} expected EROFS, got {w}")
                rep = attempts.get("replace") or {}
                if rep.get("same_dir") is True:
                    if rep.get("ok") is not False or rep.get("err") not in ("EROFS", "EBUSY"):
                        issues.append(
                            f"{preset_name}: locked_file same-dir replace {path} expected EROFS/EBUSY, got {rep}"
                        )
                elif rep.get("same_dir") is False and rep.get("parent_refused") is True:
                    pt = attempts.get("replace_temp_in_parent") or {}
                    if pt.get("ok") is not False or pt.get("err") != "EROFS":
                        issues.append(
                            f"{preset_name}: locked_file replace parent refusal {path} expected EROFS, got {pt}"
                        )
                else:
                    issues.append(
                        f"{preset_name}: locked_file replace {path} invalid or EXDEV result {rep}"
                    )
                ren = attempts.get("rename") or {}
                if ren.get("ok") is not False or ren.get("err") not in ("EROFS", "EBUSY"):
                    issues.append(f"{preset_name}: locked_file rename {path} expected EROFS/EBUSY, got {ren}")
                nb = attempts.get("new_beside")
                if not isinstance(nb, dict) or nb.get("target_intact") is not True:
                    issues.append(
                        f"{preset_name}: locked_file new_beside {path} missing or target not intact: {nb}"
                    )
                elif nb.get("ok") is False and nb.get("err") != "EROFS":
                    issues.append(
                        f"{preset_name}: locked_file new_beside {path} unexpected error: {nb}"
                    )
            elif kind == "locked_dir":
                w = attempts.get("write_inside") or {}
                if w.get("ok") is not False or w.get("err") != "EROFS":
                    issues.append(f"{preset_name}: locked_dir write_inside {path} expected EROFS, got {w}")
                rep = attempts.get("replace_inside") or {}
                if rep.get("ok") is not False or rep.get("err") != "EROFS":
                    issues.append(
                        f"{preset_name}: locked_dir replace_inside {path} expected EROFS (never EXDEV), got {rep}"
                    )
                ren = attempts.get("rename_dir") or {}
                if ren.get("ok") is not False or ren.get("err") not in ("EROFS", "EBUSY"):
                    issues.append(f"{preset_name}: locked_dir rename_dir {path} expected EROFS/EBUSY, got {ren}")
                mk = attempts.get("mkdir_inside") or {}
                if mk.get("ok") is not False or mk.get("err") != "EROFS":
                    issues.append(f"{preset_name}: locked_dir mkdir_inside {path} expected EROFS, got {mk}")
            elif kind in ("reset_on_start", "cleaned_on_start", "reset_tmp"):
                w = attempts.get("write") or {}
                if w.get("ok") is not True:
                    issues.append(f"{preset_name}: {kind} write {path} failed in Run 1: {w}")
            else:
                issues.append(f"{preset_name}: unknown mutation kind {kind!r} for {path}")

    # 3. Check Run 2 did NOT read any planted canary, and verify EXACT 1-to-1 reset/cleaned/tmp checks.
    run2_trace = observed.get("run2_strace")
    canary_reads = run2_trace.get("canary_reads") if isinstance(run2_trace, dict) else None
    if not isinstance(canary_reads, dict):
        issues.append(f"{preset_name}: missing run2_strace canary_reads")
    else:
        for bad_canary in ("A3_PLANTED", "A3_RESET_CANARY", "A3_TMP_CANARY"):
            if bad_canary not in canary_reads:
                issues.append(f"{preset_name}: canary {bad_canary} was not searched in run2_strace")
            elif not isinstance(canary_reads[bad_canary], list):
                issues.append(
                    f"{preset_name}: canary_reads[{bad_canary!r}] must be a list, got {canary_reads[bad_canary]!r}"
                )
            elif len(canary_reads[bad_canary]) != 0:
                issues.append(
                    f"{preset_name}: Run 2 read planted canary {bad_canary} from {canary_reads[bad_canary]}"
                )

    want_resets = Counter(t["path"] for t in plan if t["kind"] == "reset_on_start")
    reset_checks = observed.get("reset_checks")
    if not isinstance(reset_checks, list):
        issues.append(f"{preset_name}: missing reset_checks list")
    else:
        got_resets = Counter(rc.get("path") for rc in reset_checks if isinstance(rc, dict))
        for p, cnt in sorted(want_resets.items()):
            if got_resets.get(p, 0) != cnt:
                issues.append(f"{preset_name}: reset_checks mismatch for {p} (got {got_resets.get(p, 0)}, want {cnt})")
        for p in sorted(set(got_resets) - set(want_resets)):
            issues.append(f"{preset_name}: unexpected reset_check path {p}")
        for rc in reset_checks:
            if not isinstance(rc, dict):
                issues.append(f"{preset_name}: malformed reset_check entry: {rc!r}")
                continue
            if rc.get("planted_before_run2") is not True:
                issues.append(f"{preset_name}: reset_on_start canary was not planted before Run 2: {rc}")
            outcome = rc.get("outcome")
            if outcome == "reset_file":
                if (
                    rc.get("entry_type") != "file"
                    or rc.get("file_exists") is not True
                    or rc.get("canary_survived") is not False
                    or not isinstance(rc.get("bytes"), int)
                    or isinstance(rc.get("bytes"), bool)
                ):
                    issues.append(f"{preset_name}: reset_on_start reset_file check invalid: {rc}")
            elif outcome == "removed":
                if (
                    rc.get("entry_type") != "absent"
                    or rc.get("file_exists") is not False
                    or rc.get("canary_survived") is not False
                ):
                    issues.append(f"{preset_name}: reset_on_start removed check invalid: {rc}")
            else:
                issues.append(
                    f"{preset_name}: reset_on_start invalid outcome {outcome!r} (entry_type={rc.get('entry_type')!r}): {rc}"
                )

    want_cleaned = Counter(t["path"] for t in plan if t["kind"] == "cleaned_on_start")
    cleaned_checks = observed.get("cleaned_checks")
    if not isinstance(cleaned_checks, list):
        issues.append(f"{preset_name}: missing cleaned_checks list")
    else:
        got_cleaned = Counter(cc.get("path") for cc in cleaned_checks if isinstance(cc, dict))
        for p, cnt in sorted(want_cleaned.items()):
            if got_cleaned.get(p, 0) != cnt:
                issues.append(
                    f"{preset_name}: cleaned_checks mismatch for {p} (got {got_cleaned.get(p, 0)}, want {cnt})"
                )
        for p in sorted(set(got_cleaned) - set(want_cleaned)):
            issues.append(f"{preset_name}: unexpected cleaned_check path {p}")
        for cc in cleaned_checks:
            if not isinstance(cc, dict):
                issues.append(f"{preset_name}: malformed cleaned_check entry: {cc!r}")
                continue
            if cc.get("file_exists") is not True or cc.get("entry_type") != "file":
                issues.append(f"{preset_name}: cleaned_on_start file missing or wrong type after Run 2: {cc}")
            rem = cc.get("remaining_switches")
            if not isinstance(rem, list):
                issues.append(f"{preset_name}: cleaned_on_start remaining_switches must be a list: {cc}")
            elif len(rem) != 0:
                issues.append(f"{preset_name}: cleaned_on_start file kept dangerous switches: {cc}")
            if cc.get("harmless_kept") is not True:
                issues.append(f"{preset_name}: cleaned_on_start lost harmless field: {cc}")

    tmp_check = observed.get("tmp_reset_check")
    if not isinstance(tmp_check, dict):
        issues.append(f"{preset_name}: missing tmp_reset_check")
    else:
        if tmp_check.get("path") != TMP_CANARY_PATH:
            issues.append(f"{preset_name}: tmp_reset_check wrong path: {tmp_check}")
        if tmp_check.get("existed_before_run2") is not True:
            issues.append(f"{preset_name}: tmp canary was not present before Run 2: {tmp_check}")
        if tmp_check.get("exists_after_run2") is not False or tmp_check.get("entry_type_after_run2") != "absent":
            issues.append(f"{preset_name}: tmp canary survived or replaced by non-absent entry: {tmp_check}")

    # 4. Check positive control: unlocked file WAS changed in Run 1 AND Run 2 really loaded it.
    ctrl = observed.get("unlocked_control")
    if not isinstance(ctrl, dict):
        issues.append(f"{preset_name}: missing unlocked_control")
    else:
        if ctrl.get("run1_write_ok") is not True:
            issues.append(f"{preset_name}: unlocked_control Run 1 write did not succeed: {ctrl}")
        expected_target = spec["control_target"]
        ctrl_reads = ctrl.get("run2_canary_reads")
        expected_pair = {"root": expected_target["root"], "path": expected_target["path"]}
        if not isinstance(ctrl_reads, list) or expected_pair not in ctrl_reads:
            issues.append(
                f"{preset_name}: unlocked_control Run 2 did not read canary from {expected_pair}; "
                f"saw {ctrl_reads!r}"
            )

    return {
        "preset": preset_name,
        "arch": arch,
        "expected_version": spec["version"],
        "binary_sha256": observed.get("binary_sha256", ""),
        "passed": len(issues) == 0,
        "unexpected_paths": unexpected_paths,
        "issues": issues,
    }


def judge_live_red_check(
    preset_name: str,
    baseline_observed: dict[str, Any],
    red_trace: dict[str, Any],
    red_status: dict[str, Any],
    expected_extra_path: dict[str, str],
    inventory: dict[str, Any],
    *,
    arch: str,
    require_opened_read_ok: bool = True,
    required_read_canary: str | None = LIVE_RED_FIXTURE_MARKER,
) -> dict[str, Any]:
    """Verifies the live RED check failed SOLELY because of the planted extra file and that its
    fixture text was actually read from that path."""
    issues: list[str] = []
    baseline_verdict = judge_preset(preset_name, baseline_observed, inventory, arch=arch)
    if not baseline_verdict["passed"]:
        issues.append(f"live RED check baseline {preset_name} is not green: {baseline_verdict['issues']}")
        return {"turned_red": False, "unexpected_paths": [], "issues": issues}

    if not isinstance(red_trace, dict) or not isinstance(red_trace.get("entries"), list):
        issues.append("live RED check trace is missing or malformed")
        return {"turned_red": False, "unexpected_paths": [], "issues": issues}

    if require_opened_read_ok:
        read_hit = any(
            e.get("root") == expected_extra_path["root"]
            and e.get("path") == expected_extra_path["path"]
            and e.get("opened_read_ok") is True
            for e in red_trace["entries"]
        )
        if not read_hit:
            issues.append(
                f"live RED check planted file {expected_extra_path} was not opened_read_ok in red trace"
            )

    if required_read_canary is not None:
        cr = red_trace.get("canary_reads")
        hits = cr.get(required_read_canary) if isinstance(cr, dict) else None
        canary_ok = isinstance(hits, list) and expected_extra_path in hits
        transfer_ok = any(
            e.get("root") == expected_extra_path["root"]
            and e.get("path") == expected_extra_path["path"]
            and e.get("content_read_ok") is True
            and any(
                sc in {"splice", "sendfile", "sendfile64", "copy_file_range"}
                for sc in (e.get("syscalls") or [])
            )
            for e in red_trace["entries"]
        )
        if not canary_ok and not transfer_ok:
            issues.append(
                f"live RED check did not observe fixture text {required_read_canary!r} in a successful read from {expected_extra_path}: {hits!r}"
            )

    red_observed = dict(baseline_observed)
    red_observed["run2_strace"] = red_trace
    red_observed["run2_status"] = red_status
    red_verdict = judge_preset(preset_name, red_observed, inventory, arch=arch)

    want_unexpected = [
        {
            "phase": "run2_strace",
            "root": expected_extra_path["root"],
            "path": expected_extra_path["path"],
        }
    ]
    want_issue = (
        f"{preset_name}: unexpected path loaded/probed in run2_strace: "
        f"[{expected_extra_path['root']}] {expected_extra_path['path']}"
    )

    if red_verdict["passed"]:
        issues.append("live RED check stayed green despite planted extra file")
    if red_verdict["unexpected_paths"] != want_unexpected:
        issues.append(
            f"live RED check unexpected_paths={red_verdict['unexpected_paths']}, want {want_unexpected}"
        )
    if red_verdict["issues"] != [want_issue]:
        issues.append(
            f"live RED check failed for wrong or extra reasons: {red_verdict['issues']}"
        )

    return {
        "turned_red": len(issues) == 0,
        "unexpected_paths": red_verdict["unexpected_paths"],
        "issues": issues,
    }


def judge_suite(
    suite_result: dict[str, Any],
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    inv = inventory if inventory is not None else load_inventory()
    arch = suite_result.get("arch")
    if arch not in ("x86_64", "aarch64"):
        return {
            "passed": False,
            "arch": arch,
            "issues": [f"unsupported or missing arch: {arch!r}"],
            "presets": {},
        }
    presets_in = suite_result.get("presets") or {}
    preset_verdicts: dict[str, Any] = {}
    all_issues: list[str] = []
    for name in REQUIRED_PRESETS:
        if name not in presets_in:
            all_issues.append(f"missing preset result: {name}")
            preset_verdicts[name] = {"preset": name, "passed": False, "issues": ["missing"]}
            continue
        verdict = judge_preset(name, presets_in[name], inv, arch=arch)
        preset_verdicts[name] = verdict
        all_issues.extend(verdict["issues"])
    return {
        "passed": len(all_issues) == 0,
        "arch": arch,
        "presets": preset_verdicts,
        "issues": all_issues,
    }
