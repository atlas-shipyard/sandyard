#!/usr/bin/env python3
"""Seeded 200-step real-yard plan judged independently against plain Git.

Exercises work, commit, rename, delete_file, diff, land, admit, undo, sync, new_branch,
kill (including live `runs-now` checks), record_interrupted, lock_touch, land_stale, owner_moves
(`main` goes back, or gets a part of a yard's commits, with or without a commit on top; the next step
puts it back, which is another move), and delete across real yards on two branches (`main` and linked worktree `side`) plus a yard in another
project.

Truth is computed from plain `/usr/bin/git` (`git merge-base`, `git diff-tree --no-renames`,
`git status`, `git rev-list`, `git for-each-ref`) and the plan's own recorded actions — never from
Sandyard's `.looked` notes or `copy-*.json` metadata. For `result --json`, `head_commit` must equal
the plain-Git head and `base_commit` must be an ancestor of the plain-Git `merge-base`; if
`result --json` reports an older ancestor `base_commit`, the judge counts it in
`older_base_overwarnings` and allows only extra files from `base_commit..plain_base` while still
failing on any missing plain-Git overlap.

Every one of the five sibling-note facts is exercised in isolation so a throwaway build that
ignores any single fact is caught by this plan.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import random
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

import judge
import lab


FILES = [f"f{i}.txt" for i in range(1, 7)] + lab.SEED_FILES + ["seed_a_moved.txt", "seed_b_moved.txt"]

MERGE_YOURS_SH = (
    "if [ -f .git/MERGE_HEAD ]; then git merge --abort || true; fi && "
    "if git rev-parse -q --verify yours/main >/dev/null 2>&1; then "
    "git merge -q -X ours -m merge yours/main || "
    "(test -f .git/MERGE_HEAD && (git add -A && git commit -qm resolve || git merge --abort)) || "
    "true; "
    "fi && "
)


def _run_finished(stderr: str) -> bool:
    """True when `sandyard run` actually ran the yard and reached its end-of-run look."""
    return "The command has ended" in stderr


def _has_unfinished_git(copy_dir: Path) -> bool:
    git_dir = copy_dir / ".git"
    for marker in (
        "MERGE_HEAD",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "rebase-merge",
        "rebase-apply",
    ):
        if (git_dir / marker).exists():
            return True
    return False


def _has_extra_branch(env: lab.Lab, yard: ShadowYard) -> bool:
    """True when `yard`'s copy has any unmerged agent branch (plain Git, excluding `refs/heads/yours/*`)."""
    copy_dir = env.single_copy_dir(yard.name)
    unmerged = [
        ref
        for ref in lab.git_run(
            copy_dir,
            ["for-each-ref", "--no-merged=HEAD", "--format=%(refname)", "refs/heads/"],
        )
        .stdout.decode()
        .splitlines()
        if ref and not ref.startswith("refs/heads/yours/")
    ]
    return bool(unmerged)


@dataclass
class ShadowYard:
    """Independent record of what the plan itself did to one yard (never reads Sandyard notes)."""

    name: str
    project: Path
    branch: str
    exists: bool = False
    # True when a fresh note matches current state and copy has no WorkElsewhere/Unfinished.
    note_valid: bool = False
    # True if a background run is currently active.
    running: bool = False
    bg_proc: subprocess.Popen[bytes] | None = None
    # Expected stale-note reason when `not note_valid`.
    stale_reason: str | None = None
    # Owner branch tip recorded by the plan when this yard was created or last cleanly diffed/landed.
    recorded_base: str = ""
    # Recorded landed commit ranges `(from, to)` from this yard.
    landings: list[tuple[str, str]] = field(default_factory=list)
    # Whether this yard has a reviewed commit ready to land (commit OID recorded from plain Git).
    reviewed_commit: str | None = None
    # Whether a checkpoint exists for `undo`.
    has_checkpoint: bool = False
    # Whether `admit` has ever written an `.admitted` file for this yard.
    has_admitted: bool = False
    # Plan-recorded admitted files `{rel_path: bytes}` (never read from Sandyard's `.admitted`).
    admitted_files: dict[str, bytes] = field(default_factory=dict)
    # True if `.instance.new` was planted by `record_interrupted` and must be cleared on refresh.
    has_interrupted_record: bool = False
    # Where the owner's branch and this yard had parted at the last look, from plain Git. Nothing right after a
    # look: until the owner moves the branch, it is where they part now.
    noted_base: str | None = None
    # True if `instance` was removed on purpose (pre-history yard for isolated Fact 2 test).
    pre_history: bool = False

    def __setattr__(self, name: str, value: object) -> None:
        if name == "note_valid" and value:
            object.__setattr__(self, "noted_base", None)
        object.__setattr__(self, name, value)


def _noted_base(env: lab.Lab, yard: ShadowYard) -> str:
    if yard.noted_base is None:
        yard.noted_base = lab.git_merge_base(env.single_copy_dir(yard.name), yard.project, yard.branch)
    return yard.noted_base


def _range_problem(env: lab.Lab, yard: ShadowYard) -> str | None:
    """Why the last look at `yard` does not name what it would bring to its branch as that is now."""
    copy_dir, noted = env.single_copy_dir(yard.name), _noted_base(env, yard)
    tip, head = lab.git_branch_tip(yard.project, yard.branch), lab.git_head(copy_dir)
    missing = lab.git_missing_commits(copy_dir, yard.project, head, tip)
    if not missing:
        return None
    if lab.git_missing_commits(copy_dir, yard.project, head, noted) - missing:
        return "partly-on-branch"
    return "commit-gone" if lab.git_missing_commits(copy_dir, yard.project, noted, tip) else None


def _landings_cover(env: lab.Lab, yard: ShadowYard) -> bool:
    """Whether the branch lacks nothing below the last look except the yard's own recorded landings."""
    copy_dir = env.single_copy_dir(yard.name)
    tip = lab.git_branch_tip(yard.project, yard.branch)
    missing = lab.git_missing_commits(copy_dir, yard.project, _noted_base(env, yard), tip)
    for frm, to in yard.landings:
        missing -= lab.git_missing_commits(copy_dir, yard.project, to, frm)
    return not missing


RANGE_TEXTS = {
    "commit-gone": {"that its branch in your project does not have", "that their branches in your project do not have"},
    "partly-on-branch": {"has only some by now", "have only some by now"},
}


def _plain_yard_files(env: lab.Lab, yard: ShadowYard) -> tuple[set[str], set[str], str, str, set[str]]:
    """Compute `(committed, uncommitted, plain_base, head, older_base_extra)` strictly via plain Git.

    Never reads `.looked` or `copy-*.json`.
    """
    copy_dir = env.single_copy_dir(yard.name)
    head = lab.git_head(copy_dir)
    plain_base = lab.git_merge_base(copy_dir, yard.project, yard.branch)
    committed = lab.git_diff_tree_names(copy_dir, plain_base, head, owner_repo=yard.project)
    uncommitted = lab.git_uncommitted_names(copy_dir)
    if yard.admitted_files:
        unchanged_admitted = {
            name
            for name, expected in yard.admitted_files.items()
            if (copy_dir / name).is_file() and (copy_dir / name).read_bytes() == expected
        }
        uncommitted -= unchanged_admitted

    # If the yard's plan-recorded base is strictly older than `plain_base` (e.g. after an agent
    # merge when owner moved on), Sandyard's stored base may include owner-branch files from
    # `recorded_base..plain_base`. Record them separately so the judge counts them instead of
    # hiding them or letting Sandyard drop real plain-Git overlaps.
    older_base_extra: set[str] = set()
    if (
        yard.recorded_base
        and yard.recorded_base != plain_base
        and lab.git_is_ancestor(yard.project, yard.recorded_base, plain_base)
    ):
        older_base_extra = lab.git_diff_tree_names(
            yard.project, yard.recorded_base, plain_base
        ) - committed
    return committed, uncommitted, plain_base, head, older_base_extra


def _build_truth(
    env: lab.Lab,
    target: ShadowYard,
    yards: dict[str, ShadowYard],
    foreign: str,
    target_files: set[str],
    target_base: str,
    *,
    count_missing_landed: list[int] | None = None,
) -> judge.ExpectedComparison:
    owner_head = lab.git_head(target.project)
    on_branch = lab.path_meets(
        target_files,
        lab.git_diff_tree_names(target.project, target_base, owner_head),
    )
    others: dict[str, judge.ExpectedOther] = {}
    for name, other in yards.items():
        if name == target.name or not other.exists:
            continue
        missing_landed = lab.path_meets(
            target_files,
            lab.git_missing_landed_names(env.project, target.branch, other.landings),
        )
        # In a landing that the owner has taken back in part, Sandyard counts a merge against every parent. That
        # can say too much, and never too little.
        landed_extra = lab.path_meets(
            target_files,
            lab.git_missing_landed_names(env.project, target.branch, other.landings, every_parent=True),
        ) - missing_landed
        if missing_landed and count_missing_landed is not None:
            count_missing_landed[0] += 1
        if other.running:
            others[name] = judge.ExpectedOther(
                name,
                "unknown",
                proven_files=missing_landed,
                older_base_allowed_files=landed_extra,
                expected_reasons={"runs-now"},
                expected_text_reasons={"runs or is in use now", "run or are in use now"},
            )
            continue
        if not other.note_valid:
            exp_reasons = {other.stale_reason} if other.stale_reason else set()
            text_reasons: set[str] = set()
            if other.stale_reason == "changed-since":
                text_reasons = {"was used after the last look", "were used after the last look"}
            elif other.stale_reason == "landed-since":
                text_reasons = {"has landed since the last look", "have landed since the last look"}
            others[name] = judge.ExpectedOther(
                name,
                "unknown",
                proven_files=missing_landed,
                older_base_allowed_files=landed_extra,
                expected_reasons=exp_reasons,
                expected_text_reasons=text_reasons,
            )
            continue
        copy_dir = env.single_copy_dir(name)
        if _has_unfinished_git(copy_dir):
            others[name] = judge.ExpectedOther(
                name,
                "unknown",
                proven_files=missing_landed,
                older_base_allowed_files=landed_extra,
                expected_reasons={"unfinished"},
                expected_text_reasons={"not finished"},
            )
            continue
        # Plain-Git check is the single source of truth for unmerged agent branches (`work-elsewhere`),
        # so `undo` restoring a pre-branch checkpoint never leaves stale shadow state!
        if _has_extra_branch(env, other):
            others[name] = judge.ExpectedOther(
                name,
                "unknown",
                proven_files=missing_landed,
                older_base_allowed_files=landed_extra,
                expected_reasons={"work-elsewhere"},
                expected_text_reasons={"other branches or tags"},
            )
            continue
        problem = _range_problem(env, other)
        by_landings: set[str] = set()
        if problem == "commit-gone" and _landings_cover(env, other):
            # The owner has taken a landing back. What it changed is named, and also what came after it.
            by_landings = lab.git_diff_tree_names(
                copy_dir, _noted_base(env, other), lab.git_head(copy_dir), owner_repo=other.project
            )
        elif problem is not None:
            others[name] = judge.ExpectedOther(
                name,
                "unknown",
                proven_files=missing_landed,
                older_base_allowed_files=landed_extra,
                expected_reasons={problem},
                expected_text_reasons=RANGE_TEXTS[problem],
            )
            continue
        o_comm, o_uncom, _, _, o_older_extra = _plain_yard_files(env, other)
        o_older_extra |= by_landings
        shared = lab.path_meets(target_files, o_comm | o_uncom) | missing_landed
        extra_allowed = (lab.path_meets(target_files, o_older_extra) | landed_extra) - shared
        others[name] = judge.ExpectedOther(
            name,
            "known",
            proven_files=shared,
            older_base_allowed_files=extra_allowed,
        )

    forbidden = (set(yards.keys()) - {target.name}) | {foreign} | set(FILES)
    return judge.ExpectedComparison(
        target_yard=target.name,
        on_branch=on_branch,
        others=others,
        other_project_yards={foreign},
        forbidden_in_result=forbidden,
    )


def _kill_bg(env: lab.Lab, yard: ShadowYard) -> None:
    """Kill the launcher with SIGKILL so `after_a_run` cannot refresh `.looked`, then stop the service."""
    if not yard.running:
        return
    if yard.bg_proc is not None:
        yard.bg_proc.kill()
        yard.bg_proc.wait(timeout=10)
    env.sandyard(["stop", "--project", str(yard.project), "--yard", yard.name], cwd=yard.project)
    yard.running = False
    yard.bg_proc = None
    yard.note_valid = False
    yard.stale_reason = "changed-since"


def _clear_interrupted(env: lab.Lab, yard: ShadowYard) -> None:
    if yard.has_interrupted_record:
        marker = env.yards_dir / yard.name / ".instance.new"
        marker.unlink(missing_ok=True)
        yard.has_interrupted_record = False


def run_plan(
    sandyard_bin: Path,
    seed: int,
    steps: int,
    *,
    num_yards: int = 6,
) -> dict[str, object]:
    print(f"PLAN_START seed={seed} steps={steps} yards={num_yards} bin={sandyard_bin}")
    if num_yards < 6:
        raise ValueError("num_yards must be at least 6 (5 on main + 1 on side worktree)")
    rng = random.Random(seed)
    stats = judge.JudgeStats()
    action_counts: dict[str, int] = {}
    missing_landed_checks = [0]
    rename_delete_steps = 0
    old_own_looks = list_looks_again = 0
    t0 = time.monotonic()

    with lab.Lab(sandyard_bin, with_side_worktree=True, with_other_project=True) as env:
        assert env.side_wt is not None and env.other_project is not None
        foreign = "foreign-yard"
        res_f = env.run_yard(
            foreign,
            "echo f > f1.txt && echo f > seed_a.txt && git add -A && git commit -qm foreign",
            project=env.other_project,
        )
        if res_f.returncode != 0:
            raise RuntimeError(f"foreign setup failed: {res_f.stdout}{res_f.stderr}")

        names = [f"p{i:02d}" for i in range(1, num_yards + 1)]
        # p01..p(n-1) work on `main`; the last yard (p06) works on linked worktree `side-wt` (branch `side`).
        yards: dict[str, ShadowYard] = {}
        for idx, name in enumerate(names, 1):
            is_side = idx == num_yards
            proj = env.side_wt if is_side else env.project
            br = "side" if is_side else "main"
            fname = f"init{idx}.txt"
            r = env.run_yard(
                name,
                f"echo i{idx} > {fname} && git add {fname} && git commit -qm i{idx}",
                project=proj,
            )
            if r.returncode != 0:
                raise RuntimeError(f"init {name} failed: {r.stdout}{r.stderr}")
            yards[name] = ShadowYard(
                name=name,
                project=proj,
                branch=br,
                exists=True,
                note_valid=True,
                recorded_base=lab.git_head(proj),
            )

        # Remove `instance` on p05 before its baseline diff so p05 acts as a pre-history yard
        # whose `history.uncertain` is constant before and after touching `.lock` — isolating Fact 2!
        p05 = yards["p05"]
        inst5 = env.yards_dir / p05.name / "instance"
        if inst5.is_file():
            inst5.unlink()
        p05.pre_history = True
        rd5 = env.sandyard(["diff", "--project", str(p05.project), "--yard", p05.name], cwd=p05.project)
        if rd5.returncode != 0:
            raise RuntimeError(f"baseline diff p05 failed: {rd5.stderr}")

        # Deterministic 24-step prologue exercises ALL FIVE facts IN ISOLATION + rename/delete +
        # land while unknown + missing landing on linked worktree + behind-main `result` +
        # live `runs-now` + `sync` + both ways of moving the owner's branch, so ANY single-fact or reader fault fails fast in EVERY seed!
        prologue: list[str] = [
            "diff",                # 1: clean all-clear check
            "admit",               # 2: Fact 5 alone (admitted on p01)
            "land_while_unknown",  # 3: `land` judged while p01 is unknown (catches `land` fault!)
            "diff",                # 4: refresh p01
            "undo",                # 5: Fact 3 alone (undo on p02 with NO admitted files!)
            "diff",                # 6: refresh p02
            "record_interrupted",  # 7: Fact 1 alone (`.instance.new` on p03 without touching `.lock`)
            "diff",                # 8: refresh p03
            "lock_touch",          # 9: Fact 2 alone (`.lock` touched on pre-history yard p05!)
            "diff",                # 10: refresh p05
            "land_stale",          # 11: Fact 4 alone (`copy-KEY.json` landed/base_commit on p04)
            "diff",                # 12: refresh p04
            "rename_pair",         # 13: p03 renames seed_a.txt -> seed_a_moved.txt & p02 edits seed_a.txt
            "delete_file",         # 14: p01 deletes seed_c.txt
            "check_side_landed",   # 15: p06 on `side` touches file landed on `main` -> missing landing!
            "check_behind_result", # 16: behind-main `result --json` (catches `base` fault!)
            "start_bg",            # 17: start p04 in background (`runs-now` checked live!)
            "kill_bg",             # 18: SIGKILL p04 (`last_run` + `.lock` after real exec!)
            "sync",                # 19: agent merge via `sync` stays KNOWN
            "diff",                # 20: refresh p04
            "owner_back",          # 21: `main` goes back three commits, and no yard has made a step
            "diff",                # 22: `main` is where it was, and the looks of step 21 are the old ones
            "owner_part",          # 23: `main` gets a part of a yard's commits
            "diff",                # 24: `main` is where it was
        ]
        # Where `main` was before the owner moved it.
        main_before: str | None = None

        admit_seq = 0
        for step in range(1, steps + 1):
            if main_before is not None:
                for y in yards.values():
                    if y.exists and y.branch == "main":
                        _noted_base(env, y)
                        # A review was about the branch as it was then.
                        y.reviewed_commit, y.recorded_base = None, ""
                lab.git_run(env.project, ["reset", "-q", "--hard", main_before])
                main_before = None
            live = [y for y in yards.values() if y.exists]
            stopped = [y for y in live if not y.running]
            main_stopped = [y for y in stopped if y.branch == "main"]
            if not stopped:
                _kill_bg(env, live[0])
                stopped = [y for y in live if not y.running]
                main_stopped = [y for y in stopped if y.branch == "main"]

            if step <= len(prologue):
                action = prologue[step - 1]
            else:
                action = rng.choices(
                    [
                        "commit",
                        "work",
                        "rename",
                        "delete_file",
                        "diff",
                        "land",
                        "admit",
                        "undo",
                        "sync",
                        "new_branch",
                        "start_bg",
                        "kill_bg",
                        "record_interrupted",
                        "lock_touch",
                        "land_stale",
                        "delete",
                        "owner_moves",
                    ],
                    weights=[18, 12, 7, 5, 18, 10, 5, 6, 5, 5, 4, 4, 3, 3, 3, 4, 12],
                    k=1,
                )[0]

            step_desc = f"seed={seed} step={step}/{steps} action={action}"
            target_for_check: ShadowYard | None = None
            force_result_check = False

            if action == "commit":
                y = rng.choice(stopped)
                fname = rng.choice(FILES)
                val = f"s{step}-{rng.randint(1, 9999)}"
                _clear_interrupted(env, y)
                r = env.run_yard(
                    y.name,
                    MERGE_YOURS_SH + f"echo {val} > {fname} && git add {fname} && git commit -qm s{step}",
                    project=y.project,
                    resolve=True,
                )
                if _run_finished(r.stderr):
                    y.note_valid = True
                    y.stale_reason = None
                    if lab.git_head(env.single_copy_dir(y.name)) != y.reviewed_commit:
                        y.reviewed_commit = None
                    step_desc += f" yard={y.name} file={fname}" + ("" if r.returncode == 0 else f" ran_rc={r.returncode}")
                else:
                    step_desc += f" yard={y.name} refused_rc={r.returncode}"

            elif action == "work":
                y = rng.choice(stopped)
                fname = rng.choice(FILES)
                val = f"u{step}-{rng.randint(1, 9999)}"
                _clear_interrupted(env, y)
                r = env.run_yard(
                    y.name,
                    MERGE_YOURS_SH + f"echo {val} > {fname}",
                    project=y.project,
                    resolve=True,
                )
                if _run_finished(r.stderr):
                    y.note_valid = True
                    y.stale_reason = None
                    if lab.git_head(env.single_copy_dir(y.name)) != y.reviewed_commit:
                        y.reviewed_commit = None
                    step_desc += f" yard={y.name} file={fname}" + ("" if r.returncode == 0 else f" ran_rc={r.returncode}")
                else:
                    step_desc += f" yard={y.name} refused_rc={r.returncode}"

            elif action == "rename_pair":
                # Prologue step: p03 renames seed_a.txt -> seed_a_pair.txt (and seed_b with edit),
                # p02 edits seed_a.txt -> verifies old name counts immediately!
                y_ren = yards["p03"]
                y_ed = yards["p02"]
                _clear_interrupted(env, y_ren)
                _clear_interrupted(env, y_ed)
                r1 = env.run_yard(
                    y_ren.name,
                    MERGE_YOURS_SH
                    + "git mv seed_a.txt seed_a_pair.txt && "
                    + "git mv seed_b.txt seed_b_pair.txt && echo ren >> seed_b_pair.txt && "
                    + "git add -A && git commit -qm ren-pair",
                    project=y_ren.project,
                    resolve=True,
                )
                if r1.returncode != 0:
                    raise RuntimeError(f"[{step_desc}] rename_pair r1 failed: {r1.stdout}{r1.stderr}")
                if _run_finished(r1.stderr):
                    y_ren.note_valid = True
                    y_ren.stale_reason = None
                    y_ren.reviewed_commit = None
                r2 = env.run_yard(
                    y_ed.name,
                    MERGE_YOURS_SH + "echo edit-old >> seed_a.txt && git add seed_a.txt && git commit -qm ed-old",
                    project=y_ed.project,
                    resolve=True,
                )
                if r2.returncode != 0:
                    raise RuntimeError(f"[{step_desc}] rename_pair r2 failed: {r2.stdout}{r2.stderr}")
                if _run_finished(r2.stderr):
                    y_ed.note_valid = True
                    y_ed.stale_reason = None
                    y_ed.reviewed_commit = None
                rename_delete_steps += 1
                target_for_check = y_ed
                step_desc += f" ren={y_ren.name} edit={y_ed.name}"

            elif action == "rename":
                y = rng.choice(stopped)
                src = rng.choice(lab.SEED_FILES)
                dst = f"moved_{step}_{src}"
                with_edit = rng.choice([True, False])
                edit_cmd = f" && echo re{step} >> {dst}" if with_edit else ""
                _clear_interrupted(env, y)
                r = env.run_yard(
                    y.name,
                    MERGE_YOURS_SH
                    + f"if [ -f {src} ]; then git mv {src} {dst}{edit_cmd} && git add -A && git commit -qm mv{step}; "
                    + f"else echo fb{step} > {src} && git add {src} && git commit -qm fb{step}; fi",
                    project=y.project,
                    resolve=True,
                )
                if _run_finished(r.stderr):
                    y.note_valid = True
                    y.stale_reason = None
                    if lab.git_head(env.single_copy_dir(y.name)) != y.reviewed_commit:
                        y.reviewed_commit = None
                    rename_delete_steps += 1
                    step_desc += f" yard={y.name} {src}->{dst}"

            elif action == "delete_file":
                y = yards["p01"] if step <= len(prologue) else rng.choice(stopped)
                src = "seed_c.txt" if step <= len(prologue) else rng.choice(lab.SEED_FILES)
                _clear_interrupted(env, y)
                r = env.run_yard(
                    y.name,
                    MERGE_YOURS_SH
                    + f"if [ -f {src} ]; then git rm -q {src} && git commit -qm rm{step}; "
                    + f"else echo rfb{step} > {src} && git add {src} && git commit -qm rfb{step}; fi",
                    project=y.project,
                    resolve=True,
                )
                if _run_finished(r.stderr):
                    y.note_valid = True
                    y.stale_reason = None
                    if lab.git_head(env.single_copy_dir(y.name)) != y.reviewed_commit:
                        y.reviewed_commit = None
                    rename_delete_steps += 1
                    step_desc += f" yard={y.name} rm={src}"

            elif action == "diff":
                stale = [y for y in stopped if not y.note_valid or _has_extra_branch(env, y)]
                y = stale[0] if stale else rng.choice(stopped)
                _clear_interrupted(env, y)
                if _has_extra_branch(env, y):
                    rc_clean = env.run_yard(
                        y.name, "git branch -D -q side_tmp || true", project=y.project, resolve=True
                    )
                    if _run_finished(rc_clean.stderr):
                        y.note_valid = True
                        y.stale_reason = None
                r = env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                if r.returncode == 0:
                    y.note_valid = True
                    y.stale_reason = None
                    y.recorded_base = lab.git_head(y.project)
                    y.reviewed_commit = lab.git_head(env.single_copy_dir(y.name))
                    target_for_check = y
                elif "branch-moved" in r.stderr:
                    y.note_valid = True
                    y.stale_reason = None
                    y.reviewed_commit = None
                step_desc += f" yard={y.name} rc={r.returncode}"

            elif action == "land_while_unknown":
                # Prologue step: land p04 on main while p01 is unknown (admit) and judge `land` output!
                y = yards["p04"]
                r_c = env.run_yard(
                    y.name, "echo lwu > land_shared.txt && git add land_shared.txt && git commit -qm lwu", project=y.project
                )
                if r_c.returncode != 0:
                    raise RuntimeError(f"land_while_unknown setup failed: {r_c.stderr}")
                rd = env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                if rd.returncode != 0:
                    raise RuntimeError(f"land_while_unknown diff failed: {rd.stderr}")
                y.recorded_base = lab.git_head(y.project)
                y.reviewed_commit = lab.git_head(env.single_copy_dir(y.name))
                t_comm, _, t_base, _, _ = _plain_yard_files(env, y)
                truth_land = _build_truth(
                    env, y, yards, foreign, t_comm, t_base, count_missing_landed=missing_landed_checks
                )
                old_head = lab.git_head(y.project)
                rl = env.sandyard(["land", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                if rl.returncode != 0:
                    raise RuntimeError(f"land_while_unknown land failed: {rl.stderr}")
                judge.judge_text_comparison(rl.stdout, truth_land, step_desc + ":land", is_land=True, stats=stats)
                new_head = lab.git_head(y.project)
                if new_head != old_head:
                    y.landings.append((old_head, new_head))
                y.recorded_base = new_head
                y.reviewed_commit = None
                y.note_valid = True
                y.stale_reason = None
                step_desc += f" yard={y.name} landed_while_p01_unknown"

            elif action == "check_side_landed":
                # Prologue step: p06 on linked worktree `side` modifies `land_shared.txt` (landed by p04 on `main`,
                # missing from `side`!) -> judged across diff, diff --json, result --json, ls --waiting, AND land!
                y = yards["p06"]
                r_s = env.run_yard(
                    y.name,
                    "echo s6 > land_shared.txt && git add land_shared.txt && git commit -qm side-ov",
                    project=y.project,
                )
                if r_s.returncode != 0:
                    raise RuntimeError(f"check_side_landed commit failed: {r_s.stderr}")
                y.note_valid = True
                y.stale_reason = None
                target_for_check = y
                step_desc += f" yard={y.name} missing_landing=land_shared.txt"

            elif action == "check_behind_result":
                # Prologue step: advance `main` by 1 owner commit, then run `result --json` on p03
                # (whose base is now strictly behind `main` and which overlaps p02 on `seed_a.txt`!).
                (env.project / "owner_behind16.txt").write_text("behind16\n")
                lab.git_run(env.project, ["add", "owner_behind16.txt"])
                lab.git_run(env.project, ["commit", "-qm", "owner-behind-16"])
                y = yards["p03"]
                target_for_check = y
                force_result_check = True
                step_desc += f" yard={y.name} behind_main_result"

            elif action == "land":
                cands = [
                    y
                    for y in stopped
                    if y.reviewed_commit
                    and y.note_valid
                    and not _has_extra_branch(env, y)
                    and not _has_unfinished_git(env.single_copy_dir(y.name))
                    and y.reviewed_commit == lab.git_head(env.single_copy_dir(y.name))
                ]
                if cands:
                    y = rng.choice(cands)
                    t_comm, _, t_base, _, _ = _plain_yard_files(env, y)
                    old_head = lab.git_head(y.project)
                    truth_land = (
                        _build_truth(
                            env, y, yards, foreign, t_comm, t_base, count_missing_landed=missing_landed_checks
                        )
                        if t_comm and t_base == old_head
                        else None
                    )
                    r = env.sandyard(["land", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    if r.returncode == 0:
                        if truth_land is not None:
                            judge.judge_text_comparison(
                                r.stdout, truth_land, step_desc + ":land", is_land=True, stats=stats
                            )
                        new_head = lab.git_head(y.project)
                        if new_head != old_head:
                            y.landings.append((old_head, new_head))
                        y.recorded_base = new_head
                        y.reviewed_commit = None
                        y.note_valid = True
                        y.stale_reason = None
                        step_desc += f" yard={y.name} landed"
                    else:
                        step_desc += f" yard={y.name} land_rc={r.returncode}"
                else:
                    step_desc += " no_reviewed_yard"

            elif action == "land_stale":
                # Fact 4 (`copy-KEY.json` landed/base_commit): review y, mutate without diff, then land!
                cands = [yards["p04"]] if step <= len(prologue) else [y for y in main_stopped if not _has_extra_branch(env, y)]
                y = (cands or stopped)[0]
                _clear_interrupted(env, y)
                fname = f"land_stale_{step}.txt" if step <= len(prologue) else rng.choice(FILES)
                r1 = env.run_yard(
                    y.name,
                    MERGE_YOURS_SH + f"echo ls{step} > {fname} && git add {fname} && git commit -qm ls{step}",
                    project=y.project,
                    resolve=True,
                )
                if _run_finished(r1.stderr):
                    y.note_valid = True
                    y.stale_reason = None
                    y.reviewed_commit = None
                if r1.returncode == 0:
                    rd = env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    if rd.returncode == 0 or "branch-moved" in rd.stderr:
                        y.note_valid = True
                        y.stale_reason = None
                    if rd.returncode == 0:
                        y.recorded_base = lab.git_head(y.project)
                        reviewed_head = lab.git_head(env.single_copy_dir(y.name))
                        y.reviewed_commit = reviewed_head
                        r2 = env.run_yard(
                            y.name,
                            f"echo extra{step} > extra{step}.txt && git add -A && git commit -qm ex{step}",
                            project=y.project,
                        )
                        if _run_finished(r2.stderr):
                            y.note_valid = True
                            y.stale_reason = None
                        if r2.returncode == 0:
                            old_head = lab.git_head(y.project)
                            # `land` compares ONLY the reviewed commit range `recorded_base..reviewed_head`!
                            rev_files = lab.git_diff_tree_names(
                                env.single_copy_dir(y.name), y.recorded_base, reviewed_head, owner_repo=y.project
                            )
                            truth_land = (
                                _build_truth(
                                    env, y, yards, foreign, rev_files, y.recorded_base,
                                    count_missing_landed=missing_landed_checks,
                                )
                                if rev_files and y.recorded_base == old_head
                                else None
                            )
                            rl = env.sandyard(["land", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                            if rl.returncode == 0:
                                if truth_land is not None:
                                    judge.judge_text_comparison(
                                        rl.stdout, truth_land, step_desc + ":land_stale", is_land=True, stats=stats
                                    )
                                new_head = lab.git_head(y.project)
                                if new_head != old_head:
                                    y.landings.append((old_head, new_head))
                                y.recorded_base = new_head
                                y.reviewed_commit = None
                                y.note_valid = False
                                y.stale_reason = "landed-since"
                                step_desc += f" yard={y.name} landed_stale"

            elif action == "admit":
                # Fact 5 (`copy-KEY.admitted` alone): admit a fresh untracked file into a stopped yard.
                cands = [yards["p01"]] if step <= len(prologue) else [y for y in main_stopped if y.note_valid]
                y = (cands or stopped)[0]
                admit_seq += 1
                admit_name = f"admit_{admit_seq}.txt"
                admit_bytes = f"a{admit_seq}\n".encode()
                af = y.project / admit_name
                af.write_bytes(admit_bytes)
                r = env.sandyard(["admit", "--project", str(y.project), "--yard", y.name, af.name], cwd=y.project)
                af.unlink(missing_ok=True)
                if r.returncode == 0:
                    y.has_admitted = True
                    y.admitted_files[admit_name] = admit_bytes
                    y.note_valid = False
                    y.stale_reason = "changed-since"
                    step_desc += f" yard={y.name} admitted"

            elif action == "undo":
                # Fact 3 (`copy_number` + `copy_birth` alone): MUST pick a yard with NO admitted files
                # so `undo` does not also rewrite `.admitted` (Fact 5)!
                if step <= len(prologue):
                    cands = [yards["p02"]]
                else:
                    cands = [y for y in stopped if y.note_valid and not y.has_admitted] or [
                        y for y in stopped if not y.has_admitted
                    ]
                if cands:
                    y = cands[0]
                    _clear_interrupted(env, y)
                    rcp = env.sandyard(["checkpoint", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    if rcp.returncode == 0:
                        y.has_checkpoint = True
                        rd = env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                        if rd.returncode == 0 or "branch-moved" in rd.stderr:
                            y.note_valid = True
                            y.stale_reason = None
                        ru = env.sandyard(["undo", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                        if ru.returncode == 0:
                            y.note_valid = False
                            y.stale_reason = "changed-since"
                            y.reviewed_commit = None
                            step_desc += f" yard={y.name} undone"
                else:
                    step_desc += " no_unadmitted_yard"

            elif action == "record_interrupted":
                # Fact 1 (`history.uncertain` alone): plant `.instance.new` without touching `.lock`!
                cands = [yards["p03"]] if step <= len(prologue) else [y for y in stopped if y.note_valid and not y.pre_history]
                if cands:
                    y = cands[0]
                    _clear_interrupted(env, y)
                    rd = env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    if rd.returncode == 0 or "branch-moved" in rd.stderr:
                        y.note_valid = True
                        y.stale_reason = None
                    (env.yards_dir / y.name / ".instance.new").write_text("partial")
                    y.has_interrupted_record = True
                    y.note_valid = False
                    y.stale_reason = "changed-since"
                    step_desc += f" yard={y.name} record_interrupted"
                else:
                    step_desc += " no_record_cand"

            elif action == "lock_touch":
                # Fact 2 (`.lock` ctime/text alone): touch `.lock` on pre-history yard (p05, no `instance`
                # file, so `history.uncertain` is constant before & after -> ONLY Fact 2 detects it!).
                cands = [y for y in stopped if y.pre_history and y.note_valid] or [y for y in stopped if y.pre_history]
                if not cands:
                    cands = [y for y in stopped if y.note_valid] or stopped
                y = cands[0]
                _clear_interrupted(env, y)
                if not y.pre_history:
                    inst = env.yards_dir / y.name / "instance"
                    inst.unlink(missing_ok=True)
                    y.pre_history = True
                rd = env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                if rd.returncode == 0 or "branch-moved" in rd.stderr:
                    y.note_valid = True
                    y.stale_reason = None
                lock_path = env.yards_dir / y.name / ".lock"
                if lock_path.is_file():
                    lock_path.write_text(f"recordless-{step}")
                    lock_path.write_text("")
                    y.note_valid = False
                    y.stale_reason = "changed-since"
                    step_desc += f" yard={y.name} lock_touched"

            elif action == "start_bg":
                # Start a stopped yard in the background and LEAVE IT RUNNING for the check (`runs-now`!).
                already_running = [y for y in live if y.running]
                cands = [yards["p04"]] if step <= len(prologue) else [y for y in main_stopped if y.note_valid and not _has_extra_branch(env, y)]
                if not already_running and cands:
                    y = cands[0]
                    _clear_interrupted(env, y)
                    env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    proc = env.start_background(y.name, "sleep 1800", project=y.project, resolve=True)
                    y.running = True
                    y.bg_proc = proc
                    fname = rng.choice(FILES)
                    env.sandyard(
                        ["exec", "--project", str(y.project), "--yard", y.name, "--", "/bin/sh", "-ec", f"echo bg{step} > {fname}"],
                        cwd=y.project,
                    )
                    step_desc += f" yard={y.name} running_bg file={fname}"
                else:
                    step_desc += " bg_already_active"

            elif action == "kill_bg":
                # SIGKILL a running background yard so `after_a_run` cannot refresh `.looked`.
                running_list = [y for y in live if y.running]
                if running_list:
                    y = running_list[0]
                    _kill_bg(env, y)
                    step_desc += f" yard={y.name} killed_bg"
                else:
                    # Start briefly, exec, and SIGKILL immediately.
                    cands = [y for y in main_stopped if y.note_valid and not _has_extra_branch(env, y)] or stopped
                    y = cands[0]
                    _clear_interrupted(env, y)
                    env.sandyard(["diff", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    proc = env.start_background(y.name, "sleep 1800", project=y.project, resolve=True)
                    y.running = True
                    y.bg_proc = proc
                    fname = rng.choice(FILES)
                    env.sandyard(
                        ["exec", "--project", str(y.project), "--yard", y.name, "--", "/bin/sh", "-ec", f"echo k{step} > {fname}"],
                        cwd=y.project,
                    )
                    _kill_bg(env, y)
                    step_desc += f" yard={y.name} killed_after_exec file={fname}"

            elif action == "sync":
                cands = [y for y in main_stopped if not _has_extra_branch(env, y)] or main_stopped
                if cands:
                    y = cands[0]
                    _clear_interrupted(env, y)
                    fname = rng.choice(FILES)
                    proc = env.start_background(
                        y.name,
                        MERGE_YOURS_SH
                        + "OLD=$(git rev-parse -q --verify refs/sandyard/yours/main 2>/dev/null || echo none) && "
                        + f"echo sy{step} > {fname} && git add {fname} && git commit -qm sy{step} && "
                        + 'while [ "$(git rev-parse -q --verify refs/sandyard/yours/main 2>/dev/null || echo none)" = "$OLD" ]; do sleep 0.05; done && '
                        + "(git merge -q -X ours -m merge refs/sandyard/yours/main || "
                        + "(test -f .git/MERGE_HEAD && (git add -A && git commit -qm merge-sync || git merge --abort)) || true)",
                        project=y.project,
                        resolve=True,
                    )
                    (env.project / f"owner_s{step}.txt").write_text(f"o{step}\n")
                    lab.git_run(env.project, ["add", f"owner_s{step}.txt"])
                    lab.git_run(env.project, ["commit", "-qm", f"owner-s{step}"])
                    rs = env.sandyard(["sync", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    out_b, err_b = proc.communicate(timeout=30)
                    err_s = err_b.decode("utf-8", errors="replace")
                    if _run_finished(err_s):
                        y.note_valid = True
                        y.stale_reason = None
                        if lab.git_head(env.single_copy_dir(y.name)) != y.reviewed_commit:
                            y.reviewed_commit = None
                    step_desc += f" yard={y.name} sync_rc={rs.returncode}/{proc.returncode}"

            elif action == "new_branch":
                cands = [y for y in stopped if not _has_extra_branch(env, y)]
                if cands:
                    y = rng.choice(cands)
                    _clear_interrupted(env, y)
                    r = env.run_yard(
                        y.name,
                        f"git checkout -q -b side_tmp && echo nb{step} > nb.txt && git add nb.txt && "
                        f"git commit -qm nb{step} && git checkout -q {y.branch}",
                        project=y.project,
                        resolve=True,
                    )
                    if _run_finished(r.stderr):
                        y.note_valid = True
                        y.stale_reason = None
                    if r.returncode == 0:
                        step_desc += f" yard={y.name} created_side_tmp"
                else:
                    step_desc += " all_have_extra_branch"

            elif action in ("owner_back", "owner_part", "owner_moves"):
                # Plain Git on `main` while no yard makes a step, so every look is an old one now.
                for y in yards.values():
                    if y.exists:
                        _noted_base(env, y)
                main_before = lab.git_head(env.project)
                parts = {
                    y.name: commits
                    for y in main_stopped
                    if (
                        commits := sorted(
                            lab.git_missing_commits(
                                env.single_copy_dir(y.name),
                                env.project,
                                lab.git_head(env.single_copy_dir(y.name)),
                                main_before,
                            )
                        )
                    )
                }
                is_part = {"owner_back": False, "owner_part": True}.get(action)
                if is_part is None:
                    is_part = rng.random() < 0.5
                if is_part and parts:
                    many = [name for name, commits in parts.items() if len(commits) > 1]
                    name = rng.choice(many or list(parts))
                    copy_dir = env.single_copy_dir(name)
                    head = lab.git_head(copy_dir)
                    commit = rng.choice([one for one in parts[name] if one != head] or [head])
                    lab.git_run(env.project, ["fetch", "-q", str(copy_dir), "HEAD"])
                    lab.git_run(env.project, ["reset", "-q", "--hard", commit])
                    step_desc += f" part_of={name}"
                else:
                    back = 3 if action == "owner_back" else rng.randint(1, 3)
                    lab.git_run(env.project, ["reset", "-q", "--hard", f"HEAD~{back}"])
                    step_desc += f" back={back}"
                if action == "owner_moves" and rng.random() < 0.4:
                    (env.project / f"owner_m{step}.txt").write_text(f"m{step}\n")
                    lab.git_run(env.project, ["add", f"owner_m{step}.txt"])
                    lab.git_run(env.project, ["commit", "-qm", f"owner-m{step}"])
                    step_desc += " and_on"

            elif action == "delete":
                # Never delete the sole `side` yard (p06) or pre-history yard (p05) so both stay active!
                deletable = [y for y in main_stopped if not y.pre_history]
                if len(deletable) > 2:
                    y = rng.choice(deletable)
                    _clear_interrupted(env, y)
                    rd = env.sandyard(["delete", "--force", "--project", str(y.project), "--yard", y.name], cwd=y.project)
                    if rd.returncode == 0:
                        yards[y.name] = ShadowYard(name=y.name, project=y.project, branch=y.branch, exists=False)
                        if rng.random() < 0.7:
                            fname = f"re_{step}.txt"
                            rr = env.run_yard(
                                y.name,
                                f"echo r > {fname} && git add {fname} && git commit -qm r{step}",
                                project=y.project,
                            )
                            if rr.returncode == 0:
                                ny = yards[y.name]
                                ny.exists = True
                                ny.note_valid = True
                                ny.recorded_base = lab.git_head(y.project)
                                step_desc += f" yard={y.name} deleted_and_recreated"
                        else:
                            step_desc += f" yard={y.name} deleted"

            action_counts[action] = action_counts.get(action, 0) + 1

            # Reconcile any background yard that happened to exit on its own.
            for y in yards.values():
                if y.exists and y.running and y.bg_proc is not None and y.bg_proc.poll() is not None:
                    _, err_b = y.bg_proc.communicate(timeout=5)
                    y.running = False
                    y.bg_proc = None
                    if _run_finished(err_b.decode("utf-8", errors="replace")):
                        y.note_valid = True
                        y.stale_reason = None
                    else:
                        y.note_valid = False
                        y.stale_reason = "changed-since"

            # ---- Independent plain-Git verification after EVERY step ----
            check_cands = [
                y
                for y in yards.values()
                if y.exists
                and not y.running
                and y.note_valid
                and not _has_extra_branch(env, y)
                and not _has_unfinished_git(env.single_copy_dir(y.name))
            ]
            if not check_cands:
                continue

            checker = target_for_check if (target_for_check and target_for_check in check_cands) else None
            if checker is None:
                # Prefer p06 (`side`) about 25% of the time whenever any `main` yard has landings,
                # so missing landings are checked repeatedly throughout all 200 steps!
                any_main_landings = any(y.landings for y in yards.values() if y.exists and y.branch == "main")
                p06 = yards["p06"]
                if any_main_landings and p06 in check_cands and rng.random() < 0.25:
                    checker = p06
                else:
                    up_to_date = [
                        y
                        for y in check_cands
                        if lab.git_merge_base(env.single_copy_dir(y.name), y.project, y.branch) == lab.git_head(y.project)
                    ]
                    checker = rng.choice(up_to_date) if up_to_date else rng.choice(check_cands)

            t_comm, t_uncom, t_base, t_head, t_older_extra = _plain_yard_files(env, checker)
            owner_head = lab.git_head(checker.project)

            if not force_result_check and t_comm and t_base == owner_head and not t_older_extra:
                # 1. `diff --json` + `diff` plain text (compares committed files `t_comm`):
                truth = _build_truth(
                    env, checker, yards, foreign, t_comm, t_base, count_missing_landed=missing_landed_checks
                )
                rd = env.sandyard(
                    ["diff", "--json", "--project", str(checker.project), "--yard", checker.name],
                    cwd=checker.project,
                )
                if rd.returncode == 0 or "branch-moved" in rd.stderr:
                    checker.note_valid = True
                if rd.returncode == 0:
                    judge.judge_diff_json(json.loads(rd.stdout), truth, step_desc, stats, strict_known=True)
                    checker.reviewed_commit = t_head
                    checker.recorded_base = owner_head
                    rd_txt = env.sandyard(
                        ["diff", "--project", str(checker.project), "--yard", checker.name],
                        cwd=checker.project,
                    )
                    if rd_txt.returncode != 0:
                        raise RuntimeError(f"[{step_desc}] diff text failed after diff --json: {rd_txt.stderr}")
                    judge.judge_text_comparison(rd_txt.stdout, truth, step_desc + ":diff-text", stats=stats)
                elif "branch-moved" in rd.stderr:
                    truth_all = _build_truth(
                        env, checker, yards, foreign, t_comm | t_uncom, t_base,
                        count_missing_landed=missing_landed_checks,
                    )
                    judge.judge_text_comparison(
                        rd.stderr, truth_all, step_desc + ":branch-moved", strict_known=False, stats=stats
                    )
                else:
                    raise RuntimeError(f"[{step_desc}] unexpected diff failure on {checker.name}: {rd.stderr}")

            elif t_comm or t_uncom:
                # 2. `result --json` (compares committed + uncommitted files; base strictly from plain Git!):
                own_look_was_old = _range_problem(env, checker) is not None
                rr = env.sandyard(
                    ["result", "--json", "--project", str(checker.project), "--yard", checker.name],
                    cwd=checker.project,
                )
                if rr.returncode == 0:
                    # `result` looks at its own yard first, so an old look of its own costs no answer.
                    checker.note_valid = True
                    old_own_looks += own_look_was_old
                if rr.returncode != 0:
                    raise RuntimeError(f"[{step_desc}] result --json failed on {checker.name}: {rr.stderr}")
                payload = json.loads(rr.stdout)
                res_base = payload["data"].get("base_commit")
                res_head = payload["data"].get("head_commit")
                if res_head != t_head:
                    raise judge.JudgmentError(
                        f"[{step_desc}:result] head_commit mismatch: plain-Git={t_head}, result={res_head}"
                    )
                # The base is what the agent's work continues. After a move of the owner's branch it can be a commit
                # that the branch does not have any more.
                is_taken_back = isinstance(res_base, str) and (
                    lab.git_is_ancestor(env.single_copy_dir(checker.name), res_base, t_head)
                    and not lab.git_is_ancestor(checker.project, res_base, owner_head)
                )
                if not isinstance(res_base, str) or not (
                    is_taken_back or lab.git_is_ancestor(checker.project, res_base, t_base)
                ):
                    raise judge.JudgmentError(
                        f"[{step_desc}:result] result base_commit {res_base!r} is NOT an ancestor of "
                        f"plain-Git merge-base {t_base!r} (head={t_head!r})"
                    )
                if res_base != t_base:
                    stats.older_base_overwarnings += 1
                    # Also allow target files from Sandyard's older ancestor base if Sandyard used one.
                    older_target_extra = lab.git_diff_tree_names(
                        checker.project, res_base, t_base
                    ) - (t_comm | t_uncom)
                else:
                    older_target_extra = set()
                truth = _build_truth(
                    env, checker, yards, foreign, t_comm | t_uncom, t_base,
                    count_missing_landed=missing_landed_checks,
                )
                if older_target_extra:
                    # Add any extra overlaps purely from Sandyard's older target base to `older_base_allowed_files`
                    # so over-warnings are counted while missing plain-Git overlaps still FAIL!
                    for name, other in yards.items():
                        if name == checker.name or not other.exists or other.running or not other.note_valid or _has_extra_branch(env, other):
                            continue
                        if name in truth.others and truth.others[name].status == "known":
                            oc, ou, _, _, _ = _plain_yard_files(env, other)
                            ml = lab.git_missing_landed_names(env.project, checker.branch, other.landings)
                            extra_ov = lab.path_meets(older_target_extra, oc | ou | ml) - truth.others[name].proven_files
                            truth.others[name].older_base_allowed_files |= extra_ov
                judge.judge_result_json(rr.stdout, truth, step_desc + ":result", strict_known=True, stats=stats)
                stats.checks += 1
                oy = payload["data"]["other_yards"]
                if oy == {"yards": 0, "files": 0, "not_known": 0}:
                    stats.all_clears += 1

            # 3. Judge `ls --waiting --json` regularly whenever no stopped yard has a stale note
            #    (since `ls --waiting` refreshes stale notes on stopped yards, whereas `runs-now` and
            #    `work-elsewhere` are persistent and judged directly!).
            has_refreshable_stale = any(
                (not y.note_valid) for y in yards.values() if y.exists and not y.running
            )
            want_waiting = (step in (1, 15, 17)) or (step % 15 == 0) or main_before is not None
            w_checker = (
                checker
                if not checker.pre_history
                else next((y for y in check_cands if not y.pre_history), None)
            )
            if (
                want_waiting
                and w_checker is not None
                and not has_refreshable_stale
            ):
                wc, wu, wb, _, w_older = _plain_yard_files(env, w_checker)
                if (wc or wu) and not w_older:
                    rw = env.sandyard(["ls", "--waiting", "--json"], cwd=w_checker.project)
                    if rw.returncode != 0:
                        raise RuntimeError(f"[{step_desc}] ls --waiting --json failed: {rw.stderr}")
                    listed = json.loads(rw.stdout)
                    unchecked = {row["yard"] for row in listed["not_checked"]}
                    for y in yards.values():
                        # The list looks again at whatever the owner's move has made old. Only a yard whose record
                        # the plan has damaged may stay without a look, and then it must stay unknown too.
                        if (
                            y.exists
                            and not y.running
                            and not (y.pre_history and y.name in unchecked)
                            and not _has_extra_branch(env, y)
                            and not _has_unfinished_git(env.single_copy_dir(y.name))
                            and _range_problem(env, y) is not None
                        ):
                            y.note_valid = True
                            list_looks_again += 1
                    truth_w = _build_truth(
                        env, w_checker, yards, foreign, wc | wu, wb,
                        count_missing_landed=missing_landed_checks,
                    )
                    w_copy, w_tip = env.single_copy_dir(w_checker.name), lab.git_head(w_checker.project)
                    w_head = lab.git_head(w_copy)
                    truth_w.commits = len(lab.git_missing_commits(w_copy, w_checker.project, w_head, w_tip))
                    truth_w.branch_moved = bool(
                        lab.git_missing_commits(w_copy, w_checker.project, w_tip, w_head)
                    )
                    judge.judge_waiting_json(
                        listed, truth_w, step_desc + ":waiting", strict_known=True, stats=stats
                    )

        # Clean up any leftover background yards cleanly.
        for y in yards.values():
            if y.running:
                _kill_bg(env, y)

    elapsed = round(time.monotonic() - t0, 2)
    summary = {
        "seed": seed,
        "steps": steps,
        "checks": stats.checks,
        "diff_text_checks": stats.diff_text_checks,
        "land_checks": stats.land_checks,
        "result_checks": stats.result_checks,
        "waiting_checks": stats.waiting_checks,
        "missing_landed_checks": missing_landed_checks[0],
        "rename_delete_steps": rename_delete_steps,
        "old_own_looks": old_own_looks,
        "list_looks_again": list_looks_again,
        "older_base_overwarnings": stats.older_base_overwarnings,
        "all_clears": stats.all_clears,
        "known_expected": stats.known_expected,
        "known_actual": stats.known_actual,
        "unneeded_unknown": stats.unneeded_unknown,
        "false_all_clears": 0,
        "actions": action_counts,
        "elapsed_s": elapsed,
    }
    print("PLAN_SUMMARY:", json.dumps(summary, sort_keys=True))
    if stats.checks == 0 or stats.known_actual == 0:
        raise judge.JudgmentError(f"plan did not verify enough known checks: {summary}")
    if stats.all_clears == 0:
        raise judge.JudgmentError(f"plan never observed a valid all-clear (always-unknown?): {summary}")
    if steps >= len(prologue):
        if stats.land_checks == 0 or stats.diff_text_checks == 0 or stats.waiting_checks == 0:
            raise judge.JudgmentError(f"plan missed required command checks: {summary}")
        if missing_landed_checks[0] == 0 or rename_delete_steps == 0:
            raise judge.JudgmentError(f"plan missed missing-landed or rename/delete coverage: {summary}")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True, help="Fixed RNG seed")
    parser.add_argument("--steps", type=int, default=200, help="Number of steps (default 200)")
    parser.add_argument("--yards", type=int, default=6, help="Number of yards (default 6: 5 main + 1 side)")
    parser.add_argument("--bin", dest="sandyard_bin", default=None, help="Path to sandyard binary")
    args = parser.parse_args()
    run_plan(lab.find_sandyard_bin(args.sandyard_bin), args.seed, args.steps, num_yards=args.yards)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
