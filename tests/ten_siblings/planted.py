#!/usr/bin/env python3
"""Ten real yards (+ linked worktrees + another project): planted known and unknown cases.

Verifies sibling comparison across `diff`, `diff --json`, `land`, `result --json`, and
`ls --waiting --json` using an independent plain-Git judge that never calls Sandyard's own
`compare` and never reads Sandyard's notes or metadata to compute truth.
"""

from __future__ import annotations

import argparse
from dataclasses import replace
from functools import partial
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

import judge
import lab


MUST_BE_KNOWN_CASES = [
    "baseline-all-clear-with-other-project-yard",
    "committed-uncommitted-file-vs-folder-and-linked-worktree-overlaps",
    "rename-rename-with-edit-and-delete-both-names-count",
    "reverted-change-is-not-an-overlap",
    "generated-and-lock-files-follow-owner-gitattributes-only",
    "clean-land-renews-note-and-linked-worktree-sees-missing-landing",
    "sync-agent-merge-stays-known",
    "resolve-conflict-agent-merge-stays-known",
]

EDGE_SCENES = [
    "two-worktree-copies-of-other-yard",
    "second-copy-of-asking-yard-itself",
    "changed-on-owner-branch-in-branch-moved-diff",
    "branch-has-part-of-other-yards-landing",
    "admitted-file-changed-by-agent-counts",
    "other-worktree-folder-shown-in-text-and-json",
    "ls-waiting-text-shows-unknown-yards",
    "gitignored-files-do-not-make-yard-unknown",
    "land-keeps-uncommitted-overlap-in-renewed-note",
    "owner-branch-goes-back-behind-a-yard",
    "owner-branch-gets-a-part-of-a-yard",
    "owner-branch-gets-a-part-and-goes-on",
    "landing-taken-back-with-later-work",
    "one-path-counts-once",
    "merge-by-hand-names-no-command",
]

# 13 deterministically planted causes. Two more: `partly-on-branch` has scenes of its own below, and
# `changed-during` is a transient race covered by unit tests in `src/siblings.rs`.
UNKNOWN_CAUSES = [
    ("runs-now", "runs or is in use now"),
    ("never-looked-at", "was not looked at yet"),
    ("changed-since-undo", "was used after the last look"),
    ("changed-since-admit", "was used after the last look"),
    ("landed-since", "has landed since the last look"),
    ("landing-open", "has a landing that has begun and may not have ended"),
    ("commit-gone", "continues a commit that its branch in your project does not have any more"),
    ("cut-short", "has changed more than Sandyard notes"),
    ("work-elsewhere", "has work on other branches or tags, in a stash or in further worktrees"),
    ("unfinished", "has a merge, a rebase or the like that is not finished"),
    ("cannot-be-read", "could not be read completely"),
    ("landing-gone", "has landed commits that your project does not have any more"),
    ("earlier-landing", "landed more than once before Sandyard noted what each landing changed"),
]


def must(res: lab.subprocess.CompletedProcess[str], what: str) -> str:
    if res.returncode != 0:
        raise RuntimeError(
            f"{what} failed (exit {res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def check_target(
    env: lab.Lab,
    target: str,
    truth: judge.ExpectedComparison,
    label: str,
    stats: judge.JudgeStats,
    *,
    check_waiting: bool = False,
    project: Path | None = None,
) -> None:
    proj = project or env.project
    diff_json_raw = must(
        env.sandyard(["diff", "--json", "--project", str(proj), "--yard", target], cwd=proj),
        f"{label}: diff --json {target}",
    )
    judge.judge_diff_json(json.loads(diff_json_raw), truth, f"{label}:diff-json", stats)

    diff_text = must(
        env.sandyard(["diff", "--project", str(proj), "--yard", target], cwd=proj),
        f"{label}: diff {target}",
    )
    judge.judge_text_comparison(diff_text, truth, f"{label}:diff-text", stats=stats)

    res_raw = must(
        env.sandyard(["result", "--json", "--project", str(proj), "--yard", target], cwd=proj),
        f"{label}: result --json {target}",
    )
    judge.judge_result_json(res_raw, truth, f"{label}:result-json", stats=stats)

    if check_waiting:
        wait_raw = must(
            env.sandyard(["ls", "--waiting", "--json"], cwd=proj),
            f"{label}: ls --waiting --json",
        )
        judge.judge_waiting_json(json.loads(wait_raw), truth, f"{label}:ls-waiting", stats=stats)
        wait_txt = must(
            env.sandyard(["ls", "--waiting"], cwd=proj),
            f"{label}: ls --waiting text",
        )
        judge.judge_waiting_text(wait_txt, truth, f"{label}:ls-waiting-text", stats=stats)


def run_planted(sandyard_bin: Path) -> dict[str, object]:
    print("MUST_BE_KNOWN_CASES:", ", ".join(MUST_BE_KNOWN_CASES))
    print("EDGE_SCENES:", ", ".join(EDGE_SCENES))
    stats = judge.JudgeStats()
    t0 = time.monotonic()

    # ---- Focused edge scenes (each verified against plain Git and plan records) ----
    scenes_passed = _run_edge_scenes(sandyard_bin, stats)

    with lab.Lab(
        sandyard_bin,
        with_side_worktree=True,
        with_land_worktree=True,
        with_other_project=True,
    ) as env:
        assert env.side_wt is not None and env.land_wt is not None and env.other_project is not None
        ten = [f"y{i:02d}" for i in range(1, 11)]
        foreign = "foreign-yard"
        forbidden_base = set(ten) | {
            foreign,
            "ov.txt",
            "uncom.txt",
            "box",
            "box/inside.txt",
            "side_ov.txt",
            "landed_shared.txt",
            "seed_a.txt",
            "seed_a_moved.txt",
        }

        # Seed the foreign project yard with overlapping filenames from the main project.
        must(
            env.run_yard(
                foreign,
                "echo f > ov.txt && echo f > only01.txt && echo f > sync_f.txt && "
                "echo f > landed_shared.txt && echo f > seed_a.txt && "
                "git add -A && git commit -qm foreign",
                project=env.other_project,
            ),
            "setup foreign-yard",
        )

        # Create 10 real yards of the main project:
        # y01: disjoint clean target on main (`only01.txt`)
        # y02: overlap target on main (`ov.txt`, `uncom.txt`, `box`, `side_ov.txt`)
        # y03: committed overlap (`ov.txt`) + uncommitted overlap (`uncom.txt`) + folder-vs-file (`box/inside.txt`)
        # y04: planted unknown-cause yard on main (`only04.txt`)
        # y05..y08: clean known yards on main (`only05.txt` .. `only08.txt`)
        # y09: clean known yard in linked worktree `side-wt` (branch `side`, `side_ov.txt`)
        # y10: dedicated landing yard in linked worktree `land-wt` (branch `land-br`, `only10.txt`)
        setup_scripts = {
            "y01": "echo 1 > only01.txt && git add -A && git commit -qm y01",
            "y02": (
                "echo 2 > ov.txt && echo 2 > uncom.txt && echo 2 > box && echo 2 > side_ov.txt && "
                "git add -A && git commit -qm y02"
            ),
            "y03": (
                "echo 3 > ov.txt && mkdir -p box && echo 3 > box/inside.txt && "
                "git add -A && git commit -qm y03 && echo u > uncom.txt"
            ),
            "y04": "echo 4 > only04.txt && git add -A && git commit -qm y04",
            "y05": "echo 5 > only05.txt && git add -A && git commit -qm y05",
            "y06": "echo 6 > only06.txt && git add -A && git commit -qm y06",
            "y07": "echo 7 > only07.txt && git add -A && git commit -qm y07",
            "y08": "echo 8 > only08.txt && git add -A && git commit -qm y08",
        }
        for name, script in setup_scripts.items():
            must(env.run_yard(name, script), f"setup {name}")
        must(
            env.run_yard(
                "y09",
                "echo 9 > side_ov.txt && git add -A && git commit -qm y09",
                project=env.side_wt,
            ),
            "setup y09 in side-wt",
        )
        must(
            env.run_yard(
                "y10",
                "echo 10 > only10.txt && git add -A && git commit -qm y10",
                project=env.land_wt,
            ),
            "setup y10 in land-wt",
        )

        # ---- Known case 1: Baseline all-clear (including `land` all-clear on y10!) ----
        others_y01 = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y01"}
        truth_y01_clean = judge.ExpectedComparison(
            target_yard="y01",
            others=others_y01,
            other_project_yards={foreign},
            forbidden_in_result=forbidden_base - {"y01"},
        )
        check_target(env, "y01", truth_y01_clean, "known:baseline-all-clear", stats, check_waiting=True)

        must(env.sandyard(["diff", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt), "diff y10 clean")
        land_clean = must(
            env.sandyard(["land", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt),
            "land y10 clean",
        )
        truth_y10_clean = judge.ExpectedComparison(
            target_yard="y10",
            others={y: judge.ExpectedOther(y, "known") for y in ten if y != "y10"},
            other_project_yards={foreign},
        )
        judge.judge_text_comparison(land_clean, truth_y10_clean, "known:baseline-all-clear:land", is_land=True, stats=stats)
        print("PASS known:baseline-all-clear")

        # ---- Known case 2: Committed + uncommitted + file-vs-folder + linked worktree overlaps ----
        others_y02 = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y02"}
        others_y02["y03"] = judge.ExpectedOther(
            "y03",
            "known",
            proven_files={"ov.txt", "uncom.txt", "box"},
            proven_committed={"ov.txt", "box"},
            proven_uncommitted={"uncom.txt"},
            proven_landed=set(),
        )
        others_y02["y09"] = judge.ExpectedOther(
            "y09",
            "known",
            proven_files={"side_ov.txt"},
            proven_committed={"side_ov.txt"},
            proven_uncommitted=set(),
            proven_landed=set(),
        )
        truth_y02_overlaps = judge.ExpectedComparison(
            target_yard="y02",
            others=others_y02,
            other_project_yards={foreign},
            forbidden_in_result=forbidden_base - {"y02"},
        )
        check_target(env, "y02", truth_y02_overlaps, "known:multi-overlaps", stats, check_waiting=True)
        print("PASS known:multi-overlaps")

        # ---- Known case 3: Rename (pure + with edit) and delete — BOTH old and new names count ----
        must(
            env.run_yard(
                "y05",
                "git mv seed_a.txt seed_a_moved.txt && "
                "git mv seed_b.txt seed_b_moved.txt && echo edited >> seed_b_moved.txt && "
                "git rm -q seed_c.txt && git add -A && git commit -qm rename-del",
            ),
            "y05 rename + rename-edit + delete",
        )
        must(
            env.run_yard(
                "y06",
                "echo change-a >> seed_a.txt && echo change-b >> seed_b.txt && "
                "echo change-c >> seed_c.txt && git add -A && git commit -qm touch-old-names",
            ),
            "y06 touch old names",
        )
        must(
            env.run_yard(
                "y07",
                "echo new-a > seed_a_moved.txt && echo new-b > seed_b_moved.txt && "
                "git add -A && git commit -qm touch-new-names",
            ),
            "y07 touch new names",
        )
        # y06 MUST see y05 on ALL THREE old names (`seed_a.txt`, `seed_b.txt`, `seed_c.txt`)!
        others_y06 = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y06"}
        others_y06["y05"] = judge.ExpectedOther(
            "y05",
            "known",
            proven_files={"seed_a.txt", "seed_b.txt", "seed_c.txt"},
            proven_committed={"seed_a.txt", "seed_b.txt", "seed_c.txt"},
            proven_uncommitted=set(),
            proven_landed=set(),
        )
        check_target(
            env,
            "y06",
            judge.ExpectedComparison(
                target_yard="y06",
                others=others_y06,
                other_project_yards={foreign},
                forbidden_in_result=forbidden_base - {"y06"},
            ),
            "known:rename-delete-old-names",
            stats,
            check_waiting=True,
        )
        # y07 MUST see y05 on BOTH new names (`seed_a_moved.txt`, `seed_b_moved.txt`)!
        others_y07 = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y07"}
        others_y07["y05"] = judge.ExpectedOther(
            "y05",
            "known",
            proven_files={"seed_a_moved.txt", "seed_b_moved.txt"},
            proven_committed={"seed_a_moved.txt", "seed_b_moved.txt"},
            proven_uncommitted=set(),
            proven_landed=set(),
        )
        check_target(
            env,
            "y07",
            judge.ExpectedComparison(
                target_yard="y07",
                others=others_y07,
                other_project_yards={foreign},
                forbidden_in_result=forbidden_base - {"y07"},
            ),
            "known:rename-new-names",
            stats,
            check_waiting=True,
        )
        # Also verify `land` on y10 when touching a renamed old name (`seed_a.txt`)!
        must(
            env.run_yard("y10", "echo l > seed_a.txt && git add seed_a.txt && git commit -qm land-old-name", project=env.land_wt),
            "y10 touch seed_a.txt",
        )
        must(env.sandyard(["diff", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt), "diff y10 seed_a")
        land_ren = must(
            env.sandyard(["land", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt),
            "land y10 seed_a",
        )
        others_y10_ren = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y10"}
        others_y10_ren["y05"] = judge.ExpectedOther("y05", "known", proven_files={"seed_a.txt"})
        others_y10_ren["y06"] = judge.ExpectedOther("y06", "known", proven_files={"seed_a.txt"})
        judge.judge_text_comparison(
            land_ren,
            judge.ExpectedComparison(target_yard="y10", others=others_y10_ren, other_project_yards={foreign}),
            "known:rename-old-name:land",
            is_land=True,
            stats=stats,
        )
        # Clean y05, y06, y07 back to disjoint files, and reset land-wt + y10 so seed_a.txt isn't a missing landing later.
        must(env.run_yard("y05", "git reset -q --hard HEAD~1"), "reset y05")
        must(env.run_yard("y06", "git reset -q --hard HEAD~1"), "reset y06")
        must(env.run_yard("y07", "git reset -q --hard HEAD~1"), "reset y07")
        lab.git_run(env.land_wt, ["reset", "-q", "--hard", env.base_commit])
        must(env.sandyard(["delete", "--force", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt), "del y10")
        must(
            env.run_yard("y10", "echo 10 > only10.txt && git add -A && git commit -qm y10", project=env.land_wt),
            "recreate y10",
        )
        print("PASS known:rename-rename-with-edit-and-delete-both-names-count")

        # ---- Known case 4: Reverted change in y05 is NOT reported as an overlap ----
        must(
            env.run_yard(
                "y05",
                "echo tmp > only01.txt && git add only01.txt && git commit -qm add && "
                "git rm -q only01.txt && git commit -qm revert",
            ),
            "y05 revert only01.txt",
        )
        check_target(env, "y01", truth_y01_clean, "known:reverted-not-overlap", stats)
        print("PASS known:reverted-not-overlap")

        # ---- Known case 5: Generated/lock files obey ONLY owner `.gitattributes` ----
        must(
            env.run_yard(
                "y06",
                "echo lock > yarn.lock && printf '* linguist-generated\\n' > .gitattributes && "
                "git add -A && git commit -qm y06-lock",
            ),
            "y06 lock + hostile gitattributes",
        )
        must(
            env.run_yard(
                "y08",
                "echo lock2 > yarn.lock && echo a > only08.txt && git add -A && git commit -qm y08-lock",
            ),
            "y08 lock overlap",
        )
        y08_diff = must(env.sandyard(["diff", "--yard", "y08"]), "diff y08 lock")
        if 'Lock or generated (1): "yarn.lock"' not in y08_diff:
            raise judge.JudgmentError(f"expected yarn.lock on Lock or generated line:\n{y08_diff}")
        must(env.run_yard("y06", "git rm -q yarn.lock .gitattributes && git commit -qm clean6"), "clean y06")
        must(env.run_yard("y08", "git rm -q yarn.lock && git commit -qm clean8"), "clean y08")
        print("PASS known:generated-lock-owner-only")

        # ---- Plant EVERY cause of "not known" on y04: ALONE (y01), BESIDE OVERLAP (y02), AND IN `land` (y10) ----
        land_seq = 0

        def verify_cause(cause_name: str, json_reason: str, text_reason: str) -> None:
            nonlocal land_seq
            persistent_waiting = json_reason in (
                "runs-now",
                "landing-open",
                "cut-short",
                "work-elsewhere",
                "unfinished",
                "landing-gone",
                "earlier-landing",
            )
            # `commit-gone` is not among them: the list looks again then, see the scenes of moved branches.

            # 1. Alone (disjoint target y01): MUST NOT say "No other yard changed these files."
            o1 = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y01"}
            o1["y04"] = judge.ExpectedOther(
                "y04",
                "unknown",
                expected_reasons={json_reason},
                expected_text_reasons={text_reason},
            )
            t1 = judge.ExpectedComparison(
                target_yard="y01",
                others=o1,
                other_project_yards={foreign},
                forbidden_in_result=forbidden_base - {"y01"},
            )
            check_target(env, "y01", t1, f"alone:{cause_name}", stats, check_waiting=persistent_waiting)

            # 2. Beside known overlaps (target y02 overlapping y03 and y09):
            o2 = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y02"}
            o2["y03"] = judge.ExpectedOther(
                "y03",
                "known",
                proven_files={"ov.txt", "uncom.txt", "box"},
                proven_committed={"ov.txt", "box"},
                proven_uncommitted={"uncom.txt"},
                proven_landed=set(),
            )
            o2["y09"] = judge.ExpectedOther(
                "y09",
                "known",
                proven_files={"side_ov.txt"},
                proven_committed={"side_ov.txt"},
                proven_uncommitted=set(),
                proven_landed=set(),
            )
            o2["y04"] = judge.ExpectedOther(
                "y04",
                "unknown",
                expected_reasons={json_reason},
                expected_text_reasons={text_reason},
            )
            t2 = judge.ExpectedComparison(
                target_yard="y02",
                others=o2,
                other_project_yards={foreign},
                forbidden_in_result=forbidden_base - {"y02"},
            )
            check_target(env, "y02", t2, f"beside:{cause_name}", stats, check_waiting=persistent_waiting)

            # 3. `land` on y10 (disjoint file on land-wt): MUST warn about y04 with exact reason and NEVER say all-clear!
            land_seq += 1
            lf = f"land_cause_{land_seq}.txt"
            must(
                env.run_yard("y10", f"echo {land_seq} > {lf} && git add {lf} && git commit -qm lc{land_seq}", project=env.land_wt),
                f"y10 commit for {cause_name}",
            )
            must(env.sandyard(["diff", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt), f"diff y10 for {cause_name}")
            land_out = must(
                env.sandyard(["land", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt),
                f"land y10 during {cause_name}",
            )
            o10 = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y10"}
            o10["y04"] = judge.ExpectedOther(
                "y04",
                "unknown",
                expected_reasons={json_reason},
                expected_text_reasons={text_reason},
            )
            judge.judge_text_comparison(
                land_out,
                judge.ExpectedComparison(target_yard="y10", others=o10, other_project_yards={foreign}),
                f"land:{cause_name}",
                is_land=True,
                stats=stats,
            )
            print(f"PASS cause:{cause_name} (alone + beside overlap + land)")

        # Cause 1: runs-now
        bg = env.start_background("y04", "sleep 120")
        try:
            verify_cause("runs-now", "runs-now", "runs or is in use now")
        finally:
            must(env.sandyard(["stop", "--yard", "y04"]), "stop y04")
            bg.wait(timeout=30)
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after runs-now")

        # Cause 2: never-looked-at
        env.copy_note_file("y04").unlink()
        verify_cause("never-looked-at", "never-looked-at", "was not looked at yet")
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after never-looked-at")

        # Cause 3a: changed-since (undo — runs BEFORE admit so y04 has NO `.admitted` file; isolates Fact 3!)
        must(env.sandyard(["checkpoint", "--yard", "y04"]), "checkpoint y04")
        must(env.sandyard(["diff", "--yard", "y04"]), "diff y04 before undo")
        must(env.sandyard(["undo", "--yard", "y04"]), "undo y04")
        verify_cause("changed-since-undo", "changed-since", "was used after the last look")
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after undo")

        # Cause 3b: changed-since (admit — isolates Fact 5!)
        admit_file = env.project / "admit_secret.txt"
        admit_file.write_text("admitted\n")
        must(env.sandyard(["admit", "--yard", "y04", "admit_secret.txt"]), "admit y04")
        verify_cause("changed-since-admit", "changed-since", "was used after the last look")
        admit_file.unlink()
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after admit")

        # Cause 4: landing-open (interrupted landing before merge)
        meta_path = env.copy_meta_file("y04")
        orig_meta = meta_path.read_text()
        meta_obj = json.loads(orig_meta)
        meta_obj["landing_started"] = "1" * 40
        meta_path.write_text(json.dumps(meta_obj))
        try:
            verify_cause("landing-open", "landing-open", "has a landing that has begun and may not have ended")
        finally:
            meta_path.write_text(orig_meta)

        # Cause 5: cut-short (> 2000 uncommitted files)
        must(
            env.run_yard(
                "y04",
                "mkdir -p bulk && python3 -c \"import pathlib; [pathlib.Path(f'bulk/f{i:04d}').write_text('x') for i in range(2010)]\"",
            ),
            "y04 cut-short bulk files",
        )
        verify_cause("cut-short", "cut-short", "has changed more than Sandyard notes")
        must(env.run_yard("y04", "rm -rf bulk"), "clean y04 bulk")
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after cut-short")

        # Cause 6: work-elsewhere (unmerged branch)
        must(
            env.run_yard(
                "y04",
                "git checkout -q -b aside && echo aside > aside.txt && git add aside.txt && "
                "git commit -qm aside && git checkout -q main",
            ),
            "y04 work-elsewhere",
        )
        verify_cause(
            "work-elsewhere",
            "work-elsewhere",
            "has work on other branches or tags, in a stash or in further worktrees",
        )
        must(env.run_yard("y04", "git branch -D -q aside"), "clean y04 aside")
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after work-elsewhere")

        # Cause 7: unfinished (in-progress merge conflict)
        must(
            env.run_yard(
                "y04",
                "git checkout -q -b cbranch HEAD~1 && echo c1 > conflict.txt && git add conflict.txt && "
                "git commit -qm c1 && git checkout -q main && echo c2 > conflict.txt && git add conflict.txt && "
                "git commit -qm c2 && (git merge -q cbranch || test -f .git/MERGE_HEAD)",
            ),
            "y04 unfinished merge",
        )
        verify_cause("unfinished", "unfinished", "has a merge, a rebase or the like that is not finished")
        must(
            env.run_yard("y04", "git merge --abort && git branch -D -q cbranch && git reset -q --hard HEAD~1"),
            "clean y04 unfinished",
        )
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after unfinished")

        # Cause 8: cannot-be-read (corrupted note)
        env.copy_note_file("y04").write_text("{broken")
        verify_cause("cannot-be-read", "cannot-be-read", "could not be read completely")
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after cannot-be-read")

        # Cause 9: earlier-landing (`has_all_landings: false`)
        note_path = env.copy_note_file("y04")
        note_obj = json.loads(note_path.read_text())
        note_obj["has_all_landings"] = False
        note_path.write_text(json.dumps(note_obj))
        verify_cause(
            "earlier-landing",
            "earlier-landing",
            "landed more than once before Sandyard noted what each landing changed",
        )
        note_path.unlink()
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after earlier-landing")

        # Cause 10: landing-gone (REAL dropped landing: land y04 onto main, reset main back, prune unreachable commit!)
        must(env.run_yard("y04", "echo lg > lg_drop.txt && git add lg_drop.txt && git commit -qm lg"), "y04 lg")
        must(env.sandyard(["diff", "--yard", "y04"]), "diff y04 before real landing-gone")
        must(env.sandyard(["land", "--yard", "y04"]), "land y04 before reset+gc")
        lab.git_run(env.project, ["reset", "-q", "--hard", env.base_commit])
        lab.git_run(env.project, ["reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"])
        lab.git_run(env.project, ["gc", "-q", "--prune=now"])
        verify_cause(
            "landing-gone",
            "landing-gone",
            "has landed commits that your project does not have any more",
        )
        # Recreate y04 cleanly at base_commit so subsequent causes have a clean landing history.
        must(env.sandyard(["delete", "--force", "--yard", "y04"]), "delete y04 after landing-gone")
        must(env.run_yard("y04", "echo 4 > only04.txt && git add -A && git commit -qm y04"), "recreate y04")

        # Cause 11: commit-gone (`work.from` not on yard's branch after rewind)
        must(
            env.run_yard(
                "y04",
                "echo rw1 > rw1.txt && git add rw1.txt && git commit -qm rw1 && "
                "echo rw2 > rw2.txt && git add rw2.txt && git commit -qm rw2",
            ),
            "y04 rw1+rw2",
        )
        y04_copy = env.copy_dir_for("y04")
        rw1 = lab.git_run(y04_copy, ["rev-parse", "HEAD~1"]).stdout.decode().strip()
        lab.git_run(env.project, ["fetch", "-q", str(y04_copy), "HEAD"])
        lab.git_run(env.project, ["reset", "-q", "--hard", rw1])
        must(env.sandyard(["result", "--yard", "y04"]), "result y04 at rw1")
        lab.git_run(env.project, ["reset", "-q", "--hard", env.base_commit])
        verify_cause(
            "commit-gone",
            "commit-gone",
            "continues a commit that its branch in your project does not have any more",
        )
        must(env.sandyard(["diff", "--yard", "y04"]), "restore y04 after commit-gone")

        # ---- Known case 6: Clean land renews note AND linked worktree sees missing landing! ----
        # y05 commits `landed_shared.txt`, diffs, and lands cleanly onto `main`!
        must(
            env.run_yard("y05", "echo ls > landed_shared.txt && git add landed_shared.txt && git commit -qm ls5"),
            "y05 landed_shared.txt",
        )
        must(env.sandyard(["diff", "--yard", "y05"]), "diff y05 before clean land")
        must(env.sandyard(["land", "--yard", "y05"]), "clean land y05 onto main")

        # 6a. On `side-wt` (branch `side`, which LACKS `main`'s landing!), y09 touches `landed_shared.txt`:
        # MUST see y05 as KNOWN with `landed_shared.txt` tagged `(landed, missing from this branch)`!
        must(
            env.run_yard(
                "y09",
                "echo s9 > landed_shared.txt && git add landed_shared.txt && git commit -qm side-landed",
                project=env.side_wt,
            ),
            "y09 touch landed_shared.txt on side-wt",
        )
        o_side_landed = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y09"}
        o_side_landed["y02"] = judge.ExpectedOther(
            "y02",
            "known",
            proven_files={"side_ov.txt"},
            proven_committed={"side_ov.txt"},
            proven_uncommitted=set(),
            proven_landed=set(),
        )
        o_side_landed["y05"] = judge.ExpectedOther(
            "y05",
            "known",
            proven_files={"landed_shared.txt"},
            proven_committed=set(),
            proven_uncommitted=set(),
            proven_landed={"landed_shared.txt"},
        )
        t_side_landed = judge.ExpectedComparison(
            target_yard="y09",
            others=o_side_landed,
            other_project_yards={foreign},
            forbidden_in_result=forbidden_base - {"y09"},
        )
        check_target(
            env,
            "y09",
            t_side_landed,
            "known:clean-land-linked-worktree-missing-landing",
            stats,
            check_waiting=True,
            project=env.side_wt,
        )
        # Also verify `land` on y09 (side-wt) warns about y05's missing landing (`landed, missing from this branch`)!
        land_y09 = must(
            env.sandyard(["land", "--project", str(env.side_wt), "--yard", "y09"], cwd=env.side_wt),
            "land y09 on side-wt",
        )
        judge.judge_text_comparison(
            land_y09,
            t_side_landed,
            "known:clean-land-linked-worktree-missing-landing:land",
            is_land=True,
            stats=stats,
        )

        # 6b. On `main` (which HAS y05's landing!), a fresh yard y06 from current main sees y05 as KNOWN & disjoint!
        must(env.sandyard(["delete", "--force", "--yard", "y06"]), "delete y06 for post-land check")
        must(
            env.run_yard("y06", "echo 6 > landed_shared.txt && git add landed_shared.txt && git commit -qm y06-post-land"),
            "y06 post-land on main",
        )
        o_y06_post = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y06"}
        # y09 landed `landed_shared.txt` on `side` (NOT on `main`!), so y06 on `main` sees y09's missing landing!
        o_y06_post["y09"] = judge.ExpectedOther(
            "y09",
            "known",
            proven_files={"landed_shared.txt"},
            proven_committed=set(),
            proven_uncommitted=set(),
            proven_landed={"landed_shared.txt"},
        )
        check_target(
            env,
            "y06",
            judge.ExpectedComparison(
                target_yard="y06",
                others=o_y06_post,
                other_project_yards={foreign},
                forbidden_in_result=forbidden_base - {"y06"},
            ),
            "known:clean-land-renews-note-and-cross-branch-landing",
            stats,
            check_waiting=True,
        )

        # 6c. Behind-main `result --json` check on y02 (whose base is behind main's tip after y05 landed!):
        # Catches any `result` bug that corrupts `base_commit` when the owner's branch moved!
        res_y02_behind = must(env.sandyard(["result", "--json", "--yard", "y02"]), "result y02 behind main")
        o_y02_behind = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y02"}
        o_y02_behind["y03"] = judge.ExpectedOther("y03", "known", proven_files={"ov.txt", "uncom.txt", "box"})
        o_y02_behind["y09"] = judge.ExpectedOther("y09", "known", proven_files={"side_ov.txt"})
        judge.judge_result_json(
            res_y02_behind,
            judge.ExpectedComparison(
                target_yard="y02",
                others=o_y02_behind,
                other_project_yards={foreign},
                forbidden_in_result=forbidden_base - {"y02"},
            ),
            "known:result-behind-moved-main",
            stats=stats,
        )
        print("PASS known:clean-land-renews-note-and-linked-worktree-sees-missing-landing")

        # ---- Cause 12: landed-since (ALONE on y10 + BESIDE OVERLAP on y06 + in `land` on y10!) ----
        must(env.run_yard("y04", "echo l0 > landed04.txt && git add landed04.txt && git commit -qm l0", resolve=True), "y04 l0")
        must(env.sandyard(["diff", "--yard", "y04"]), "diff y04 before unrenewed land")
        must(env.run_yard("y04", "echo l1 > later04.txt && git add later04.txt && git commit -qm l1"), "y04 later")
        must(env.sandyard(["land", "--yard", "y04"]), "land y04 unrenewed")

        # 12a. ALONE on y10 (land-wt, disjoint file `ls_alone.txt`):
        must(
            env.run_yard("y10", "echo a > ls_alone.txt && git add ls_alone.txt && git commit -qm lsa", project=env.land_wt),
            "y10 ls_alone",
        )
        o_y10_ls = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y10"}
        o_y10_ls["y04"] = judge.ExpectedOther(
            "y04",
            "unknown",
            expected_reasons={"landed-since"},
            expected_text_reasons={"has landed since the last look"},
        )
        t_y10_ls = judge.ExpectedComparison(
            target_yard="y10",
            others=o_y10_ls,
            other_project_yards={foreign},
            forbidden_in_result=forbidden_base - {"y10"},
        )
        check_target(env, "y10", t_y10_ls, "alone:landed-since", stats, project=env.land_wt)
        land_y10_ls = must(
            env.sandyard(["land", "--project", str(env.land_wt), "--yard", "y10"], cwd=env.land_wt),
            "land y10 during landed-since",
        )
        judge.judge_text_comparison(land_y10_ls, t_y10_ls, "land:landed-since", is_land=True, stats=stats)

        # 12b. BESIDE OVERLAP on y09 (side-wt, overlapping y02 on side_ov.txt and y05 on landed_shared.txt):
        must(
            env.run_yard("y09", "echo s9b > landed_shared.txt && git add landed_shared.txt && git commit -qm s9b", project=env.side_wt),
            "y09 s9b for beside landed-since",
        )
        o_y09_ls = {y: judge.ExpectedOther(y, "known") for y in ten if y != "y09"}
        o_y09_ls["y05"] = judge.ExpectedOther("y05", "known", proven_files={"landed_shared.txt"})
        o_y09_ls["y06"] = judge.ExpectedOther("y06", "known", proven_files={"landed_shared.txt"})
        o_y09_ls["y04"] = judge.ExpectedOther(
            "y04",
            "unknown",
            expected_reasons={"landed-since"},
            expected_text_reasons={"has landed since the last look"},
        )
        check_target(
            env,
            "y09",
            judge.ExpectedComparison(
                target_yard="y09",
                others=o_y09_ls,
                other_project_yards={foreign},
                forbidden_in_result=forbidden_base - {"y09"},
            ),
            "beside:landed-since",
            stats,
            project=env.side_wt,
        )
        print("PASS cause:landed-since (alone + beside overlap + land)")

        # ---- Known cases 7 & 8: sync merge AND --resolve conflict merge stay KNOWN ----
        must(env.sandyard(["diff", "--yard", "y04"]), "refresh y04 after landed-since")
        bg_sync = env.start_background(
            "y07",
            "echo s > sync_f.txt && git add sync_f.txt && git commit -qm s7 && "
            "while ! git rev-parse -q --verify refs/sandyard/yours/main >/dev/null 2>&1; do sleep 0.05; done && "
            "git merge -q -m merge refs/sandyard/yours/main",
            resolve=True,
        )
        must(env.run_yard("y05", "echo m > from5.txt && git add from5.txt && git commit -qm m5", resolve=True), "y05 m5")
        must(env.sandyard(["diff", "--yard", "y05"]), "diff y05")
        must(env.sandyard(["land", "--yard", "y05"]), "land y05")
        must(env.sandyard(["sync", "--yard", "y07"]), "sync y07")
        out_b, err_b = bg_sync.communicate(timeout=30)
        if bg_sync.returncode != 0:
            raise RuntimeError(f"bg_sync y07 failed: {out_b.decode()}{err_b.decode()}")

        (env.project / "res_conflict.txt").write_text("owner\n")
        lab.git_run(env.project, ["add", "res_conflict.txt"])
        lab.git_run(env.project, ["commit", "-qm", "owner conflict"])
        must(
            env.run_yard(
                "y08",
                "echo b8 > res_conflict.txt && echo r8 > res_f.txt && git add -A && git commit -qm b8",
                resolve=True,
            ),
            "y08 setup before resolve",
        )
        (env.project / "res_conflict.txt").write_text("owner-2\n")
        lab.git_run(env.project, ["add", "res_conflict.txt"])
        lab.git_run(env.project, ["commit", "-qm", "owner conflict 2"])
        must(
            env.run_yard(
                "y08",
                "git rev-parse -q --verify yours/main >/dev/null && "
                "(git merge -q -m merge yours/main || "
                "(test -f .git/MERGE_HEAD && echo settled > res_conflict.txt && git add res_conflict.txt && git commit -qm settled))",
                resolve=True,
            ),
            "y08 resolve conflict merge",
        )

        must(env.sandyard(["delete", "--force", "--yard", "y06"]), "delete y06 for sync+resolve")
        must(
            env.run_yard("y06", "echo 6 > sync_f.txt && echo 6 > res_f.txt && git add -A && git commit -qm y06-sr"),
            "y06 sync+resolve target",
        )
        diff_y06 = json.loads(must(env.sandyard(["diff", "--json", "--yard", "y06"]), "diff --json y06"))
        by_y = {e["yard"]: e for e in diff_y06["other_yards"]["others"]}
        for yname, fname in (("y07", "sync_f.txt"), ("y08", "res_f.txt")):
            if yname not in by_y:
                raise judge.JudgmentError(f"missing {yname} after sync/--resolve merge: {diff_y06}")
            if by_y[yname]["unknown"] is not None:
                raise judge.JudgmentError(f"{yname} MUST be known after agent merge, got: {by_y[yname]}")
            if fname not in by_y[yname]["committed"]:
                raise judge.JudgmentError(f"{yname} missing {fname}: {by_y[yname]}")
        print("PASS known:sync-and-resolve-agent-merges")

    elapsed = round(time.monotonic() - t0, 2)
    summary = {
        "checks": stats.checks,
        "diff_text_checks": stats.diff_text_checks,
        "land_checks": stats.land_checks,
        "result_checks": stats.result_checks,
        "waiting_checks": stats.waiting_checks,
        "waiting_text_checks": stats.waiting_text_checks,
        "edge_scenes": scenes_passed,
        "all_clears": stats.all_clears,
        "known_expected": stats.known_expected,
        "known_actual": stats.known_actual,
        "unneeded_unknown": stats.unneeded_unknown,
        "elapsed_s": elapsed,
    }
    print("PLANTED_SUMMARY:", json.dumps(summary, sort_keys=True))
    if (
        stats.known_actual == 0
        or stats.all_clears == 0
        or stats.unneeded_unknown > 0
        or stats.land_checks < 13
        or scenes_passed != len(EDGE_SCENES)
    ):
        raise judge.JudgmentError(f"planted gate failed: {summary}")
    return summary


def _run_edge_scenes(sandyard_bin: Path, stats: judge.JudgeStats) -> int:
    """Play all focused edge scenes, each judged strictly against plain Git and plan records."""
    passed = 0

    # Scene 1 (firstcopy): a yard with copies in two worktrees must have BOTH copies read.
    with lab.Lab(sandyard_bin, with_side_worktree=True, with_other_project=False) as env:
        assert env.side_wt is not None
        must(env.run_yard("sib-a", "echo a1 >> x1.txt && git add -A && git commit -qm a1"), "s1 sib-a main")
        must(
            env.run_yard("sib-a", "echo a2 >> x2.txt && git add -A && git commit -qm a2", project=env.side_wt),
            "s1 sib-a side",
        )
        # Running `sib-a` in `side` advanced `sib-a`'s yard-level run record, so refresh `sib-a`'s main
        # copy note so both copies of `sib-a` are known simultaneously.
        must(env.sandyard(["diff", "--project", str(env.project), "--yard", "sib-a"], cwd=env.project), "s1 refresh sib-a main")
        must(env.run_yard("sib-b1", "echo b1 >> x1.txt && git add -A && git commit -qm b1"), "s1 sib-b1")
        must(env.run_yard("sib-b2", "echo b2 >> x2.txt && git add -A && git commit -qm b2"), "s1 sib-b2")
        t_b1 = judge.ExpectedComparison(
            target_yard="sib-b1",
            target_worktree=str(env.project),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a", "known", proven_files={"x1.txt"}, expected_worktree=str(env.project)
                ),
                "sib-b2": judge.ExpectedOther("sib-b2", "known"),
            },
            forbidden_in_result={"sib-a", "sib-b2", "x1.txt", "x2.txt"},
        )
        check_target(env, "sib-b1", t_b1, "scene:two-worktree-copies-of-other-yard:b1", stats)
        t_b2 = judge.ExpectedComparison(
            target_yard="sib-b2",
            target_worktree=str(env.project),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a", "known", proven_files={"x2.txt"}, expected_worktree=str(env.side_wt)
                ),
                "sib-b1": judge.ExpectedOther("sib-b1", "known"),
            },
            forbidden_in_result={"sib-a", "sib-b1", "x1.txt", "x2.txt"},
        )
        check_target(env, "sib-b2", t_b2, "scene:two-worktree-copies-of-other-yard:b2", stats)
        print(
            "PASS scene:two-worktree-copies-of-other-yard — "
            "both worktree copies of yard sib-a are read and attributed to their worktrees"
        )
        passed += 1

    # Scene 2 (samecopy): the second copy of the asking yard itself (in another worktree) must be compared.
    with lab.Lab(sandyard_bin, with_side_worktree=True, with_other_project=False) as env:
        assert env.side_wt is not None
        must(
            env.run_yard("sib-a", "echo s >> x.txt && git add -A && git commit -qm as", project=env.side_wt),
            "s2 sib-a side",
        )
        # Immediately after side runs (before main runs), asking for main's result must refuse.
        r_wrong_wt = env.sandyard(
            ["result", "--json", "--project", str(env.project), "--yard", "sib-a"],
            cwd=env.project,
        )
        try:
            wrong_wt_payload = json.loads(r_wrong_wt.stdout)
        except json.JSONDecodeError as exc:
            raise judge.JudgmentError(
                f"[scene:second-copy-of-asking-yard-itself] expected JSON refusal before main runs, "
                f"got rc={r_wrong_wt.returncode} stdout={r_wrong_wt.stdout!r} "
                f"stderr={r_wrong_wt.stderr!r}: {exc}"
            ) from exc
        wrong_wt_err = wrong_wt_payload.get("error") or {}
        if (
            r_wrong_wt.returncode == 0
            or wrong_wt_err.get("code") != "unsupported-project"
            or "The last run of this yard was in another worktree"
            not in (wrong_wt_err.get("message") or "")
        ):
            raise judge.JudgmentError(
                f"[scene:second-copy-of-asking-yard-itself] expected wrong-worktree refusal before "
                f"main runs, got rc={r_wrong_wt.returncode} payload={wrong_wt_payload!r} "
                f"stderr={r_wrong_wt.stderr!r}"
            )
        must(env.run_yard("sib-a", "echo m >> x.txt && git add -A && git commit -qm am"), "s2 sib-a main")
        # Running `sib-a` in `main` advanced `sib-a`'s yard-level lock; refresh `side`'s note while
        # keeping `main` as `sib-a`'s last run so `result --json` from `main` succeeds.
        must(
            env.sandyard(["diff", "--project", str(env.side_wt), "--yard", "sib-a"], cwd=env.side_wt),
            "s2 refresh sib-a side",
        )
        t_self = judge.ExpectedComparison(
            target_yard="sib-a",
            target_worktree=str(env.project),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a", "known", proven_files={"x.txt"}, expected_worktree=str(env.side_wt)
                )
            },
            forbidden_in_result={"x.txt"},
        )
        check_target(env, "sib-a", t_self, "scene:second-copy-of-asking-yard-itself", stats)
        print(
            "PASS scene:second-copy-of-asking-yard-itself — "
            "asking yard sees overlapping work in its own copy for another worktree"
        )
        passed += 1

    # Scene 3 (onbranch): refused `branch-moved` diff must name files changed on the owner's branch.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        base = lab.git_head(env.project)
        must(env.run_yard("sib-b", "echo b >> x.txt && git add -A && git commit -qm b"), "s3 sib-b")
        (env.project / "x.txt").write_text("owner\n")
        lab.git_run(env.project, ["add", "x.txt"])
        lab.git_run(env.project, ["commit", "-qm", "owner-x"])
        plain_on_branch = lab.git_diff_tree_names(env.project, base, lab.git_head(env.project))
        assert plain_on_branch == {"x.txt"}, f"plain Git on_branch mismatch: {plain_on_branch}"
        r_diff = env.sandyard(["diff", "--project", str(env.project), "--yard", "sib-b"], cwd=env.project)
        if r_diff.returncode == 0 or "branch-moved" not in r_diff.stderr:
            raise judge.JudgmentError(
                f"[scene:changed-on-owner-branch-in-branch-moved-diff] expected branch-moved refusal, "
                f"got rc={r_diff.returncode} stderr={r_diff.stderr!r}"
            )
        judge.judge_text_comparison(
            r_diff.stderr,
            judge.ExpectedComparison(target_yard="sib-b", on_branch=plain_on_branch),
            "scene:changed-on-owner-branch-in-branch-moved-diff",
            stats=stats,
        )
        print(
            "PASS scene:changed-on-owner-branch-in-branch-moved-diff — "
            "refused branch-moved diff names files changed on the owner branch"
        )
        passed += 1

    # Scene 4 (partlanded): when another branch already has part of a landing, the still-missing part still counts.
    with lab.Lab(sandyard_bin, with_side_worktree=True, with_other_project=False) as env:
        assert env.side_wt is not None
        before = lab.git_head(env.project)
        must(env.run_yard("sib-a", "echo 1 >> x.txt && git add -A && git commit -qm ax"), "s4 sib-a x")
        must(env.run_yard("sib-a", "echo 2 >> y.txt && git add -A && git commit -qm ay"), "s4 sib-a y")
        must(env.sandyard(["diff", "--yard", "sib-a"]), "s4 diff sib-a")
        must(env.sandyard(["land", "--yard", "sib-a"]), "s4 land sib-a")
        after = lab.git_head(env.project)
        lab.git_run(env.side_wt, ["merge", "-q", "--ff-only", "main~1"])
        plain_missing = lab.git_missing_landed_names(env.project, "side", [(before, after)])
        assert plain_missing == {"y.txt"}, f"plain Git partial landing mismatch: {plain_missing}"
        must(
            env.run_yard(
                "sib-b",
                "echo bx >> x.txt && echo by >> y.txt && git add -A && git commit -qm bxy",
                project=env.side_wt,
            ),
            "s4 sib-b side",
        )
        t_part = judge.ExpectedComparison(
            target_yard="sib-b",
            target_worktree=str(env.side_wt),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a",
                    "known",
                    proven_files=plain_missing,
                    proven_landed=plain_missing,
                    expected_worktree=str(env.project),
                )
            },
            forbidden_in_result={"sib-a", "x.txt", "y.txt"},
        )
        check_target(env, "sib-b", t_part, "scene:branch-has-part-of-other-yards-landing", stats, project=env.side_wt)
        land_b = must(
            env.sandyard(["land", "--project", str(env.side_wt), "--yard", "sib-b"], cwd=env.side_wt),
            "s4 land sib-b",
        )
        judge.judge_text_comparison(
            land_b,
            t_part,
            "scene:branch-has-part-of-other-yards-landing:land",
            is_land=True,
            stats=stats,
        )
        print(
            "PASS scene:branch-has-part-of-other-yards-landing — "
            "partially merged landing reports only the still-missing landed file"
        )
        passed += 1

    # Scene 5 (admitted): an admitted file later edited by the agent must count as uncommitted overlap.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        must(env.run_yard("sib-a", "echo a >> y.txt && git add -A && git commit -qm ay"), "s5 sib-a init")
        admit_bytes = b"s\n"
        (env.project / "s.txt").write_bytes(admit_bytes)
        must(env.sandyard(["admit", "--yard", "sib-a", "s.txt"]), "s5 admit s.txt")
        (env.project / "s.txt").unlink()
        must(env.run_yard("sib-a", "echo changed >> s.txt"), "s5 sib-a edit admitted")
        copy_a = env.single_copy_dir("sib-a")
        plain_uncom_a = {
            f
            for f in lab.git_uncommitted_names(copy_a)
            if f != "s.txt" or (copy_a / f).read_bytes() != admit_bytes
        }
        assert "s.txt" in plain_uncom_a, f"expected modified admitted file in plain Git: {plain_uncom_a}"
        must(env.run_yard("sib-b", "echo b >> s.txt && git add -A && git commit -qm bs"), "s5 sib-b")
        t_adm = judge.ExpectedComparison(
            target_yard="sib-b",
            target_worktree=str(env.project),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a",
                    "known",
                    proven_files={"s.txt"},
                    proven_uncommitted={"s.txt"},
                )
            },
            forbidden_in_result={"sib-a", "s.txt", "y.txt"},
        )
        check_target(env, "sib-b", t_adm, "scene:admitted-file-changed-by-agent-counts", stats, check_waiting=True)
        print(
            "PASS scene:admitted-file-changed-by-agent-counts — "
            "an admitted file later edited by the agent counts as uncommitted overlap"
        )
        passed += 1

    # Scene 6 (folder): linked worktree folder must be named accurately in diff JSON, diff text, and land text.
    with lab.Lab(sandyard_bin, with_side_worktree=True, with_other_project=False) as env:
        assert env.side_wt is not None
        must(
            env.run_yard("sib-a", "echo a >> x.txt && git add -A && git commit -qm a", project=env.side_wt),
            "s6 sib-a side",
        )
        must(env.run_yard("sib-b", "echo b >> x.txt && git add -A && git commit -qm b"), "s6 sib-b main")
        t_wt = judge.ExpectedComparison(
            target_yard="sib-b",
            target_worktree=str(env.project),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a", "known", proven_files={"x.txt"}, expected_worktree=str(env.side_wt)
                )
            },
            forbidden_in_result={"sib-a", "x.txt"},
        )
        check_target(env, "sib-b", t_wt, "scene:other-worktree-folder-shown-in-text-and-json", stats)
        land_b = must(env.sandyard(["land", "--yard", "sib-b"]), "s6 land sib-b")
        judge.judge_text_comparison(
            land_b,
            t_wt,
            "scene:other-worktree-folder-shown-in-text-and-json:land",
            is_land=True,
            stats=stats,
        )
        print(
            "PASS scene:other-worktree-folder-shown-in-text-and-json — "
            "linked worktree folder is named accurately in diff text, diff json, and land"
        )
        passed += 1

    # Scene 7 (listtext): `ls --waiting` plain text must list unknown sibling yards beside the waiting row.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        must(
            env.run_yard(
                "sib-a",
                "echo a > x.txt && git add -A && git commit -qm a && echo b >> x.txt && git stash -q",
            ),
            "s7 sib-a stash",
        )
        must(env.run_yard("sib-b", "echo b > y.txt && git add -A && git commit -qm b"), "s7 sib-b")
        t_wait = judge.ExpectedComparison(
            target_yard="sib-b",
            target_worktree=str(env.project),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a",
                    "unknown",
                    expected_reasons={"work-elsewhere"},
                    expected_text_reasons={"other branches or tags"},
                )
            },
            forbidden_in_result={"sib-a", "x.txt", "y.txt"},
        )
        wait_json = must(env.sandyard(["ls", "--waiting", "--json"]), "s7 ls --waiting --json")
        judge.judge_waiting_json(
            json.loads(wait_json), t_wait, "scene:ls-waiting-text-shows-unknown-yards:json", stats=stats
        )
        wait_txt = must(env.sandyard(["ls", "--waiting"]), "s7 ls --waiting text")
        judge.judge_waiting_text(
            wait_txt, t_wait, "scene:ls-waiting-text-shows-unknown-yards:text", stats=stats
        )
        print(
            "PASS scene:ls-waiting-text-shows-unknown-yards — "
            "ls --waiting plain text lists unknown sibling yards beside the waiting row"
        )
        passed += 1

    # Scene 8 (ignored): gitignored files (e.g. a build folder) must NOT make a yard unknown.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        must(
            env.run_yard(
                "sib-a",
                "echo build/ > .gitignore && mkdir build && echo o > build/o && "
                "git add -A && git commit -qm a",
            ),
            "s8 sib-a ignored",
        )
        copy_a = env.single_copy_dir("sib-a")
        assert lab.git_uncommitted_names(copy_a) == set(), "gitignored build/o must not appear in git status"
        must(env.run_yard("sib-b", "echo b > y.txt && git add -A && git commit -qm b"), "s8 sib-b")
        t_ign = judge.ExpectedComparison(
            target_yard="sib-b",
            target_worktree=str(env.project),
            others={"sib-a": judge.ExpectedOther("sib-a", "known")},
            forbidden_in_result={"sib-a", "y.txt", ".gitignore", "build/o"},
        )
        check_target(env, "sib-b", t_ign, "scene:gitignored-files-do-not-make-yard-unknown", stats, check_waiting=True)
        print(
            "PASS scene:gitignored-files-do-not-make-yard-unknown — "
            "gitignored build files leave the yard known and disjoint yards all-clear"
        )
        passed += 1

    # Scene 9 (dropuncom): clean `land` renews the note while keeping uncommitted files visible to other yards.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        must(
            env.run_yard("sib-a", "echo y > y.txt && git add -A && git commit -qm ay && echo a > x.txt"),
            "s9 sib-a commit+uncom",
        )
        must(env.sandyard(["diff", "--yard", "sib-a"]), "s9 diff sib-a")
        must(env.sandyard(["land", "--yard", "sib-a"]), "s9 land sib-a")
        copy_a = env.single_copy_dir("sib-a")
        plain_uncom_a = lab.git_uncommitted_names(copy_a)
        assert "x.txt" in plain_uncom_a, f"expected uncommitted x.txt after land: {plain_uncom_a}"
        must(env.run_yard("sib-b", "echo b > x.txt && git add -A && git commit -qm bx"), "s9 sib-b")
        t_lu = judge.ExpectedComparison(
            target_yard="sib-b",
            target_worktree=str(env.project),
            others={
                "sib-a": judge.ExpectedOther(
                    "sib-a",
                    "known",
                    proven_files={"x.txt"},
                    proven_uncommitted={"x.txt"},
                )
            },
            forbidden_in_result={"sib-a", "x.txt", "y.txt"},
        )
        check_target(env, "sib-b", t_lu, "scene:land-keeps-uncommitted-overlap-in-renewed-note", stats, check_waiting=True)
        print(
            "PASS scene:land-keeps-uncommitted-overlap-in-renewed-note — "
            "clean land preserves uncommitted files in the renewed note for other yards"
        )
        passed += 1

    for scene in MOVED_SCENES.values():
        scene(sandyard_bin, stats)
        passed += 1
    return passed


def _judge_list(env: lab.Lab, label: str, truths: list[judge.ExpectedComparison], stats: judge.JudgeStats) -> None:
    """Judge one `ls --waiting` against several rows, so a refresh for one row cannot hide a fault in another."""
    raw = json.loads(must(env.sandyard(["ls", "--waiting", "--json"]), f"{label}: ls --waiting --json"))
    for truth in truths:
        judge.judge_waiting_json(raw, truth, f"{label}:ls-waiting:{truth.target_yard}", stats=stats)
    text = must(env.sandyard(["ls", "--waiting"]), f"{label}: ls --waiting")
    for truth in truths:
        judge.judge_waiting_text(text, truth, f"{label}:ls-waiting-text:{truth.target_yard}", stats=stats)


def _pair_truth(env: lab.Lab, yard: str, other: str) -> judge.ExpectedComparison:
    """What plain Git says about two yards on `main` as the branch is now, both without uncommitted files."""
    tip = lab.git_head(env.project)

    def files(name: str) -> set[str]:
        copy = env.single_copy_dir(name)
        base = lab.git_merge_base(copy, env.project, "main")
        return lab.git_diff_tree_names(copy, base, lab.git_head(copy), owner_repo=env.project)

    copy = env.single_copy_dir(yard)
    head = lab.git_head(copy)
    shared = lab.path_meets(files(yard), files(other))
    return judge.ExpectedComparison(
        target_yard=yard,
        target_worktree=str(env.project),
        others={other: judge.ExpectedOther(other, "known", proven_files=shared)},
        forbidden_in_result={other} | files(yard) | files(other),
        commits=len(lab.git_missing_commits(copy, env.project, head, tip)),
        branch_moved=bool(lab.git_missing_commits(copy, env.project, tip, head)),
    )


def _not_known(truth: judge.ExpectedComparison, yard: str, reason: str, words: str) -> judge.ExpectedComparison:
    others = {yard: judge.ExpectedOther(yard, "unknown", expected_reasons={reason}, expected_text_reasons={words})}
    return replace(truth, others=others)


GONE = ("commit-gone", "continues a commit that its branch in your project does not have any more")
PARTLY = ("partly-on-branch", "has commits of which its branch in your project has only some by now")
# Adds `shared.txt`; then takes it back and adds another file. The two ends together do not show `shared.txt`.
FIRST = "echo a > shared.txt && git add shared.txt && git commit -qm a1"
SECOND = "git rm -q shared.txt && echo a > second.txt && git add second.txt && git commit -qm a2"
PEER = "echo peer > shared.txt && git add shared.txt && git commit -qm b"


# The owner moves `main` with plain Git, and no yard makes a step. An old look must not clear anybody.


def _scene_goes_back(sandyard_bin: Path, stats: judge.JudgeStats) -> None:
    # Scene 10: `sib-a` continues a commit that the owner takes back, and would bring it again.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        start = lab.git_head(env.project)
        (env.project / "shared.txt").write_text("original\n")
        lab.git_run(env.project, ["add", "shared.txt"])
        lab.git_run(env.project, ["commit", "-qm", "base"])
        must(env.run_yard("sib-a", "echo a > other.txt && git add other.txt && git commit -qm a"), "s10 sib-a")
        must(env.sandyard(["diff", "--yard", "sib-a"]), "s10 diff sib-a")
        lab.git_run(env.project, ["reset", "-q", "--hard", start])
        must(env.run_yard("sib-b", PEER), "s10 sib-b")
        now = _pair_truth(env, "sib-b", "sib-a")
        assert now.others["sib-a"].proven_files == {"shared.txt"}, f"plain Git mismatch: {now}"
        label = "scene:owner-branch-goes-back-behind-a-yard"
        check_target(env, "sib-b", _not_known(now, "sib-a", *GONE), label, stats)
        _judge_list(env, label, [_pair_truth(env, "sib-a", "sib-b"), now], stats)
        check_target(env, "sib-b", now, f"{label}:after-a-look", stats)
        land = must(env.sandyard(["land", "--yard", "sib-b"]), "s10 land sib-b")
        judge.judge_text_comparison(land, now, f"{label}:land", is_land=True, stats=stats)
        print("PASS scene:owner-branch-goes-back-behind-a-yard — an old look clears nobody after a reset")


def _scene_gets_a_part(sandyard_bin: Path, stats: judge.JudgeStats, goes_on: bool) -> None:
    # Scenes 11 and 12: the owner takes one of two commits, and in the second scene goes on.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        must(env.run_yard("sib-a", FIRST), "s11 sib-a first")
        lab.git_run(env.project, ["fetch", "-q", str(env.single_copy_dir("sib-a")), "HEAD"])
        part = lab.git_run(env.project, ["rev-parse", "FETCH_HEAD"]).stdout.decode().strip()
        must(env.run_yard("sib-a", SECOND), "s11 sib-a second")
        lab.git_run(env.project, ["merge", "-q", "--ff-only", part])
        if goes_on:
            lab.git_run(env.project, ["commit", "-q", "--allow-empty", "-m", "owner"])
        must(env.run_yard("sib-b", PEER), "s11 sib-b")
        now = _pair_truth(env, "sib-b", "sib-a")
        assert now.others["sib-a"].proven_files == {"shared.txt"}, f"plain Git mismatch: {now}"
        label = "scene:" + (
            "owner-branch-gets-a-part-and-goes-on" if goes_on else "owner-branch-gets-a-part-of-a-yard"
        )
        check_target(env, "sib-b", _not_known(now, "sib-a", *PARTLY), label, stats)
        _judge_list(env, label, [_pair_truth(env, "sib-a", "sib-b"), now], stats)
        check_target(env, "sib-b", now, f"{label}:after-a-look", stats)
        land = must(env.sandyard(["land", "--yard", "sib-b"]), "s11 land sib-b")
        judge.judge_text_comparison(land, now, f"{label}:land", is_land=True, stats=stats)
        print(f"PASS {label} — a deletion that only the later commits show is not missed")


def _scene_taken_back(sandyard_bin: Path, stats: judge.JudgeStats) -> None:
    # Scene 13: a landing is taken back after the yard has worked on. Its count, files and next step go together.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        must(env.run_yard("sib-a", FIRST), "s13 sib-a")
        must(env.sandyard(["diff", "--yard", "sib-a"]), "s13 diff sib-a")
        must(env.sandyard(["land", "--yard", "sib-a"]), "s13 land sib-a")
        must(env.run_yard("sib-a", "echo n > next.txt && git add next.txt && git commit -qm next"), "s13 sib-a next")
        must(env.sandyard(["ls", "--waiting"]), "s13 list before")
        lab.git_run(env.project, ["reset", "-q", "--hard", "HEAD~1"])
        must(env.run_yard("sib-b", PEER), "s13 sib-b")
        label = "scene:landing-taken-back-with-later-work"
        row_a, row_b = _pair_truth(env, "sib-a", "sib-b"), _pair_truth(env, "sib-b", "sib-a")
        assert (row_a.commits, row_a.branch_moved) == (2, False), f"plain Git mismatch: {row_a}"
        # The landing itself still says what it had changed, so the old look is enough here.
        check_target(env, "sib-b", row_b, f"{label}:by-its-landing", stats, check_waiting=False)
        _judge_list(env, label, [row_a, row_b], stats)
        # And with another commit in the place of the landing.
        lab.git_run(env.project, ["commit", "-q", "--allow-empty", "-m", "owner"])
        row_a, row_b = _pair_truth(env, "sib-a", "sib-b"), _pair_truth(env, "sib-b", "sib-a")
        assert (row_a.commits, row_a.branch_moved) == (2, True), f"plain Git mismatch: {row_a}"
        _judge_list(env, f"{label}:goes-on", [row_a, row_b], stats)
        print("PASS scene:landing-taken-back-with-later-work — the list counts both commits and names the overlap")


def _scene_counts_once(sandyard_bin: Path, stats: judge.JudgeStats) -> None:
    # Scene 14: Git gives a file twice that is out of the index and still there. One of four is not most.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        script = (
            "echo m > memo && echo '*.out' > .gitignore && git add -A && git commit -qm m && "
            "git rm -q --cached memo && mkdir build && touch a.out b.out c.out build/only.out"
        )
        must(env.run_yard("sib-a", script), "s14 sib-a")
        plain = lab.git_uncommitted_names(env.single_copy_dir("sib-a"))
        assert plain == {"memo"}, f"plain Git mismatch: {plain}"
        diff = json.loads(must(env.sandyard(["diff", "--json", "--yard", "sib-a"]), "s14 diff --json"))
        result = json.loads(must(env.sandyard(["result", "--json", "--yard", "sib-a"]), "s14 result --json"))
        waits = json.loads(must(env.sandyard(["ls", "--waiting", "--json"]), "s14 ls --waiting --json"))
        counts = {
            "diff": diff["uncommitted_in_yard"],
            "result": result["data"]["not_committed"]["files"],
            "ls": waits["with_commits"][0]["uncommitted"],
        }
        if set(counts.values()) != {1}:
            raise judge.JudgmentError(f"[scene:one-path-counts-once] plain Git has one path, got {counts}")
        text = must(env.sandyard(["diff", "--yard", "sib-a"]), "s14 diff")
        ignored = next((line for line in text.splitlines() if "that Git ignores" in line), "")
        if "4 files" not in ignored or "most" in ignored or '"build" (1)' not in ignored:
            raise judge.JudgmentError(f"[scene:one-path-counts-once] one of four ignored files, got {ignored!r}")
        print("PASS scene:one-path-counts-once — a path counts once, and one of four files is not most of them")


def _scene_merge_by_hand(sandyard_bin: Path, stats: judge.JudgeStats) -> None:
    # Scene 15: the owner merges the reviewed commit with plain Git, and nobody runs `land`.
    with lab.Lab(sandyard_bin, with_side_worktree=False, with_other_project=False) as env:
        before = lab.git_head(env.project)
        must(env.run_yard("sib-a", FIRST), "s15 sib-a")
        must(env.sandyard(["diff", "--yard", "sib-a"]), "s15 diff sib-a")
        lab.git_run(env.project, ["fetch", "-q", str(env.single_copy_dir("sib-a")), "HEAD"])
        lab.git_run(env.project, ["merge", "-q", "--ff-only", "FETCH_HEAD"])
        text = must(env.sandyard(["diff", "--yard", "sib-a"]), "s15 diff after the merge")
        first = text.splitlines()[:3]
        if (
            "An earlier `sandyard land`" in text
            or first[:1] != ['Your branch "main" already contains the reviewed commit.']
            or before not in first[1]
            or lab.git_head(env.project) not in first[2]
        ):
            raise judge.JudgmentError(f"[scene:merge-by-hand-names-no-command] got {first!r}")
        print("PASS scene:merge-by-hand-names-no-command — only the branch is named, with the reviewed range")


MOVED_SCENES = {
    "owner-branch-goes-back-behind-a-yard": _scene_goes_back,
    "owner-branch-gets-a-part-of-a-yard": partial(_scene_gets_a_part, goes_on=False),
    "owner-branch-gets-a-part-and-goes-on": partial(_scene_gets_a_part, goes_on=True),
    "landing-taken-back-with-later-work": _scene_taken_back,
    "one-path-counts-once": _scene_counts_once,
    "merge-by-hand-names-no-command": _scene_merge_by_hand,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", dest="sandyard_bin", default=None, help="Path to sandyard binary")
    args = parser.parse_args()
    run_planted(lab.find_sandyard_bin(args.sandyard_bin))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
