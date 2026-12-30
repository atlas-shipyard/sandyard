#!/usr/bin/env python3
"""Fast self-tests for the independent ten-siblings plain-Git judge and path overlap logic."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import judge
import lab


class TestPathMeets(unittest.TestCase):
    def test_exact_and_file_vs_folder_not_prefix_substring(self) -> None:
        self.assertEqual(lab.path_meets({"a/b"}, {"a/b/c"}), {"a/b"})
        self.assertEqual(lab.path_meets({"a/b/c"}, {"a/b"}), {"a/b"})
        self.assertEqual(lab.path_meets({"a/b"}, {"a/bc"}), set())
        self.assertEqual(lab.path_meets({"x.txt", "y.txt"}, {"y.txt", "z.txt"}), {"y.txt"})


class TestJudgeCatchesBugs(unittest.TestCase):
    def _truth_overlap_and_unknown(self) -> judge.ExpectedComparison:
        return judge.ExpectedComparison(
            target_yard="y01",
            others={
                "y02": judge.ExpectedOther("y02", "known", proven_files={"shared.txt"}),
                "y03": judge.ExpectedOther(
                    "y03",
                    "unknown",
                    expected_reasons={"runs-now"},
                    expected_text_reasons={"runs or is in use now"},
                ),
            },
            other_project_yards={"foreign-yard"},
            forbidden_in_result={"y02", "y03", "shared.txt", "foreign-yard"},
        )

    def test_catches_false_all_clear_in_diff_json_and_text(self) -> None:
        truth = self._truth_overlap_and_unknown()
        bad_json = {
            "other_yards": {
                "no_other": True,
                "numbers": {"yards": 0, "files": 0, "not_known": 0},
                "on_branch": [],
                "others": [],
            }
        }
        with self.assertRaisesRegex(judge.JudgmentError, "FALSE ALL-CLEAR"):
            judge.judge_diff_json(bad_json, truth, "false-clear-json")
        with self.assertRaisesRegex(judge.JudgmentError, "FALSE ALL-CLEAR"):
            judge.judge_text_comparison("No other yard changed these files.\n", truth, "false-clear-text")
        with self.assertRaisesRegex(judge.JudgmentError, "FALSE ALL-CLEAR"):
            judge.judge_text_comparison(
                "Before landing, no other yard changed these files.\n",
                truth,
                "false-clear-land",
                is_land=True,
            )

    def test_catches_always_unknown_program(self) -> None:
        truth = judge.ExpectedComparison(
            target_yard="y01",
            others={"y02": judge.ExpectedOther("y02", "known", proven_files=set())},
        )
        always_unknown = {
            "other_yards": {
                "no_other": False,
                "numbers": {"yards": 0, "files": 0, "not_known": 1},
                "on_branch": [],
                "others": [
                    {
                        "yard": "y02",
                        "committed": [],
                        "uncommitted": [],
                        "landed": [],
                        "unknown": "changed-since",
                    }
                ],
            }
        }
        stats = judge.JudgeStats()
        with self.assertRaisesRegex(judge.JudgmentError, "MUST be known"):
            judge.judge_diff_json(always_unknown, truth, "always-unknown", stats)
        self.assertEqual(stats.unneeded_unknown, 1)

    def test_catches_leaked_name_in_result_json(self) -> None:
        truth = self._truth_overlap_and_unknown()
        leaked = json.dumps(
            {
                "data": {
                    "yard": "y01",
                    "other_yards": {"yards": 1, "files": 1, "not_known": 1},
                    "note": "y02 changed shared.txt",
                }
            }
        )
        with self.assertRaisesRegex(judge.JudgmentError, "FORBIDDEN NAME"):
            judge.judge_result_json(leaked, truth, "leaked-result")

    def test_catches_other_project_yard_leak(self) -> None:
        truth = self._truth_overlap_and_unknown()
        payload = {
            "other_yards": {
                "no_other": False,
                "numbers": {"yards": 2, "files": 1, "not_known": 1},
                "on_branch": [],
                "others": [
                    {"yard": "y02", "committed": ["shared.txt"], "uncommitted": [], "landed": [], "unknown": None},
                    {"yard": "y03", "committed": [], "uncommitted": [], "landed": [], "unknown": "runs-now"},
                    {"yard": "foreign-yard", "committed": ["shared.txt"], "uncommitted": [], "landed": [], "unknown": None},
                ],
            }
        }
        with self.assertRaisesRegex(judge.JudgmentError, "other-project yard leaked"):
            judge.judge_diff_json(payload, truth, "foreign-leak")

    def test_accepts_good_answers_across_all_four_views(self) -> None:
        truth = self._truth_overlap_and_unknown()
        diff_json = {
            "other_yards": {
                "no_other": False,
                "numbers": {"yards": 1, "files": 1, "not_known": 1},
                "on_branch": [],
                "others": [
                    {"yard": "y02", "committed": ["shared.txt"], "uncommitted": [], "landed": [], "unknown": None},
                    {"yard": "y03", "committed": [], "uncommitted": [], "landed": [], "unknown": "runs-now"},
                ],
            }
        }
        stats = judge.JudgeStats()
        judge.judge_diff_json(diff_json, truth, "good-diff-json", stats)
        self.assertEqual((stats.known_expected, stats.known_actual, stats.unneeded_unknown), (1, 1, 0))

        diff_text = (
            'Other yards also changed these files (not on your branch):\n'
            '  Yard y02:\n'
            '    "shared.txt"\n'
            'Other yards not known:\n'
            '  y03: runs or is in use now. When it has stopped, `sandyard diff --yard y03` looks at it.\n'
        )
        judge.judge_text_comparison(diff_text, truth, "good-diff-text")
        judge.judge_result_json(
            json.dumps({"data": {"yard": "y01", "other_yards": {"yards": 1, "files": 1, "not_known": 1}}}),
            truth,
            "good-result-json",
        )
        waiting_json = {
            "with_commits": [
                {
                    "yard": "y01",
                    "comparison_error": None,
                    "shared": [
                        {"yard": "y02", "files": ["shared.txt"], "more": 0, "reason": None},
                        {"yard": "y03", "files": [], "more": 0, "reason": "runs or is in use now"},
                    ],
                }
            ],
            "uncommitted_only": [],
            "not_checked": [],
        }
        judge.judge_waiting_json(waiting_json, truth, "good-waiting-json")

    def test_text_judge_checks_per_yard_attribution_extra_yards_and_tags(self) -> None:
        truth = judge.ExpectedComparison(
            target_yard="y01",
            others={
                "y02": judge.ExpectedOther(
                    "y02",
                    "known",
                    proven_files={"shared.txt"},
                    proven_landed={"shared.txt"},
                ),
                "y03": judge.ExpectedOther(
                    "y03",
                    "unknown",
                    expected_reasons={"changed-since"},
                    expected_text_reasons={"was used after the last look", "were used after the last look"},
                ),
                "y04": judge.ExpectedOther(
                    "y04",
                    "unknown",
                    expected_reasons={"changed-since"},
                    expected_text_reasons={"was used after the last look", "were used after the last look"},
                ),
            },
        )
        # File attributed to the wrong yard must fail!
        wrong_yard = (
            'Other yards also changed these files (not on your branch):\n'
            '  Yard y02:\n'
            '    "other.txt"\n'
            '  Yard y05:\n'
            '    "shared.txt" (landed, missing from this branch)\n'
            'Other yards not known:\n'
            '  y03, y04: were used after the last look.\n'
        )
        with self.assertRaisesRegex(judge.JudgmentError, "unexpected proven yard"):
            judge.judge_text_comparison(wrong_yard, truth, "wrong-yard-text")

        # Missing `(landed, missing from this branch)` tag must fail!
        missing_tag = (
            'Other yards also changed these files (not on your branch):\n'
            '  Yard y02:\n'
            '    "shared.txt"\n'
            'Other yards not known:\n'
            '  y03, y04: were used after the last look.\n'
        )
        with self.assertRaisesRegex(judge.JudgmentError, "landed, missing from this branch"):
            judge.judge_text_comparison(missing_tag, truth, "missing-landed-tag")

        # Proper grouped unknown yards + landed tag passes!
        good_land = (
            'Before landing:\n'
            'Other yards also changed these files (not on your branch):\n'
            '  Yard y02:\n'
            '    "shared.txt" (landed, missing from this branch)\n'
            'Other yards not known:\n'
            '  y03, y04: were used after the last look.\n'
        )
        judge.judge_text_comparison(good_land, truth, "good-land-grouped", is_land=True)

    def test_older_base_overwarnings_counted_and_missing_still_fails(self) -> None:
        truth = judge.ExpectedComparison(
            target_yard="y01",
            others={
                "y02": judge.ExpectedOther(
                    "y02",
                    "known",
                    proven_files={"real.txt"},
                    older_base_allowed_files={"owner_from_older_base.txt"},
                ),
            },
        )
        stats = judge.JudgeStats()
        overwarn_payload = {
            "other_yards": {
                "no_other": False,
                "numbers": {"yards": 1, "files": 2, "not_known": 0},
                "on_branch": [],
                "others": [
                    {
                        "yard": "y02",
                        "committed": ["real.txt", "owner_from_older_base.txt"],
                        "uncommitted": [],
                        "landed": [],
                        "unknown": None,
                    }
                ],
            }
        }
        judge.judge_diff_json(overwarn_payload, truth, "overwarn", stats)
        self.assertEqual(stats.older_base_overwarnings, 1)

        # Missing `real.txt` MUST still fail even when `older_base_allowed_files` is non-empty!
        missing_real = {
            "other_yards": {
                "no_other": False,
                "numbers": {"yards": 1, "files": 1, "not_known": 0},
                "on_branch": [],
                "others": [
                    {
                        "yard": "y02",
                        "committed": ["owner_from_older_base.txt"],
                        "uncommitted": [],
                        "landed": [],
                        "unknown": None,
                    }
                ],
            }
        }
        with self.assertRaisesRegex(judge.JudgmentError, "missing overlap files"):
            judge.judge_diff_json(missing_real, truth, "missing-real")

    def test_worktree_on_branch_and_waiting_text_checks(self) -> None:
        truth_wt = judge.ExpectedComparison(
            target_yard="b",
            target_worktree="/proj/main",
            others={
                "a": judge.ExpectedOther(
                    "a",
                    "known",
                    proven_files={"x.txt"},
                    expected_worktree="/proj/side",
                )
            },
        )
        bad_json = {
            "other_yards": {
                "no_other": False,
                "numbers": {"yards": 1, "files": 1, "not_known": 0},
                "on_branch": [],
                "others": [
                    {
                        "yard": "a",
                        "worktree": "/proj/main",
                        "committed": ["x.txt"],
                        "uncommitted": [],
                        "landed": [],
                        "unknown": None,
                    }
                ],
            }
        }
        with self.assertRaisesRegex(judge.JudgmentError, "wrong worktree"):
            judge.judge_diff_json(bad_json, truth_wt, "wt-json")
        good_json = {
            "other_yards": {
                **bad_json["other_yards"],
                "others": [{**bad_json["other_yards"]["others"][0], "worktree": "/proj/side"}],
            }
        }
        judge.judge_diff_json(good_json, truth_wt, "wt-json-ok")

        bad_txt = 'Other yards also changed these files (not on your branch):\n  Yard a:\n    "x.txt"\n'
        with self.assertRaisesRegex(judge.JudgmentError, "missing worktree"):
            judge.judge_text_comparison(bad_txt, truth_wt, "wt-txt")
        good_txt = (
            'Other yards also changed these files (not on your branch):\n'
            '  Yard a (worktree "/proj/side"):\n'
            '    "x.txt"\n'
        )
        judge.judge_text_comparison(good_txt, truth_wt, "wt-txt-ok")

        truth_ob = judge.ExpectedComparison(target_yard="b", on_branch={"x.txt"})
        with self.assertRaisesRegex(judge.JudgmentError, "Changed on your branch"):
            judge.judge_text_comparison("sandyard: refused: branch-moved\n", truth_ob, "ob-missing")
        good_ob = 'Changed on your branch since this yard began (1 file):\n  "x.txt"\n'
        judge.judge_text_comparison(good_ob, truth_ob, "ob-ok")

        truth_wait = judge.ExpectedComparison(
            target_yard="b",
            others={
                "a": judge.ExpectedOther(
                    "a",
                    "unknown",
                    expected_text_reasons={"other branches or tags"},
                )
            },
        )
        bad_wait = "With commits\n  b  2026-12-27T00:00:00Z  1 commit, 0 uncommitted files  sandyard diff --yard b\n"
        with self.assertRaisesRegex(judge.JudgmentError, "missing unknown yard"):
            judge.judge_waiting_text(bad_wait, truth_wait, "wait-txt-miss")
        good_wait = (
            "With commits\n"
            "  b  2026-12-27T00:00:00Z  1 commit, 0 uncommitted files  "
            "overlap not checked (a has work on other branches or tags, in a stash or in further worktrees)  "
            "sandyard diff --yard b\n"
        )
        judge.judge_waiting_text(good_wait, truth_wait, "wait-txt-ok")


if __name__ == "__main__":
    unittest.main()
