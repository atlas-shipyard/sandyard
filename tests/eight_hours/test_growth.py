"""Saved samples only. Opposite trends within a role disappear in its total."""

import unittest

import growth


def sample(minute, pid, rss):
    return (f"PROC {minute * 60} {pid} fds=4 PPid: 1 VmRSS: {rss} kB Threads: 2  "
            "cmd=/usr/bin/nono private-command\n")


class Growth(unittest.TestCase):
    def test_process_trends_survive_a_flat_total(self):
        tape = []
        for minute in range(240):
            first = 10000 if minute < 60 else 1000 + minute
            tape += [sample(minute, 2, first), sample(minute, 3, 12000 - first)]
        lines = list(growth.describe(tape))
        up, down = [line for line in lines if "rss_KiB" in line]
        self.assertIn("nono 2 rss_KiB 60.0-239.0 180 60.000 [60.000, 60.000]", up)
        self.assertIn("h2=1089.5 h3=1149.5 h4=1209.5", up)
        self.assertIn("-60.000 [-60.000, -60.000]", down)
        self.assertNotIn("private-command", " ".join(lines))

    def test_one_late_jump_changes_the_estimate(self):
        points = [(minute * 60, 100 if minute < 150 else 200) for minute in range(180)]
        slope, low, high = growth.estimate(points)
        self.assertEqual(low, 0)
        self.assertGreater(slope, low)
        self.assertGreater(high, slope)

    def test_missing_and_discontinuous_evidence_gives_no_rate(self):
        tape = [sample(m, 4, 500) for m in [*range(100), *range(180, 220)]]
        self.assertEqual(len(list(growth.processes(tape))), 2)
        for saved in (tape, [], ["unreadable"]):
            self.assertIn("No usable trend", list(growth.describe(saved))[-1])


if __name__ == "__main__":
    unittest.main()
