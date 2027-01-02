"""Stops run.py while a changed wall helper is installed and its yards run, and looks at what is left.

It builds nothing: a normal helper with one byte more at its end is the changed one. Like run.py it is only for a machine
to throw away. Three stops: a signal to run.py, SIGKILL of run.py in the step of ci.yml, and a `prove` that runs too long.
Something of the same kind that is not of this run is there each time, and has to stay. So has what is in the way of a
run before it begins, and a helper or a folder that `--clean` finds and no run has made. One stop comes at the moment at
which a start holds the slice with a service of its own, which nothing but run.py ends after that.
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402

STEP = "Take one protection of `prove` away at a time"
FAULT = "kernel-keyrings"
STRANGER = "sandyard-20200101T000000-000-0000abcd.service"
FAILED_STRANGER = "sandyard-20200101T000000-000-0000abce.service"
# Services that hold the slice for somebody else: one of a start that still runs (the number 1 always does), with a
# moment after every run, and one of a start that was killed long before.
HELD = "sandyard-probe:hold-1-9000000000000000000.service"
LEFT_BEFORE = "sandyard-probe:hold-999999999-1.service"
STRANGERS = (STRANGER, FAILED_STRANGER, HELD, LEFT_BEFORE)

# run.py without its builds. `LIMIT` is the time for the `prove` of the first fault.
DRIVER = '''
import json, os, shutil, sys, time
sys.path.insert(0, sys.argv[1])
import run

def build():
    run.BUILT.mkdir(parents=True, exist_ok=True)
    for name in ("sandyard", "sandyard-wall", "nono", "pixi"):
        source = run.ROOT / f"target/{name}/{name}" if name in ("nono", "pixi") else run.NORMAL / name
        shutil.copy2(source, run.BUILT / name)
    with open(run.BUILT / "sandyard-wall", "ab") as helper:
        helper.write(b"x")

real, calls = run.prove, []
def prove(program):
    calls.append(program)
    if len(calls) == 1:  # The control is not what this is about.
        return 0, None, {attempt: ("held", "") for fault in run.FAULTS.values() for attempt in fault}
    run.TIME = float(os.environ["LIMIT"]) if len(calls) == 2 else 300
    answer = real(program)
    print("held:", sum(word == "held" for word, _ in answer[2].values()), flush=True)
    return answer

run.build, run.prove = build, prove
sys.exit(run.main(sys.argv[2:]))
'''


def until(ok, what, seconds=60):
    end = time.monotonic() + seconds
    while not ok():
        if time.monotonic() > end:
            raise AssertionError(f"not in {seconds} seconds: {what}")
        time.sleep(0.1)


def left():
    """Everything of a run that is still here."""
    found = []
    if run.digest(run.HELPER) != run.digest(run.NORMAL / "sandyard-wall"):
        found.append("the changed helper")
    found += [str(place) for place in (run.NEW, run.WORK, run.runtime_folder()) if place.exists()]
    # Not with the words of run.py, so that a mistake there cannot hide anything here.
    units = subprocess.run(["systemctl", "--user", "list-units", "--all", "--plain", "--no-legend", "sandyard-*.service"],
                           stdout=subprocess.PIPE, text=True, check=True).stdout.splitlines()
    found += [line for line in units if line.split()[0] not in STRANGERS]
    programs = subprocess.run(["pgrep", "-a", "bwrap|sandyard|nono"], stdout=subprocess.PIPE, text=True)
    return found + programs.stdout.splitlines()


def holders():
    """The services that hold the slice for a start, and the number of the launcher of each."""
    words = ["systemctl", "--user", "list-units", "--plain", "--no-legend", "sandyard-probe:hold-*.service"]
    done = subprocess.run(words, stdout=subprocess.PIPE, text=True, check=True)
    names = [line.split()[0] for line in done.stdout.splitlines()]
    return {name: int(re.match(r"sandyard-probe:hold-(\d+)-", name)[1]) for name in names if name not in STRANGERS}


class Stops(unittest.TestCase):
    def setUp(self):
        self.assertEqual(left(), [])
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.driver = Path(folder.name) / "prove_faults_driver.py"
        self.driver.write_text(DRIVER)
        # Units and a program of somebody else, with names and a home like ours.
        sleep = ["/usr/bin/sleep", "900"]
        for unit, command in ((STRANGER, sleep), (FAILED_STRANGER, ["/usr/bin/false"]), (HELD, sleep),
                              (LEFT_BEFORE, sleep)):
            command = ["/usr/bin/env", "HOME=/home/somebody/home", *command]
            subprocess.run(["systemd-run", "--user", "-q", f"--unit={unit}", *command], check=True)
        self.program = subprocess.Popen(["/usr/bin/sleep", "900"], env={"HOME": "/home/somebody/home"})
        self.addCleanup(self.end_strangers)

    def end_strangers(self):
        self.program.kill()
        self.program.wait()
        subprocess.run(["systemctl", "--user", "stop", STRANGER, HELD, LEFT_BEFORE], stderr=subprocess.DEVNULL)
        subprocess.run(["systemctl", "--user", "reset-failed", *STRANGERS], stderr=subprocess.DEVNULL)

    def start(self, *words, limit=300):
        # With a number of its own, because the step ends the login session with this number.
        return subprocess.Popen(words, cwd=run.ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                env={**os.environ, "LIMIT": str(limit), "GITHUB_RUN_ID": f"stops-{os.getpid()}"})

    def drive(self, *faults, limit=300):
        return self.start(sys.executable, "-B", str(self.driver), str(run.HERE), *faults, limit=limit)

    def wait_for_yards(self, process):
        """The moment for a stop: the changed helper is installed, and a yard runs with it."""
        def are_there():
            if process.poll() is not None:
                self.fail(f"it has ended already: {process.communicate()[0]}")
            return (run.digest(run.HELPER) != run.digest(run.NORMAL / "sandyard-wall") and run.runtime_folder().exists()
                    and any(" running " in line for line in left()) and any("bwrap" in line for line in left()))
        until(are_there, "a yard with the changed helper")

    def step_of_ci_yml(self):
        """The step with its trap, up to the run of run.py, which is the driver here."""
        text = (run.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        step = text.split(f"      - name: {STEP}\n")[1].split("        run: |\n")[1].split("      - name: ")[0]
        script = re.sub("(?m)^ {10}", "", step)
        ours = "\npython3 -B tests/prove_faults/run.py\n"
        self.assertEqual(script.count(ours), 1, script)
        before = script.split(ours)[0]
        words = (sys.executable, str(self.driver), str(run.HERE), FAULT)
        return self.start("bash", "-c", f'{before}\n"$0" -B "$@"', *words)

    def install_the_helper_of_another(self):
        other = self.driver.with_name("sandyard-wall")
        other.write_bytes((run.NORMAL / "sandyard-wall").read_bytes() + b"y")
        self.addCleanup(run.install, run.NORMAL / "sandyard-wall")
        run.install(other)
        return run.digest(other)

    def folder_of_another(self):
        """One with the name of the folder of `prove`, and with a marker whose moment is long before any run."""
        folder = run.runtime_folder()
        folder.mkdir()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        marker = f"sandyard prove has made this folder and removes it again.\n{folder.stat().st_ino} 1.000000000\n"
        (folder / run.MARKER).write_text(marker)
        return folder

    def nothing_but_the_strangers(self):
        self.assertEqual(left(), [])
        states = [subprocess.run(["systemctl", "--user", "show", "-p", "ActiveState", "--value", unit], check=True, text=True,
                                 stdout=subprocess.PIPE).stdout.strip() for unit in STRANGERS]
        self.assertEqual(states, ["active", "failed", "active", "active"], "a unit of somebody else was touched")
        self.assertIsNone(self.program.poll(), "a program of somebody else was ended")

    def test_a_signal_ends_everything(self):
        for number in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(number.name):
                process = self.drive(FAULT)
                self.wait_for_yards(process)
                process.send_signal(number)
                text, _ = process.communicate(timeout=120)
                self.assertEqual(process.returncode, 128 + number, text)
                self.nothing_but_the_strangers()

    def stop_a_start_that_holds_the_slice(self, process):
        """Waits until the launcher of a start has put its service into the slice, and stops it there. So the service is
        there for sure when the signal comes. False when run.py has ended before this was seen."""
        end = time.monotonic() + 120
        while process.poll() is None:
            self.assertLess(time.monotonic(), end, "no start has held the slice")
            for unit, number in holders().items():
                try:
                    if f"HOME={run.HOME}".encode() not in Path(f"/proc/{number}/environ").read_bytes():
                        continue  # Not of this run.
                    os.kill(number, signal.SIGSTOP)
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    continue
                time.sleep(0.5)  # The service stays for ten seconds, unless the launcher was just done with it.
                if unit in holders():
                    return True
                os.kill(number, signal.SIGCONT)  # It was just done with it.
        return False

    def test_a_signal_while_a_start_holds_the_slice_ends_that_too(self):
        for number in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(number.name):
                for attempt in range(5):
                    process = self.drive(FAULT)
                    if self.stop_a_start_that_holds_the_slice(process):
                        break
                    process.communicate()
                else:
                    self.fail("no start was seen while it held the slice")
                process.send_signal(number)
                text, _ = process.communicate(timeout=120)
                self.assertEqual(process.returncode, 128 + number, text)
                self.nothing_but_the_strangers()

    def test_the_step_of_ci_yml_cleans_up_after_sigkill(self):
        process = self.step_of_ci_yml()
        self.wait_for_yards(process)
        number = int((run.WORK / "process").read_text())
        os.kill(number, signal.SIGKILL)
        text, _ = process.communicate(timeout=120)
        self.assertEqual(process.returncode, 128 + signal.SIGKILL, text)
        self.nothing_but_the_strangers()

    def test_a_prove_that_runs_too_long_does_not_spoil_the_next_fault(self):
        process = self.drive(FAULT, "git-hooks", limit=4)
        text, _ = process.communicate(timeout=200)
        self.assertEqual(process.returncode, 1, text)
        self.assertIn("timed out after 4", text)
        # The second one has no patch here, so it holds. With something left of the first one it would not even answer.
        self.assertRegex(text, r"(?m)^held: [1-9]\d$")
        self.assertNotRegex(text, "is left|are left")
        self.nothing_but_the_strangers()

    def test_what_was_there_before_stays(self):
        folder = run.runtime_folder()
        folder.mkdir()
        self.addCleanup(lambda: folder.exists() and folder.rmdir())
        process = self.drive(FAULT)
        text, _ = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 1, text)
        self.assertIn(f"{folder} is left", text)
        self.assertTrue(folder.is_dir())

    def test_the_step_of_ci_yml_takes_nothing_when_run_py_refuses_to_begin(self):
        helper, folder = self.install_the_helper_of_another(), self.folder_of_another()
        process = self.step_of_ci_yml()
        text, _ = process.communicate(timeout=120)
        self.assertEqual(process.returncode, 1, text)
        self.assertIn("the installed wall helper is not the one that was built", text)
        self.assertNotIn("stays", text, "`--clean` found something to take, but no run had begun")
        self.assertEqual(run.digest(run.HELPER), helper, text)
        self.assertTrue((folder / run.MARKER).is_file(), text)

    def test_clean_takes_no_helper_and_no_folder_that_no_run_has_made(self):
        # As after a run that was killed before its first fault: its copy and the moment at which it began are there.
        run.WORK.mkdir(parents=True)
        self.addCleanup(run.remove, run.WORK)
        run.BEGAN.write_text(str(time.time()))
        helper, folder = self.install_the_helper_of_another(), self.folder_of_another()
        done = subprocess.run([sys.executable, "-B", run.HERE / "run.py", "--clean"], cwd=run.ROOT, timeout=120,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("stays", done.stdout)
        self.assertEqual(run.digest(run.HELPER), helper, done.stdout)
        self.assertTrue((folder / run.MARKER).is_file(), done.stdout)
        self.assertTrue(run.BEGAN.is_file(), "the records of the run are gone")

    def test_only_a_folder_that_this_run_has_made_counts(self):
        run.WORK.mkdir(parents=True)
        self.addCleanup(run.remove, run.WORK)
        run.BEGAN.write_text(str(time.time() - 60))
        folder = self.folder_of_another()
        number, now = folder.stat().st_ino, time.time()
        for words, counts in ((f"{number} 1.000000000", False), (f"{number + 1} {now}", False), ("", False),
                              (f"{number} {now}", True)):
            (folder / run.MARKER).write_text(f"a line\n{words}\n")
            self.assertEqual(run.made_by_this_run(folder), counts, words)
        (folder / run.MARKER).write_text("")  # A `prove` that was killed while it wrote it.
        self.assertTrue(run.made_by_this_run(folder))
        (folder / run.MARKER).unlink()  # And one that was killed before that.
        self.assertTrue(run.made_by_this_run(folder))
        os.utime(folder, (1, 1))
        self.assertFalse(run.made_by_this_run(folder))


if __name__ == "__main__":
    if os.environ.get("SANDYARD_DISPOSABLE_FAULTS") != "1":
        sys.exit("only on a machine to throw away")
    unittest.main(verbosity=2)
