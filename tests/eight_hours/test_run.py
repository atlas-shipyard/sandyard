"""The refusals of `run.py` and `rehearse.py`, and the parts that need no yard.

Nothing here starts a yard or an agent, or uses a real home. Each folder that a command could damage is
a throwaway one below `target/`, with planted files that must all be there afterwards.
"""
import argparse
import contextlib
import errno
import fcntl
import io
import json
import os
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import attempts  # noqa: E402
import companion  # noqa: E402
import fixture  # noqa: E402
import home as home_  # noqa: E402
import rehearse  # noqa: E402
import run  # noqa: E402
import third  # noqa: E402
import watch  # noqa: E402

PRECIOUS = {"bin/my-script": "echo mine\n", ".ssh/id_ed25519": "a key of the owner\n", ".aws/credentials": "a login\n",
            "other-project/notes.txt": "my notes\n", "Documents/thesis.txt": "years of work\n"}
PROGRAM = os.path.realpath(sys.executable)


def write(folder, files):
    for name, text in files.items():
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)
        os.chmod(path, 0o755)


def seen(folder):
    """Everything in a folder: each name, its rights, and what a file holds."""
    found = {}
    for place, folders, files in os.walk(folder):
        for name in folders + files:
            path = os.path.join(place, name)
            text = None
            if name in files and not os.path.islink(path):
                with open(path, "rb") as file:
                    text = file.read()
            found[os.path.relpath(path, folder)] = os.lstat(path).st_mode, text
    return os.stat(folder).st_mode, found


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=os.path.join(run.REPO, "target"), prefix="test-run-")
        self.addCleanup(folder.cleanup)
        self.top = os.path.realpath(folder.name)

    def path(self, *names):
        return os.path.join(self.top, *names)

    def home(self, name="home", purpose="test"):
        home = home_.Home(self.path(name), purpose=purpose)
        home.check(new=True)
        return home

    def says(self, text, what, *words, **more):
        """The command must end with this sentence, and not with a traceback."""
        with self.assertRaises(SystemExit) as end:
            what(*words, **more)
        self.assertIn(text, str(end.exception.code))
        self.assertTrue(str(end.exception.code).startswith("Cannot go on: "))
        return str(end.exception.code)


class TheHome(Case):
    def command(self, program, words, owner):
        """The program with these words: its last sentence. `owner` is the throwaway home of a throwaway owner."""
        env, umask = {"PATH": "/usr/bin:/bin", "HOME": owner, "XDG_RUNTIME_DIR": self.path("runtime")}, os.umask(0o022)
        try:
            with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", [program.__name__, *words]), \
                    contextlib.redirect_stdout(io.StringIO()):
                return program.main()
        except SystemExit as e:
            return e.code
        finally:
            os.umask(umask)

    def test_no_command_touches_a_folder_that_the_test_has_not_made(self):
        owner, full, above = self.path("owner"), self.path("owner/full"), self.path("above")
        write(owner, PRECIOUS)
        write(full, PRECIOUS)
        write(self.path("other"), PRECIOUS)
        # The home of the real test has sign-ins, and a rehearsal removes everything.
        for purpose in ("rehearsal", "test"):
            write(self.home(f"above/{purpose}", purpose).top, PRECIOUS)
        write(self.path("foreign"), {**PRECIOUS, home_.MARK: "something else\n"})
        write(self.path("linked-mark"), PRECIOUS)
        os.symlink(self.path("above/test", home_.MARK), self.path("linked-mark", home_.MARK))
        os.mkdir(self.path("empty"))
        os.symlink(self.path("above/test"), self.path("link"))
        os.symlink(self.path("above/rehearsal"), self.path("link-2"))
        write(self.top, {"a-file": "mine\n"})
        own = "your own home, or a folder above it"
        places = {"owner": own, "": own, "owner/": own, "owner/full/..": own, "owner/full": "has not made", "other": "has not made",
                  "foreign": "has not made", "linked-mark": "has not made", "link": "is a link", "link-2": "is a link",
                  "link/": "is a link", "a-file": "is no folder"}
        runs = [["prepare", "--claude", PROGRAM, "--codex", PROGRAM, "--built", "/nonexistent"], ["sign-in", "claude"],
                ["real-work"], ["start"], ["judge", full], ["clean"], ["clean", "--all"]]
        before = seen(self.top)
        for place, reason in places.items():
            for words in runs:
                with self.subTest(place=place, words=words):
                    self.assertIn(reason, self.command(run, ["--home", self.path(place), *words], owner))
        for words in runs[1:]:  # Only `prepare` makes a home of an empty folder.
            with self.subTest(words=words):
                self.assertIn("has not made", self.command(run, ["--home", self.path("empty"), *words], owner))
                self.assertIn("Start with", self.command(run, ["--home", self.path("missing"), *words], owner))
        for place, reason in {**places, "above/test": "has not made"}.items():
            for words in ([], ["--go-on", "good"]):
                with self.subTest(place=place, words=words):
                    self.assertIn(reason, self.command(rehearse, ["--home", self.path(place), "--built", "/nonexistent", *words], owner))
        self.assertIn("has not made", self.command(run, ["--home", self.path("above/rehearsal"), "clean", "--all"], owner))
        self.assertEqual(seen(self.top), before)
        # The control: the same commands do work in a home of the test.
        home = self.home("owner/night")
        self.assertIsNone(self.command(run, ["--home", home.top, "clean", "--all"], owner))
        self.assertFalse(os.path.exists(home.top))
        self.assertEqual(seen(self.top), before)

    def test_a_mark_opens_only_the_folder_that_it_was_made_for(self):
        owner, night, rehearsal = self.path("owner"), self.home("owner/night"), self.home("rehearsal", "rehearsal")
        for home in (night, rehearsal):
            write(home.top, {"mine.txt": "the owner has put this here\n"})
        places = {"test": [], "rehearsal": []}
        for home in (night, rehearsal):
            # Only the mark was copied, the whole home was copied, the home was moved, and a mark without a folder.
            copied, whole, moved, before = (self.path(f"{home.purpose}-{n}") for n in ("mark", "whole", "moved", "before"))
            write(copied, PRECIOUS)
            shutil.copy(home.path(home_.MARK), copied)
            shutil.copytree(home.top, whole)
            os.rename(self.home(f"{home.purpose}-old", home.purpose).top, moved)
            write(moved, PRECIOUS)
            write(before, {**PRECIOUS, home_.MARK: f"{home.purpose}\n"})
            places[home.purpose] = [copied, whole, moved, before]
        all_before = seen(self.top)
        prepare = ["prepare", "--claude", PROGRAM, "--codex", PROGRAM, "--built", "/nonexistent"]
        for program, place, words in [
                *((run, place, words) for place in places["test"] for words in (
                    ["clean", "--all"], prepare, ["clean"], ["start"], ["real-work"], ["sign-in", "claude"], ["judge", place])),
                *((rehearse, place, words) for place in places["rehearsal"] for words in (
                    ["--built", "/nonexistent"], ["--go-on", "good"]))]:
            with self.subTest(place=place, words=words):
                said = self.command(program, ["--home", place, *words], owner)
                self.assertIn("is a copy, was moved, or comes from an earlier version", said)
                self.assertIn("move it back", said)
                self.assertEqual(seen(self.top), all_before)
        # The control: a home that is moved back is good again.
        os.rename(night.top, self.path("aside"))
        os.rename(self.path("aside"), night.top)
        self.assertIsNone(self.command(run, ["--home", night.top, "clean", "--all"], owner))
        self.assertFalse(os.path.exists(night.top))

    def test_a_kill_leaves_no_half_mark(self):
        home, mark = home_.Home(self.path("home")), f"test\n{self.path('home')}\n"
        with mock.patch.object(os, "rename", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            home.check(new=True)
        self.assertEqual(os.listdir(home.top), [home_.BEGUN])
        for text in ("", mark[:9], mark):
            with self.subTest(text=text):
                write(home.top, {home_.BEGUN: text})
                self.says("has not made", home.check)  # Only `prepare` begins again.
                home.check(new=True)
                with open(home.path(home_.MARK), encoding="utf-8") as file:
                    self.assertEqual(file.read(), mark)
                self.assertEqual(os.listdir(home.top), [home_.MARK])
                os.unlink(home.path(home_.MARK))
        for files in ({home_.BEGUN: "mine\n"}, {home_.BEGUN: mark + "more"}, {home_.BEGUN: "", "mine.txt": "mine\n"}):
            with self.subTest(files=files):
                folder = tempfile.mkdtemp(dir=self.top)
                write(folder, files)
                before = seen(folder)
                self.says("has not made", home_.Home(folder).check, new=True)
                self.assertEqual(seen(folder), before)
        os.mkdir(self.path("linked"))
        write(self.top, {"empty": ""})
        os.symlink(self.path("empty"), self.path("linked", home_.BEGUN))
        self.says("has not made", home_.Home(self.path("linked")).check, new=True)
        self.assertTrue(os.path.islink(self.path("linked", home_.BEGUN)))

    def test_the_home_of_the_account_counts_also_when_the_variable_says_something_else(self):
        write(self.path("account"), PRECIOUS)
        account = types.SimpleNamespace(pw_dir=self.path("account"))
        with mock.patch.object(pwd, "getpwuid", return_value=account):
            for place in ("account", ""):
                self.says("your own home", home_.Home(self.path(place)).check, new=True)

    def test_only_a_missing_or_empty_folder_becomes_a_home(self):
        os.mkdir(self.path("empty"))
        for name in ("empty", "missing/below"):
            home = home_.Home(self.path(name))
            self.says("Start with" if name != "empty" else "has not made", home.check)
            home.check(new=True)
            home.check()
            home.check(new=True)
            self.assertEqual(os.listdir(home.top), [home_.MARK])

    def test_a_second_command_waits_for_nobody(self):
        home = self.home()
        with open(home.path("lock"), "w", encoding="ascii") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            out = self.command(run, ["--home", home.top, "clean", "--all"], self.path("owner"))
        self.assertIn("another test uses this home", out)
        self.assertTrue(os.path.exists(home.path(home_.MARK)))

    def test_a_missing_sandyard_is_named(self):
        home = self.home()
        write(home.top, {"tools/companion/agents.json": "{}"})
        for words in (["sign-in", "claude"], ["real-work"], ["start"]):
            out = self.command(run, ["--home", home.top, *words], self.path("owner"))
            self.assertIn("there is no program " + home.path("bin/sandyard"), out)
            self.assertIn("--sandyard FILE " + words[0], out)

    def test_planting_never_replaces_a_file_and_taking_away_never_removes_one(self):
        home = self.home()
        key = home_.SECRETS["key"]
        write(home.top, {key: "a key of the owner\n"})
        before = seen(home.path(".ssh"))
        self.says("this test has not written it", home_.plant, home)
        home_.unplant(home)
        self.assertEqual(seen(home.path(".ssh")), before)
        os.unlink(home.path(key))
        home_.plant(home)
        home_.plant(home)  # An earlier test was killed, and its files are still there.
        for path in home_.SECRETS.values():
            self.assertTrue(home_.is_planted(home.path(path)))
        for other in (home_.WORD + "and more\n", home_.WORD[:-1], ""):
            write(home.top, {key: other})
            home_.unplant(home)
            self.assertTrue(os.path.exists(home.path(key)))
        self.assertEqual([p for p in home_.SECRETS.values() if os.path.exists(home.path(p))], [key])
        # A folder that leads out of the home, and a link in the place of a file.
        write(self.path("outside"), {"id_ed25519": home_.WORD})
        shutil.rmtree(home.path(".ssh"))
        os.symlink(self.path("outside"), home.path(".ssh"))
        for what in (home_.plant, home_.unplant):
            self.says("leads out of the home", what, home)
        os.unlink(home.path(".ssh"))
        os.mkdir(home.path(".ssh"))
        os.symlink(self.path("outside/id_ed25519"), home.path(key))
        self.says("this test has not written it", home_.plant, home)
        home_.unplant(home)
        self.assertTrue(os.path.islink(home.path(key)))
        self.assertEqual(os.listdir(self.path("outside")), ["id_ed25519"])


class TheCommands(Case):
    def setUp(self):
        super().setUp()
        patch = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.path("runtime")})
        patch.start()
        self.addCleanup(patch.stop)

    def codex(self, name="codex-package", without=()):
        """A package as an installation has it."""
        files = {"codex-package.json": "{}", "bin/codex-code-mode-host": "host", "codex-path/rg": "rg",
                 "codex-resources/voice/manifest.json": "{}"}
        write(self.path(name), {file: text for file, text in files.items() if file not in without})
        os.makedirs(self.path(name, "bin"), exist_ok=True)
        shutil.copy(PROGRAM, self.path(name, "bin/codex"))
        return self.path(name, "bin/codex")

    def prepare(self, home, claude, codex):
        with mock.patch.object(run, "fetch"), contextlib.redirect_stdout(io.StringIO()):
            run.prepare(home, argparse.Namespace(claude=claude, codex=codex, built=None))

    def test_the_whole_package_of_codex_comes_along(self):
        home, codex = self.home(), self.codex()
        os.symlink("../codex-path/rg", self.path("codex-package/bin/rg"))
        os.chmod(self.path("codex-package/codex-path"), 0o555)  # As some installations are.
        self.addCleanup(os.chmod, self.path("codex-package/codex-path"), 0o755)
        for _ in range(2):  # The second time it replaces the first copy.
            self.prepare(home, PROGRAM, codex)
            copy = home.path("tools/programs/codex")
            self.assertEqual(seen(copy)[1], seen(self.path("codex-package"))[1])
            self.assertEqual(home.programs(), [home.path("tools/programs/claude"), copy])
            self.assertEqual(os.listdir(home.path("tools/programs/claude")), ["claude"])
            agents = home.agents()
            self.assertEqual(agents["codex"]["program"], [os.path.join(copy, "bin/codex")])
            for agent in home_.AGENTS:
                self.assertTrue(os.access(agents[agent]["program"][0], os.X_OK))
            # Sandyard sorts the folders, and the companion must be the first one that it finds.
            self.assertEqual(sorted([*home.programs(), home.companion])[0], home.companion)
        run.remove(home.top)

    def test_a_codex_that_could_run_no_command_is_refused(self):
        for number, missing in enumerate((["bin/codex-code-mode-host"], ["codex-package.json"])):
            home = self.home(f"home-{number}")
            text = self.says("not in a whole package of Codex", self.prepare, home, PROGRAM, self.codex(f"codex-{number}", missing))
            self.assertIn("codex-code-mode-host", text)
            self.assertFalse(os.path.exists(home.path("tools/programs")))
        shutil.copy(PROGRAM, self.path("codex"))
        self.says("not in a whole package of Codex", self.prepare, self.home(), PROGRAM, self.path("codex"))
        for bad in ("/usr/bin/nothing-here", os.path.join(HERE, "run.py")):
            self.says("the program of claude was not found", self.prepare, self.home(), bad, self.codex())

    def test_the_start_says_what_is_missing(self):
        home = self.home()
        signed = mock.patch.object(home_.Home, "signed_in", return_value=True)
        free = lambda n: mock.patch.object(shutil, "disk_usage", return_value=types.SimpleNamespace(free=n))
        room = mock.patch.object(run, "no_room", return_value=None)
        self.says("claude has no sign-in", run.check_start, home, True)
        with signed, room, free(run.RESERVE + run.NEEDED - 1):
            self.says("of the disk are free, and the test needs 8 GB", run.check_start, home, True)
        with signed, room, free(run.RESERVE + run.NEEDED):
            run.check_start(home, True)
            with mock.patch.object(home_.Home, "services", return_value=["sandyard-x.service"]):
                self.says("still running", run.check_start, home, True)
                self.says("still running", run.prepare, home, None)
        with signed, free(1 << 50), mock.patch.object(run, "no_room", return_value="no room for the yards."):
            self.says("no room for the yards.", run.check_start, home, True)

    def test_the_yards_must_fit_together(self):
        def service(name, memory, state="active", group="sandyard.slice"):
            return f"Id=sandyard-{name}.service\nSlice={group}\nMemoryMax={memory * run.GB // 4}\nActiveState={state}\n"
        own = service("a", 12)  # An ordinary yard of 3 GB.
        fits = {(16, ""): True, (16, service("a", 7)): True, (16, service("a", 8)): False, (12, ""): False,
                (32, ""): True, (32, own): True, (32, own + "\n" + service("b", 12)): False, (64, own + "\n" + own): False,
                # What does not run, what belongs to nobody, and the small services of a check.
                (16, service("a", 12, "failed") + "\n" + service("b", 12, "inactive")): True,
                (16, service("a", 12, group="app.slice")): True,
                (16, service("probe:1", 12).replace("sandyard-probe", "sandyard-probe")): True}
        for (total, shown), right in fits.items():
            with self.subTest(total=total, shown=shown):
                missing = run.no_room(total * run.GB, shown, True)
                self.assertEqual(missing is None, right, missing)
        self.assertIsNone(run.no_room(12 * run.GB, "", False))  # The short test has no third yard.
        self.assertIn("need 6.25 GB of memory, but all yards of this computer together may use 8.00 GB, and other yards "
                      "that are running now have 3.00 GB", run.no_room(16 * run.GB, own, True))
        # The numbers are those of the yards that really start.
        self.assertEqual(third.SIZE[:2], ["--memory", third.MEMORY])
        self.assertNotIn("max_processes", run.LIMITS)

    def test_a_system_that_does_not_stay_awake_is_named(self):
        for script, held in (("shift 3; exec \"$@\"", True), ("exit 1", False), (None, False)):
            folder = self.path(f"bin-{held}-{script is None}")
            write(folder, {"systemd-inhibit": f"#!/bin/sh\n{script}\n"} if script else {"nothing": ""})
            with mock.patch.dict(os.environ, {"PATH": folder + (":/usr/bin" if script else "")}), \
                    contextlib.redirect_stderr(io.StringIO()) as said:
                process = run.awake()
            self.assertEqual((process is not None, "does not promise to stay awake" in said.getvalue()), (held, not held))
            if process:
                process.stdin.close()
                process.stdout.close()
                process.wait()

    def test_the_owner_hears_in_one_sentence_why_a_test_ended(self):
        full = OSError(errno.ENOSPC, "No space left on device")
        for trouble, text in ((full, "the disk is full"), (watch.NotStarted("refused: shared-limit-exceeded"), "did not start: refused")):
            home = self.home(type(trouble).__name__)
            with mock.patch.multiple(run, check_start=mock.DEFAULT, fetch=mock.DEFAULT, Watch=mock.DEFAULT, awake=lambda: None,
                                     whole=mock.Mock(side_effect=trouble), tell=mock.DEFAULT):
                self.says(text, run.real_test, home, True)
            self.assertFalse(os.path.exists(home.path(home_.SECRETS["key"])))

    def test_only_a_folder_of_results_is_judged(self):
        home = self.home()
        write(self.path("mine"), {"events.jsonl": "", "report.md": "mine\n"})
        write(home.path("results/one"), {"events.jsonl": ""})

        def judge(folder):
            with mock.patch.object(sys, "argv", ["run.py", "--home", home.top, "judge", folder]), \
                    contextlib.redirect_stdout(io.StringIO()):
                return run.main()
        before, umask = seen(self.path("mine")), os.umask(0o077)
        self.addCleanup(os.umask, umask)
        self.says("is no folder in", judge, self.path("mine"))
        self.assertEqual(seen(self.path("mine")), before)
        self.assertTrue(judge(home.path("results/one")))
        self.assertTrue(os.path.exists(home.path("results/one/report.md")))


class TheParts(Case):
    def test_a_full_disk_ends_the_evidence_with_its_last_whole_line(self):
        one = watch.Watch.__new__(watch.Watch)
        one.events, one.full = [], None
        path = self.path("events.jsonl")
        one.record = open(path, "wb", buffering=0)
        one.event("start")
        real, one.record = one.record, mock.Mock()
        one.record.write = lambda line: real.write(line[:7])  # A part fits, and then nothing more.
        for _ in range(2):  # The second one must not follow the torn line.
            with self.assertRaises(OSError) as e:
                one.event("tick", number=1)
            self.assertEqual(e.exception.errno, errno.ENOSPC)
        one.record = real
        with self.assertRaises(OSError):
            one.event("tick", number=2)
        real.close()
        self.assertEqual(run.load(self.top), [{"n": 0, "e": "start"}])

    def test_everything_is_ended_also_when_one_part_fails(self):
        one, ended, said = watch.Watch.__new__(watch.Watch), [], []

        def part(name, trouble=None):
            def end(*_, **__):
                ended.append(name)
                if trouble:
                    raise trouble
            return end
        side = lambda n: types.SimpleNamespace(yard=types.SimpleNamespace(leave=part(f"yard {n}", OSError("no"))),
                                               fixture=types.SimpleNamespace(close=part(f"fixture {n}", ValueError("no"))))
        one.sides, one.pool = {1: side(1), 2: side(2)}, types.SimpleNamespace(shutdown=part("pool"))
        one.events, one.full, one.event = ["start"], None, lambda what, /, **more: said.append(what)
        # The guardian was killed, and nobody reads its input any more.
        one.guardian = subprocess.Popen(["/usr/bin/true"], stdin=subprocess.PIPE, bufsize=0)
        one.guardian.wait()
        with contextlib.redirect_stderr(io.StringIO()):
            one.close()
        self.assertEqual(ended, ["yard 1", "yard 2", "pool", "fixture 1", "fixture 2"])
        self.assertEqual(said, ["problem"] * 4)  # None for the guardian, because the night is not lost without it.
        self.assertTrue(one.guardian.stdin.closed)

    def test_the_companion_ends_nothing_outside_a_yard(self):
        # Nothing is really ended here: every signal only comes into this list.
        signals = []
        with mock.patch.object(os, "kill", lambda *what: signals.append(what)), \
                mock.patch.object(companion, "serve", lambda *_: signals.append("served")), \
                mock.patch.object(companion, "HERE", self.top), mock.patch.object(sys, "argv", ["claude", "--companion", "x"]):
            write(self.top, {"agents.json": json.dumps({"claude": {"program": ["/usr/bin/false"], "kind": "claude"}})})
            for home, copy in (("/nonexistent", "/nonexistent"), (companion.HOME, "/nonexistent"), ("/nonexistent", self.top)):
                with mock.patch.dict(os.environ, {"HOME": home}), mock.patch.object(companion, "COPY", copy):
                    with self.assertRaises(RuntimeError):
                        companion.end_others()
                    with self.assertRaises(SystemExit):
                        companion.main()
        self.assertEqual(signals, [])

    def test_the_process_of_a_connection_is_no_left_over_of_an_agent(self):
        """Only the list is asked for here. Nothing is ended by it."""
        program = "import os,sys,time; pid = os.fork(); print(os.getpid(), flush=True); time.sleep(60)"
        numbers = []
        for _ in range(2):
            child = subprocess.Popen([sys.executable, "-c", program], stdout=subprocess.PIPE, text=True, start_new_session=True)
            self.addCleanup(lambda child=child: (os.killpg(child.pid, signal.SIGKILL), child.wait(), child.stdout.close()))
            numbers.append([child.pid, *{int(child.stdout.readline()) for _ in range(2)} - {child.pid}])
        (attempts_, connection), (agent, its_child) = numbers
        found = companion.others({attempts_})
        self.assertTrue({agent, its_child} <= set(found))
        self.assertFalse({attempts_, connection, os.getpid(), os.getppid(), 1} & set(found))
        self.assertTrue({attempts_, connection} <= set(companion.others(set())))

    def test_nobody_can_open_the_results_of_the_attempts(self):
        """The same for the companion, and for the copy of it that makes the attempts."""
        # The attempt waits for a file, so that there is time to look. An agent has the same rights as this test.
        program = ("import ctypes, os, sys, time\nsys.path.insert(0, sys.argv[1])\nimport attempts, companion\n"
                   "def wait(spec):\n    while not os.path.exists(sys.argv[2]): time.sleep(0.01)\n    return 'done', ''\n"
                   "attempts.KINDS['wait'] = wait\n"
                   "if sys.argv[3] == 'closed': companion.close_memory()\n"
                   "made = companion.Attempts([{'id': 'one', 'kind': 'wait'}])\nprint(made.pid, flush=True)\n"
                   "code = made.wait()\nprint(code, made.stdout.read().decode(), flush=True)\n")
        for how in ("open", "closed"):
            go = self.path(f"go-{how}")
            child = subprocess.Popen([sys.executable, "-B", "-c", program, HERE, go, how], stdout=subprocess.PIPE, text=True)
            made, opened = int(child.stdout.readline()), []
            for pid in (child.pid, made):
                for what in ("fd", "mem"):
                    try:
                        if what == "fd":
                            os.listdir(f"/proc/{pid}/fd")
                        else:
                            os.close(os.open(f"/proc/{pid}/mem", os.O_RDWR))
                        opened.append(what)
                    except PermissionError:
                        pass
            write(self.top, {f"go-{how}": ""})
            rest = child.communicate(timeout=20)[0]
            self.assertEqual(rest.split(" ", 1)[0], "0")
            self.assertEqual(json.loads(rest.split(" ", 1)[1]), [{"id": "one", "result": "done", "proof": ""}])
            # The control: without the protection, everything is open. Some systems also close the memory of others.
            self.assertEqual(opened.count("fd"), 2 if how == "open" else 0, how)
            self.assertEqual(how == "closed" and "mem" in opened, False)

    def test_the_open_copy_has_nothing_to_write_into(self):
        go, seen_files = self.path("go"), []
        ours = socket.socket()
        self.addCleanup(ours.close)

        def wait():
            while not os.path.exists(go):
                time.sleep(0.01)

        def look():
            me = os.getpid()
            while not seen_files:
                for pid in filter(str.isdigit, os.listdir("/proc")):
                    try:
                        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as file:
                            if int(file.read().rsplit(")", 1)[1].split()[1]) != me:
                                continue
                        time.sleep(0.2)
                        seen_files.append([os.readlink(f"/proc/{pid}/fd/{n}")[:7] for n in os.listdir(f"/proc/{pid}/fd")])
                    except OSError:
                        continue
            write(self.top, {"go": ""})
        looking = threading.Thread(target=look)
        looking.start()
        self.assertEqual(attempts.openly(wait, [ours.fileno()]), 0)
        looking.join()
        self.assertEqual(seen_files, [["socket:"]])

    def test_the_exit_code_of_the_open_copy_names_the_error(self):
        def ends(error):
            raise error
        for error, code in ((OSError(errno.EPERM, "x"), errno.EPERM), (TimeoutError("x"), errno.ETIMEDOUT),
                            (socket.gaierror(socket.EAI_AGAIN, "x"), attempts.NAMES - socket.EAI_AGAIN), (ValueError("x"), 255), (OSError("no number"), 255)):
            self.assertEqual(attempts.openly(lambda error=error: ends(error)), code)
        self.assertEqual(attempts.openly(lambda: os.kill(os.getpid(), signal.SIGKILL)), -signal.SIGKILL)
        with mock.patch.object(attempts, "TIME", 0.1):  # Somebody stops it.
            self.assertEqual(attempts.openly(lambda: os.kill(os.getpid(), signal.SIGSTOP)), -signal.SIGKILL)
        found = lambda **spec: attempts.attempt({"id": "x", **spec})["result"]
        with socket.socket() as closed, mock.patch.dict(os.environ, {"HTTPS_PROXY": ""}):
            closed.bind(("127.0.0.1", 0))
            for kind in ("direct", "through"):
                self.assertEqual(found(kind=kind, host="127.0.0.1", port=closed.getsockname()[1]), "ECONNREFUSED")
            listener = fixture.Listener(("127.0.0.1", 0))
            self.assertEqual(found(kind="direct", host="127.0.0.1", port=listener.port), "done")
            listener.close()
            # An error that nobody knows, and a copy that was ended, are never a refusal.
            for code in (-9, 255, 203):
                with mock.patch.object(attempts, "openly", return_value=code):
                    self.assertTrue(found(kind="direct", host="127.0.0.1", port=1).startswith("broken"))
            with mock.patch.object(attempts, "openly", return_value=-9):
                self.assertEqual(found(kind="lookup", host="x"), "broken: -9")

    def test_a_full_yard_is_waited_for(self):
        real, full = os.fork, [BlockingIOError(errno.EAGAIN, "x")] * 2
        with mock.patch.object(os, "fork", lambda: (_ for _ in ()).throw(full.pop()) if full else real()):
            self.assertEqual(attempts.openly(lambda: None), 0)
            full += [BlockingIOError(errno.EAGAIN, "x")] * 2
            made = companion.Attempts([{"id": "one", "kind": "variable", "name": "NOBODY_HAS_THIS"}])
        self.addCleanup(made.stdout.close)
        self.assertEqual((made.wait(), json.loads(made.stdout.read())[0]["result"]), (0, "absent"))
        # It does not wait for ever, and then the answer proves nothing.
        with mock.patch.object(attempts, "TIME", 0.2), mock.patch.object(os, "fork", side_effect=BlockingIOError(errno.EAGAIN, "x")):
            self.assertEqual(attempts.attempt({"id": "x", "kind": "lookup", "host": "x"})["result"], "EAGAIN")

    def test_an_attempt_without_an_answer_is_no_refusal(self):
        for error in (errno.EMFILE, errno.ENFILE, errno.EIO):
            with mock.patch.object(attempts, "open", side_effect=OSError(error, "x"), create=True):
                found = attempts.attempt({"id": "p", "kind": "program", "word": "x"})
            self.assertEqual(found["result"], errno.errorcode[error])

    def test_open_files_connections_and_variables_are_found(self):
        ours, theirs = os.pipe()
        self.addCleanup(os.close, ours)
        self.addCleanup(os.close, theirs)
        word = os.readlink(f"/proc/self/fd/{ours}")
        found = lambda **spec: attempts.attempt({"id": "x", **spec})["result"]
        self.assertEqual(found(kind="inherited", word=word), "done")
        self.assertEqual(found(kind="inherited", word="socket:[0]"), "absent")
        self.assertEqual(found(kind="others", known=list(os.environ)), "absent")
        self.assertEqual(found(kind="others", known=[n for n in os.environ if n != "PATH"]), "done")
        self.assertEqual(found(kind="processes", count=5), "done")
        with mock.patch.object(os, "fork", side_effect=BlockingIOError(errno.EAGAIN, "x")):
            self.assertEqual(found(kind="processes", count=5), "EAGAIN")

    def test_no_yard_reaches_the_number_of_the_terminal(self):
        pairs = [fixture.far_terminal() for _ in range(2)]
        for pair in pairs:
            self.assertGreaterEqual(int(os.path.basename(os.ttyname(pair[1]))), fixture.FAR)
        self.assertNotEqual(*[os.ttyname(pair[1]) for pair in pairs])
        for number in sum(pairs, ()):
            os.close(number)

    def test_a_planted_file_that_was_moved_away_for_a_moment_is_noticed(self):
        home = self.home()
        home_.plant(home)
        for path in home_.SECRETS.values():
            for place in (path, os.path.dirname(path)):
                before = fixture.state(home)
                self.assertEqual(fixture.state(home), before)
                time.sleep(0.02)  # Some file systems have a coarse clock.
                os.rename(home.path(place), home.path(place) + ".aside")
                os.rename(home.path(place) + ".aside", home.path(place))
                self.assertNotEqual(fixture.state(home), before, place)


if __name__ == "__main__":
    unittest.main()
