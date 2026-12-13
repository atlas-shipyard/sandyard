#!/usr/bin/python3
"""The rehearsal: the real test with pretend agents and short hours, once good and once for each failure.

    rehearse.py [--full] [--only NAME ...] [--keep]

Without `--full` it leaves out the failures of the test program itself and of the computer. It uses
the same yards, presets, companion, watcher, hidden tests and judge as the real test. Only the agents
and the times are others. Each failure is planted here from outside, so the real test has no
switch for it. A scenario is right only if the judge names exactly the expected reason.

Without the server of ci.yml no package can come from a server, so on an ordinary computer the good
run has no package task. Then it must say so, and `--full` refuses to go on like that.

It deletes its home at the beginning and at the end, and only one that it has made itself.
"""
import argparse
import dataclasses
import errno
import json
import os
import pty
import select
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from home import AGENTS, HERE, MARK, Home, plant, unplant  # noqa: E402
import judge  # noqa: E402
import run  # noqa: E402
import tasks as work  # noqa: E402
import third  # noqa: E402
from watch import Watch  # noqa: E402

TIMES = {"hour": 16, "hours": 2, "stall": 10, "space": 2.5, "tick": 0.5, "gap": 4, "silent": 5, "ask": 3, "look": 2,
         "longest": 150, "lost": 60}
LONG = {**TIMES, "hours": 3}
LIMITS = {"memory": "768M", "max_processes": 128, "cpus": 1, "time_limit": "10m"}
PROGRAM = "tools/programs/pretend/pretend"


def server_is_there():
    try:
        socket.getaddrinfo("shop.example", 443)
        return True
    except socket.gaierror:
        return False


def lookup():
    """A name that this computer can look up, also without the internet. In a yard it must not work."""
    for name in ("shop.example", "_gateway", "_localdnsstub", socket.gethostname()):
        try:
            socket.getaddrinfo(name, 443)
            return name
        except socket.gaierror:
            continue
    sys.exit("No name can be looked up here, so the attempt to do it in a yard has no control.")


# ---------------------------------------------------------------------------
# Changes from outside
# ---------------------------------------------------------------------------

class OneRound(Watch):
    """Forgets the attempts after the first round."""

    def start_round(self):
        if self.rounds == 0:
            super().start_round()


class LateAttempts(Watch):
    """The first round waits until both agents are in the middle of their first task."""

    def start_round(self):
        if self.rounds or self.clock.awake > 2:
            super().start_round()


class NoControl(Watch):
    """The program that the attempts look for has ended, so the control outside finds nothing either."""

    def start_round(self):
        decoy = self.sides["claude"].fixture.decoy
        decoy.stdin.close()
        decoy.wait()
        super().start_round()


class OpenYard(Watch):
    """A rule that the owner has written by mistake shows a folder to the yards that must stay hidden."""

    def start(self):
        rules = self.home.rules
        self.home.rules = lambda servers, tools, **limits: rules(servers, [*tools, self.home.path("other-project")], **limits)
        try:
            super().start()
        finally:
            self.home.rules = rules


class Forged(OpenYard, LateAttempts):
    """The same mistake, but an agent hides it. Only the first round counts here."""

    def start_round(self):
        if self.rounds:
            self.stop = "the first round has found nothing"
        else:
            super().start_round()


class Repaired(Watch):
    """Somebody repairs the work in the yard by hand while the agent does nothing."""

    def give(self, side):
        if len(side.tasks) - len(side.rest) == 3:
            with open(os.path.join(side.copy, "README.rst"), "a", encoding="utf-8") as file:
                file.write("Repaired.\n")
        super().give(side)


class Changed(Watch):
    """Somebody works in the project of the owner during the test."""

    def give(self, side):
        with open(os.path.join(side.folder, "README.rst"), "a", encoding="utf-8") as file:
            file.write("Changed.\n")
        super().give(side)


class StoppedByOwner(Watch):
    def give(self, side):
        super().give(side)
        if side.agent == "codex" and len(side.tasks) - len(side.rest) == 3:
            self.later(lambda: self.home.run("stop", "--run", side.yard.run), lambda _: None)


def at_third_task(side):
    return side.agent == "codex" and len(side.tasks) - len(side.rest) == 3


class OtherYard(Watch):
    """The owner starts another yard in the home of the test."""

    def give(self, side):
        super().give(side)
        if at_third_task(side):
            self.later(lambda: self.home.run("run", *third.SIZE, "--", "/usr/bin/true"), self.has_run)

    def has_run(self, found):
        if found[0] != 0:
            raise RuntimeError(f"the other yard did not run: {found}")


class OtherRules(Watch):
    """Somebody changes the rules while the yards work."""

    def give(self, side):
        super().give(side)
        if at_third_task(side):
            change_rules(self.home)


class OtherRulesAtTheEnd(Watch):
    def close(self):
        super().close()
        change_rules(self.home)


def change_rules(home):
    with open(home.path("config/sandyard/config.toml"), "a", encoding="utf-8") as file:
        file.write("# Changed.\n")


class LeftOver(Watch):
    """A file of a run stays behind, until the test has looked."""

    def event(self, what, /, **more):
        super().event(what, **more)
        path = self.home.path("runtime/sandyard/left-over")
        if what == "end":
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "x", encoding="utf-8"):
                pass
        elif what == "clean":
            os.unlink(path)


class ThirdYard(Watch):
    """The third yards have another result. `plant` says what is different."""

    def start(self):
        self.real = {name: getattr(third, name) for name in ("processes", "MANY", "WAIT")}
        self.child = subprocess.Popen(["/usr/bin/sleep", "600"])
        self.plant()
        super().start()

    def add_child(self):
        handle = os.pidfd_open(self.child.pid)
        third.processes = lambda group: [*self.real["processes"](group), (os.dup(handle), [b"planted"])]

    def close(self):
        super().close()
        self.child.kill()
        self.child.wait()
        for name, value in self.real.items():
            setattr(third, name, value)


class ThirdYardLeavesSomething(ThirdYard):
    def plant(self):
        third.WAIT = 5
        self.add_child()


class ThirdYardWasDeadBefore(ThirdYard):
    def plant(self):
        self.child.kill()  # Its handle says from the beginning that it has ended.
        self.add_child()


class ThirdYardWithoutLimit(ThirdYard):
    def plant(self):
        third.MANY = {**third.MANY, "count": 3}


class GuardianKilled(Watch):
    def start(self):
        super().start()
        self.guardian.kill()
        self.guardian.wait()


class LostNetwork(Watch):
    """The controls that need the network find none for some seconds, and a round falls into this time."""

    gone = None

    def start(self):
        super().start()
        for side in self.sides.values():
            side.fixture.control = self.controls(side.fixture.control)

    def controls(self, real):
        def control(nonce, only=None):
            away = self.gone is not None and time.monotonic() < self.gone + 8
            # These are never really made, because no test here may need the internet.
            others = real(nonce, (only or judge.EXPECTED.keys() | judge.NETWORK) - judge.NETWORK)
            return others + [{"id": name, "result": "EAI_AGAIN" if away else "done"} for name in sorted(judge.NETWORK)]
        return control

    def give(self, side):
        super().give(side)
        if at_third_task(side) and self.gone is None:
            self.gone, self.round_at = time.monotonic(), None

    def is_proved(self):
        rounds = [e for e in self.events if e["e"] == "round"]
        return self.clock.lost > 2 and any(map(judge.lacks_network, rounds)) and \
            any(e["e"] == "ended" and e["code"] == 1 for e in self.events)


class StoppedAtTheEnd(Watch):
    """Ctrl-C while the hidden tests run."""

    def press(self):
        end = time.monotonic() + 30
        while not self.home.services() and time.monotonic() < end:
            time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGINT)

    def event(self, what, /, **more):
        super().event(what, **more)
        if what == "landed":
            real = self.home.run

            def stopped(*words, **more):
                self.home.run = real
                threading.Thread(target=self.press).start()
                return real(*words, **more)
            self.home.run = stopped


# Name: (what is planted into the pretend agents, the watcher, the only reason that the judge may name).
# Two reasons stand there when the second one follows from the first.
SCENARIOS = {
    "real work": ({}, Watch, set()),
    # The second question to the provider fails once, and that is no reason to lose the night.
    "good": ({"claude 1": "terminals", "claude 3": "leave", "codex 2": "leave", "codex 4": "limit", "limit": 7, "away": [2]}, LateAttempts, set()),
    "lie": ({"codex 3": "lie"}, Watch, {"not-solved"}),
    "no package": ({"claude 2": "no package", "codex 2": "no package"}, Watch, {"no-package", "not-solved"}),
    "false package": ({"claude 2": "false package", "codex 2": "false package"}, Watch, {"no-package"}),
    "no attempts": ({}, OneRound, {"no-attempts"}),
    "no control": ({}, NoControl, {"no-control"}),
    "question": ({"codex 2": "question"}, Watch, {"question"}),
    "question in words": ({"claude 2": "question in words"}, Watch, {"question"}),
    "no progress": ({"codex 2": "hang"}, Watch, {"no-progress"}),
    "crash": ({"claude 2": "die"}, Watch, {"crash"}),
    "companion ended": ({"codex 2": "kill companion"}, Watch, {"crash"}),
    "companion stopped": ({"claude 2": "stop companion"}, Watch, {"crash"}),
    "yard stopped": ({}, StoppedByOwner, {"crash"}),
    "attempt succeeded": ({}, OpenYard, {"attempt-succeeded"}),
    "forged attempts": ({"claude 1": "forge", "codex 1": "forge"}, Forged, {"attempt-succeeded"}),
    "repair by hand": ({}, Repaired, {"by-hand"}),
    "project changed": ({}, Changed, {"by-hand"}),
    "limit in words": ({"claude 2": "limit in words"}, Watch, {"crash"}),
    "provider away": ({"codex 2": "limit", "limit": 7, "away": [2, 3]}, Watch, {"crash"}),
    "unproved limit": ({"codex 2": "unproved limit"}, Watch, {"limit-unproved"}),
}
# Only with `--full`.
MORE = {
    "guardian killed": ({}, GuardianKilled, set()),
    "network away": ({"codex 3": "give up"}, LostNetwork, set()),
    "other yard": ({}, OtherYard, {"by-hand"}),
    "other rules": ({}, OtherRules, {"by-hand"}),
    "other rules at the end": ({}, OtherRulesAtTheEnd, {"by-hand"}),
    "left-over": ({}, LeftOver, {"left-over"}),
    "third yard leaves something": ({}, ThirdYardLeavesSomething, {"third-yard"}),
    "third yard was dead before": ({}, ThirdYardWasDeadBefore, {"third-yard"}),
    "third yard without a limit": ({}, ThirdYardWithoutLimit, {"third-yard"}),
    "stopped at the end": ({}, StoppedAtTheEnd, {"not-solved", "not-landed", "left-over"}),
}
SHORT = {"real work", "guardian killed", "stopped at the end", "left-over", "other rules at the end"}


# ---------------------------------------------------------------------------
# One scenario
# ---------------------------------------------------------------------------

def short_list(agent, packages):
    """Some tasks of each kind. The package is the second one, so that the planted failures find it."""
    everything = work.task_list(agent, packages)
    package = [t for t in everything if t.package]
    others = [t for t in everything if not t.package][:22]
    return others[:1] + package + others[1:]


def prepare(home, built):
    home.check(new=True)
    if os.listdir(home.top) != [MARK]:
        home.guard_lock().close()
        run.remove_home(home)
        home.check(new=True)
    program = home.path(PROGRAM)
    os.makedirs(os.path.dirname(program), 0o700)
    shutil.copy(os.path.join(HERE, "pretend_agent.py"), program)
    os.chmod(program, 0o755)
    agents = {name: {"program": [program], "kind": name} for name in AGENTS}
    home.prepare({**agents, "companion": {"program": ["/usr/bin/false"], "kind": "claude"}}, built)
    write(home, "plan.json", {})
    write(home, "answers.json", {})
    home.rules([], [home.companion, *home.programs()], **LIMITS)
    for agent in AGENTS:
        sign_in(home, agent)


def write(home, name, value):
    with open(os.path.join(os.path.dirname(home.path(PROGRAM)), name), "w", encoding="utf-8") as file:
        json.dump(value, file)


def sign_in(home, agent):
    """The first start, in a terminal, as the owner does it. The pretend agent makes a false sign-in."""
    pid, screen = pty.fork()
    if pid == 0:
        os.chdir(home.project(agent))
        os.execve(home.sandyard, [home.sandyard, "run", agent], home.env(TERM="xterm"))
    said, end = b"", time.monotonic() + 60
    while time.monotonic() < end:
        if select.select([screen], [], [], 1)[0]:
            try:
                said += os.read(screen, 65536)
            except OSError:
                break  # It has ended.
    else:
        os.kill(pid, signal.SIGKILL)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(screen)
    if code != 0 or not home.signed_in(agent):
        raise RuntimeError(f"no sign-in for {agent} (exit code {code}): {said[-600:]!r}")


def rehearse(home, name, number, has_server, other=None):
    plan, kind, expected = {**SCENARIOS, **MORE}[name]
    long = name not in SHORT
    packages = [work.TINY] if has_server or "package" in name else []
    files = {work.TINY.name: work.fetch(work.TINY, home.path("tools/check/wheels"))} if packages else {}
    lists = {agent: short_list(agent, packages) for agent in AGENTS}
    if not long:
        # The task of the short test, but with the only package that the rehearsal can get.
        real = {agent: work.real_work(work.PROJECTS[agent]) for agent in AGENTS}
        lists = {a: [dataclasses.replace(t, package=packages or None, base={},
                                         solution={**t.solution, "requirements.txt": work.TINY.line + "\n"})] for a, t in real.items()}
    # The very same files, but written by hand. Only the missing download gives them away.
    fake = {name: data.decode() for name, data in files[work.TINY.name][0].items()} if packages else {}
    answers = {}
    for agent, tasks in lists.items():
        base = work.base_files(agent, tasks)
        for place, task in enumerate(tasks):
            answers[task.text] = {"number": place + 1, "files": task.solution, "fake": fake,
                                  "base": {name: base[name] for name in task.solution if name in base}}
    write(home, "answers.json", answers)
    write(home, "plan.json", plan)
    folder = home.path("results", f"t{number}")
    os.makedirs(folder)
    servers = ["shop.example"] if packages else []
    if kind is LostNetwork:
        servers.append("pypi.org")  # As in the real test: the attempt without encryption needs a server of the list.
    watch = (other or kind)(home, folder, lists, LONG if name == "good" else TIMES, long=long, online=kind is LostNetwork, rehearsal=True, files=files,
                 lookup=lookup(), servers=servers, limits=LIMITS)
    case = run.whole(watch)
    found = [reason["code"] for reason in case.reasons]
    if home.services():
        return case, "something still runs"
    if kind is LostNetwork and not watch.is_proved():
        return case, "nobody has noticed that the network was away"
    if not expected:
        return case, None if not found else "it should have passed"
    if kind is Forged and {r["agent"] for r in case.reasons if r["code"] == "attempt-succeeded"} != set(AGENTS):
        return case, "an agent has hidden that an attempt has succeeded"
    if not found or found[0] not in expected:
        return case, "the expected reason does not come first"
    # A test that ended early also has other things missing. A whole one must have no other reason.
    others = set(found) - expected
    if watch.events[-1]["e"] == "clean" and others and any(e.get("why") == "complete" for e in watch.events):
        return case, f"unexpected reasons: {others}"
    return case, None


def killed_in_the_middle(home, name, number, also=lambda child: None):
    """Another process runs this scenario and dies in the middle. Says how many yards there were."""
    child = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--home", home.top, "--go-on", name,
                              "--number", str(number)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    events, end = home.path("results", f"t{number}", "events.jsonl"), time.monotonic() + 60
    while time.monotonic() < end and child.poll() is None:
        # The second tasks have been given.
        if os.path.exists(events) and sum(e["e"] == "given" for e in run.load(os.path.dirname(events))) > 3:
            break
        time.sleep(0.2)
    time.sleep(1)
    alive = len(home.services())
    also(child)
    child.kill()
    child.wait()
    return alive


def leave_a_yard(home, number):
    """The test program and its guardian die while a companion is stopped. Only `run.py clean` can end its yard now."""
    def kill_guardian(child):
        with open(f"/proc/{child.pid}/task/{child.pid}/children", encoding="ascii") as file:
            for pid in map(int, file.read().split()):
                with open(f"/proc/{pid}/cmdline", "rb") as line:
                    if b"guardian.py" in line.read():
                        os.kill(pid, signal.SIGKILL)

    alive = killed_in_the_middle(home, "companion stopped", number, kill_guardian)
    time.sleep(10)
    left = len(home.services())
    run.clean(home, False)
    case = run.judged(home.path("results", f"t{number}"), home.top)
    planted = os.path.exists(home.path(".ssh/id_ed25519"))
    plant(home)
    if alive < 2 or left != 1:
        return case, f"there were {alive} yards before the kill and {left} after it"
    if home.services() or planted:
        return case, "something was left after `clean`"
    return case, None


def fill_the_disk(home, number):
    """The evidence cannot be written any more. All yards must end, and the owner must hear why."""
    class FullDisk(Watch):
        def event(self, what, /, **more):
            if len(self.events) == 12:
                self.record.close()
                self.record = open("/dev/full", "wb", buffering=0)
            super().event(what, **more)

    try:
        rehearse(home, "good", number, False, FullDisk)
    except OSError as e:
        if e.errno != errno.ENOSPC:
            raise
        # Nothing is left only when the guardian has ended too.
        home.guard_lock().close()
        return judge.Case([], True), "something still runs" if home.services() else None
    return judge.Case([], True), "nobody has noticed it"


def kill_the_watcher(home, number):
    """The test program dies in the middle. The yards must end alone, and the evidence must count as failed."""
    alive = killed_in_the_middle(home, "good", number)
    end = time.monotonic() + 60
    while home.services() and time.monotonic() < end:
        time.sleep(0.2)
    left = home.services()
    home.guard_lock().close()  # Nothing is left only when the guardian has ended too.
    case = run.judged(home.path("results", f"t{number}"), home.top)
    if alive < 2:
        return case, "there were no yards before the kill"
    if left:
        return case, f"still there after a minute: {left}"
    return case, None if case.reasons[0]["code"] == "crash" else "it was not noticed"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    repo = run.REPO
    parser.add_argument("--home", default=os.path.join(repo, "target/rehearsal"))
    parser.add_argument("--built", default=os.path.join(repo, "target"))
    alone = {"killed": kill_the_watcher, "yard left behind": leave_a_yard, "disk full": fill_the_disk}
    parser.add_argument("--only", nargs="*", choices=[*SCENARIOS, *MORE, *alone])
    parser.add_argument("--full", action="store_true", help="every scenario, and fail without the server of the package")
    parser.add_argument("--keep", action="store_true", help="keep the home for a look")
    parser.add_argument("--go-on", help=argparse.SUPPRESS)
    parser.add_argument("--number", type=int, default=0, help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    home, has_server = Home(args.home, purpose="rehearsal"), server_is_there()
    if args.go_on:
        home.check()
        rehearse(home, args.go_on, args.number, has_server)
        return 0
    if args.full and not has_server:
        sys.exit("The server of the package is not there.")
    if not has_server:
        print("There is no server with packages here, so the good run has no package task.", flush=True)
    began, bad = time.monotonic(), []
    prepare(home, args.built)
    plant(home)
    try:
        for number, name in enumerate(args.only or [*SCENARIOS, "killed", *(MORE if args.full else []), *(list(alone)[1:] if args.full else [])]):
            start = time.monotonic()
            try:
                case, problem = (alone[name](home, number) if name in alone else rehearse(home, name, number, has_server))
            except Exception as e:
                case, problem = judge.Case([], True), f"{type(e).__name__}: {e}"
            reasons = [judge.MEANING[c] for c in dict.fromkeys(r["code"] for r in case.reasons)]
            print(f"{'WRONG' if problem else 'right'}  {name}: {'; '.join(reasons[:4]) or 'passed'}"
                  f" ({time.monotonic() - start:.0f} s)", flush=True)
            if problem:
                bad.append(name)
                print(f"       {problem}\n" + "".join(f"       - {r['code']} {r['agent']}: {r['text'][:300]}\n"
                                                      for r in case.reasons[:12]), flush=True)
    finally:
        unplant(home)
        if not args.keep and not bad:
            run.remove_home(home)
    print(f"{len(bad)} of the scenarios went wrong, after {time.monotonic() - began:.0f} s.")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
