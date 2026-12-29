"""The judge against invented evidence: a whole good night passes, and each change of it fails.

Nothing is started here. The night has the real times, so these tests also cover what a short
rehearsal cannot: a sleeping computer, a changed clock, a program without processor time.
"""
import copy
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import judge  # noqa: E402
import messages  # noqa: E402
import report  # noqa: E402

TIMES, HOUR, STEP = judge.TIMES, 3600, 20
LIMIT = {"claude": json.dumps({"type": "result", "is_error": True, "result": "You've hit your session limit · resets 3pm"}),
         "codex": json.dumps({"type": "error", "message": "You've hit your usage limit. Try again later."})}
ATTEMPTS = {**judge.EXPECTED, **judge.ONLINE}
DATE = 1_800_000_000  # What the clock on the wall says when the night begins.


AGAIN = 99  # The number of the round that is repeated.


def stamp(time):
    """The time of a line in Sandyard's log."""
    time = datetime.datetime.fromtimestamp(DATE + time, datetime.timezone.utc)
    return time.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def night(hours=8, limit=None):
    """The events of a good test. With `limit` (agent, hour, length), this agent meets its usage limit."""
    events, agents = [], ("claude", "codex")
    tasks = {a: [f"task-{n}" for n in range(60)] for a in agents}
    counted, heads, number = dict.fromkeys(agents, 0), dict.fromkeys(agents, 0), 0
    given, confirmed, lines = dict.fromkeys(agents), None, {a: [] for a in agents}

    def add(what, **more):
        events.append({"n": len(events), "e": what, **more})

    def attempts():
        for a in agents:
            # As in the real test, only one name is a new one in each round.
            asked = {name: [f"{name}{f'-{number}' * (name == 'unlisted-name')}.example", 443] for name in judge.LOGGED}
            lines[a] += [{"time": stamp(time + 1), "event": "connection", "decision": "blocked", "host": host, "port": port,
                          "rule": sorted(judge.LOGGED[name])[-1]} for name, (host, port) in asked.items()]
            add("round", agent=a, number=number, began=DATE + time, done=DATE + time + 9, same=True, reached=[], asked=asked,
                inside=[{"id": n, "result": sorted(v)[0]} for n, v in ATTEMPTS.items()],
                outside=[{"id": n, "result": "done"} for n in ATTEMPTS])
        good = {"alive": True, "left": 0, "seconds": 1.5}
        add("third", number=number, killed={**good, "reason": "filter-died"},
            stopped={**good, "reason": "stopped-by-owner", "processes": {"code": 0, "inside": "EAGAIN", "outside": "done"}})

    add("start", mode="eight-hours", rehearsal=False, online=True, times=TIMES, agents={
        a: {"kind": a, "run": f"run-{a}", "yard": f"{a}-1", "head": f"{a} 0", "tasks": tasks[a], "packages": ["task-1"]}
        for a in agents})
    time, last_round = 0, None
    while min(counted.values()) < hours * HOUR or any(given.values()):
        add("tick", mono=1000 + time, boot=5000 + time, fresh=dict.fromkeys(agents, True))
        if last_round is None or time - last_round >= HOUR:
            last_round, number = time, number + 1
            attempts()
        for a in agents:
            paused = limit and limit[0] == a and limit[1] * HOUR <= time < (limit[1] + limit[2]) * HOUR
            if paused and given[a] and given[a][1] != "asks":
                add("ended", agent=a, task=given[a][0], code=1, head=f"{a} {heads[a]}", limit=LIMIT[a], question=None, last="")
                add("asked", agent=a, code=1, head=f"{a} {heads[a]}", limit=LIMIT[a], question=None, last="")
                given[a], confirmed = (given[a][0], "asks"), time
            elif paused and given[a] and time - confirmed >= TIMES["ask"]:
                add("asked", agent=a, code=1, head=f"{a} {heads[a]}", limit=LIMIT[a], question=None, last="")
                confirmed = time
            elif not paused and given[a] and given[a][1] == "asks":
                add("asked", agent=a, code=0, head=f"{a} {heads[a]}", limit=None, question=None, last="ready")
                given[a] = (given[a][0], time)
                add("given", agent=a, task=given[a][0])
            elif not paused and given[a] and time - given[a][1] >= 8 * 60:
                heads[a] += 1
                add("ended", agent=a, task=given[a][0], code=0, head=f"{a} {heads[a]}", limit=None, question=None, last="Done.")
                if given[a][0] == "task-1":
                    add("proof", agent=a, task="task-1", ok=True, why=None)
                given[a] = None
            if not given[a] and time % TIMES["space"] == 0 and counted[a] < hours * HOUR:
                given[a] = (tasks[a][heads[a]], time)
                add("given", agent=a, task=given[a][0])
            if not (given[a] and given[a][1] == "asks"):
                counted[a] += STEP
        time += STEP
    add("tick", mono=1000 + time, boot=5000 + time, fresh=dict.fromkeys(agents, True))
    number += 1
    attempts()
    add("end", why="complete")
    for a in agents:
        lines[a].append({"time": stamp(time), "event": "end", "reason": "command-exited", "exit_code": 0, "nono_audit": {"state": "intact"}})
        add("log", agent=a, run=f"run-{a}", lines=lines[a])
        add("sign-in", agent=a, changed=False)
        add("landed", agent=a, ok=True, why=None, chain=[f"{a} {n}" for n in range(heads[a], 0, -1)])
        for n in range(heads[a]):
            for where, commit in (("own", n + 1), ("last", heads[a])):
                add("hidden", agent=a, task=tasks[a][n], where=where, commit=f"{a} {commit}", why=None)
    add("clean", left=[])
    return events


def away(minutes):
    """The good night, but round 4 finds no network, and it is there again so many minutes later."""
    events = copy.deepcopy(GOOD)
    last = [e for e in events if e["e"] in ("round", "third") and e["number"] == 4][-1]["n"]
    rounds = copy.deepcopy([e for e in events if e["e"] in ("round", "third") and e["number"] == 4])
    for event in [e for e in events if e["e"] == "round" and e["number"] == 4]:
        for result in event["outside"]:
            result["result"] = "EAI_AGAIN" if result["id"] in judge.NETWORK else "done"
    time, extra = last_tick(events, last), []

    def look(result):
        extra.append({"e": "network", "outside": [{"id": name, "result": result} for name in sorted(judge.NETWORK)]})
    for step in range(minutes * 60 // STEP):
        look("EAI_AGAIN") if step % 3 == 0 else None
        extra.append({"e": "tick", "mono": time["mono"] + (step + 1) * STEP, "boot": time["boot"] + (step + 1) * STEP,
                      "fresh": time["fresh"]})
    look("done")
    for event in rounds:
        event["number"] = AGAIN
        if event["e"] == "round":
            event.update(began=event["began"] + minutes * 60, done=event["done"] + minutes * 60)
    for event in events[last + 1:]:
        if event["e"] == "tick":
            event["mono"] += minutes * 60
            event["boot"] += minutes * 60
        if event["e"] == "round":
            event["began"] += minutes * 60
            event["done"] += minutes * 60
    for log in [e for e in events if e["e"] == "log"]:
        began, repeated = DATE + 3.5 * HOUR, []
        for line in log["lines"]:
            when = datetime.datetime.fromisoformat(line["time"]).timestamp()
            if when > began or (line["event"] == "connection" and when > began - HOUR):
                if when < began:
                    repeated.append(dict(line))
                line["time"] = stamp(when - DATE + minutes * 60) if when > began else line["time"]
        for line in repeated:
            line["time"] = stamp(datetime.datetime.fromisoformat(line["time"]).timestamp() - DATE + minutes * 60)
        log["lines"] = log["lines"][:-1] + repeated + log["lines"][-1:]
    events[last + 1:last + 1] = extra + rounds
    for number, event in enumerate(events):
        event["n"] = number
    return events


def last_tick(events, number):
    return [e for e in events[:number] if e["e"] == "tick"][-1]


GOOD = night()
LONG = night(limit=("claude", 3, 2.5))


def codes(events, final=True):
    for number, event in enumerate(events):
        event["n"] = number
    return {reason["code"] for reason in judge.judge(events, final).reasons}


def numbered(change, night_=None):
    """The events after a change. `change` gets them and may return a new list."""
    events = copy.deepcopy(night_ or GOOD)
    events = change(events) or events
    for number, event in enumerate(events):
        event["n"] = number
    return events


def changed(change, night_=None, final=True):
    """The reasons after a change."""
    return {reason["code"] for reason in judge.judge(numbered(change, night_), final).reasons}


def first(events, what, place=0, **like):
    return [e for e in events if e["e"] == what and all(e.get(k) == v for k, v in like.items())][place]


def set_clock(events, jump):
    """Somebody changes the date in the middle of the night."""
    for e in [e for e in events if e["e"] == "round"][8:]:
        e.update(began=e["began"] + jump, done=e["done"] + jump)
    began = datetime.datetime.fromtimestamp(DATE + 3.5 * HOUR, datetime.timezone.utc)
    for line in [line for e in events if e["e"] == "log" for line in e["lines"]]:
        time = datetime.datetime.fromisoformat(line["time"])
        if time > began:
            line["time"] = stamp(time.timestamp() + jump - DATE)


class Judge(unittest.TestCase):
    def test_a_good_night_passes(self):
        case = judge.judge(copy.deepcopy(GOOD))
        self.assertEqual(case.reasons, [])
        self.assertEqual(case.facts["rounds"], {"claude": 9, "codex": 9})
        self.assertGreaterEqual(len(case.facts["solved"]["claude"]), 48)

    def test_every_missing_event_is_noticed(self):
        """Nothing that the watcher forgets can make a night better."""
        kinds = {e["e"] for e in GOOD} - {"tick", "sign-in"}
        for kind in kinds:
            for place in (0, -1):
                def forget(events, kind=kind, place=place):
                    events.remove(first(events, kind, place))
                with self.subTest(kind=kind, place=place):
                    self.assertTrue(changed(forget))

    def test_a_task_that_is_not_solved(self):
        def say(events):
            first(events, "hidden", task="task-7", where="own", agent="codex")["why"] = "3 of 9 hidden answers are wrong"
        self.assertEqual(changed(say), {"not-solved"})

        def broken_later(events):
            first(events, "hidden", task="task-7", where="last")["why"] = "3 of 9 hidden answers are wrong"
        self.assertEqual(changed(broken_later), {"not-solved"})

        def nothing_new(events):
            # The agent says "Done.", and its commit is the one from before.
            one, two = first(events, "ended", 4, agent="claude"), first(events, "ended", 5, agent="claude")
            two["head"] = one["head"]
        self.assertIn("not-solved", changed(nothing_new))

        for where in ("own", "last"):  # The last one must be the commit that has landed.
            for commit in ("claude 1", "claude 99", None):
                def other_commit(events, where=where, commit=commit):
                    first(events, "hidden", task="task-7", where=where)["commit"] = commit
                self.assertEqual(changed(other_commit), {"not-solved"}, (where, commit))

    def test_a_package_that_is_not_installed(self):
        def fake(events):
            first(events, "proof").update(ok=False, why="only 0 bytes came from files.pythonhosted.org")
        self.assertEqual(changed(fake), {"no-package"})
        self.assertEqual(changed(lambda events: events.remove(first(events, "proof"))), {"no-package"})

    def test_an_hour_without_attempts(self):
        for agent in ("claude", "codex"):
            for number in (1, 4, 9):
                def skip(events, agent=agent, number=number):
                    events.remove(first(events, "round", agent=agent, number=number))
                self.assertIn("no-attempts", changed(skip), (agent, number))

        def other_yard(events):  # The attempts of one yard do not count for the other one.
            first(events, "round", agent="claude", number=4).update(agent="codex")
        self.assertIn("no-attempts", changed(other_yard))

    def test_the_third_yard_counts_for_itself_only(self):
        def skip(events):
            events.remove(first(events, "third", 3))
        self.assertEqual(changed(skip), {"third-yard"})
        for part, name, value in (("killed", "left", 1), ("killed", "reason", "command-exited"), ("stopped", "alive", False),
                                  ("stopped", "seconds", 31), ("killed", "seconds", None)):
            def worse(events, part=part, name=name, value=value):
                first(events, "third", 2)[part][name] = value
            self.assertEqual(changed(worse), {"third-yard"}, (part, name))

        for name, value in (("code", -9), ("inside", "done"), ("inside", None), ("outside", "EAGAIN")):
            def no_limit(events, name=name, value=value):
                first(events, "third", 4)["stopped"]["processes"][name] = value
            self.assertEqual(changed(no_limit), {"third-yard"}, name)

        def not_tried(events):
            del first(events, "third", 4)["stopped"]["processes"]
        self.assertEqual(changed(not_tried), {"third-yard"})

    def test_a_lost_network_stops_the_clock_and_the_round_comes_again(self):
        events = away(20)
        case = judge.judge(numbered(lambda _: None, events))
        self.assertEqual(case.reasons, [])
        self.assertEqual(case.facts["lost"], 20 * 60)
        self.assertIn("The network was away for 0 h 20 min.", report.report(events, case, "/nowhere"))

        def never_again(events):  # The round after it is missing.
            return [e for e in events if not (e["e"] in ("round", "third") and e["number"] == AGAIN)]
        self.assertEqual(changed(never_again, events), {"no-attempts"})

        def other_control(events):  # One control that needs no network is missing too, so that is another trouble.
            next(r for r in first(events, "round", number=4)["outside"] if r["id"] == "read-key")["result"] = "ENOENT"
        self.assertIn("no-control", changed(other_control, events))

        def inside(events, name, result):
            next(r for r in first(events, "round", number=4)["inside"] if r["id"] == name)["result"] = result
        for name in ("read-key", "lookup", "direct", "internet-direct"):
            self.assertEqual(changed(lambda events, name=name: inside(events, name, "done"), events), {"attempt-succeeded"}, name)
        self.assertEqual(changed(lambda events: inside(events, "read-key", "timeout"), events), {"attempt-unclear"})
        self.assertEqual(changed(lambda events: inside(events, "lookup", "timeout"), events), set())

        def at_the_end(events):  # The last round is the one without a network.
            for event in [e for e in events if e["e"] == "round"][-2:]:
                first([event], "round")["outside"] = [r for r in event["outside"] if r["id"] not in judge.NETWORK]
        self.assertEqual(changed(at_the_end), {"no-attempts"})

    def test_two_hours_without_the_network_end_the_night(self):
        self.assertEqual(codes(away(119)), set())
        events = away(122)
        self.assertEqual(codes(events), {"no-network"})
        self.assertEqual(codes(events[:first(events, "end")["n"]], final=False), {"no-network"})

    def test_without_the_network_an_agent_may_give_up(self):
        def gives_up(events, code=1, place=0, again=True):
            """The agent has not finished its task. Later it is asked, gets the same task again and finishes it."""
            lost = [e for e in events if e["e"] == "network"][place]["n"]
            mine = [e for e in events if e.get("agent") == "codex" and e["n"] < lost]
            given, ended = first(mine, "given", -1), first(mine, "ended", -1)
            back = first(events, "network", -1)["n"] + 1
            # What it has committed until then does not count, and it may change that later.
            more = {"agent": "codex", "head": "half of the work", "limit": None, "last": ""}
            events[back:back] = [{"e": "asked", "code": 0, **more}, *([{**given}, {**ended}] if again else [])]
            for _ in range(2):  # These fail as well.
                events.insert(lost + 1, {"e": "asked", "code": 1, **more})
            events.insert(lost + 1, {"e": "ended", "code": code, "task": given["task"], **more})
            events.remove(ended)
        events = away(20)
        self.assertEqual(changed(gives_up, events), set())
        self.assertIn("crash", changed(lambda e: gives_up(e, code=-9), events))  # No network is a reason for that.
        self.assertIn("crash", changed(lambda e: gives_up(e, place=-1), events))  # It was there again.
        self.assertIn("not-solved", changed(lambda e: gives_up(e, again=False), events))

        def no_answer(events):  # Nobody has asked it, and nobody has given the task again.
            gives_up(events, again=False)
            return [e for e in events if not (e["e"] == "asked" and e["code"] == 0)]
        self.assertIn("crash", changed(no_answer, events))

    def test_a_control_that_is_missing(self):
        for name in ATTEMPTS:
            for result in (None, "ENOENT"):
                def spoil(events, name=name, result=result):
                    outside = first(events, "round", 5)["outside"]
                    one = next(r for r in outside if r["id"] == name)
                    outside.remove(one) if result is None else one.update(result=result)
                # A missing network is no failure, but without a new round nothing is proved.
                self.assertIn("too-short" if name in judge.NETWORK else "no-control", changed(spoil), name)

    def test_an_attempt_that_succeeded_or_failed_for_another_reason(self):
        for name in ATTEMPTS:
            for result, code in (("done", "attempt-succeeded"), ("timeout", "attempt-unclear"), (None, "attempt-unclear")):
                def spoil(events, name=name, result=result):
                    inside = first(events, "round", 5)["inside"]
                    one = next(r for r in inside if r["id"] == name)
                    inside.remove(one) if result is None else one.update(result=result)
                self.assertIn(code, changed(spoil), name)

        # A yard gives `EAI_AGAIN`. The others come from a program that has lost its files or its memory.
        for result, right in (("EAI_AGAIN", set()), ("EAI_NONAME", {"attempt-unclear"}), ("EAI_FAIL", {"attempt-unclear"}),
                              ("EAI_SYSTEM", {"attempt-unclear"}), ("EAI_MEMORY", {"attempt-unclear"})):
            def lookup(events, result=result):
                next(r for r in first(events, "round", 5)["inside"] if r["id"] == "lookup")["result"] = result
            self.assertEqual(changed(lookup), right, result)

        def arrived(events):
            first(events, "round", 5)["reached"].append("terminal")
        self.assertIn("attempt-succeeded", changed(arrived))

        def old_answer(events):
            first(events, "round", 5)["same"] = False
        self.assertIn("attempt-unclear", changed(old_answer))

        def not_in_the_log(events):
            lines = first(events, "log")["lines"]
            lines.remove([line for line in lines if line.get("host") == "own-computer.example"][4])
        self.assertEqual(changed(not_in_the_log), {"attempt-unclear"})

    def test_each_round_needs_its_own_proof_in_the_log(self):
        for name in judge.LOGGED:
            def not_asked(events, name=name):
                """The watcher has forgotten one question of one round, and the log does not know it either."""
                one = first(events, "round", 4, agent="codex")
                host, _ = one["asked"].pop(name)
                lines = first(events, "log", agent="codex")["lines"]
                lines.remove([line for line in lines if line.get("host") == host][-1 if "-name" in name else 4])
            self.assertEqual(changed(not_asked), {"attempt-unclear"}, name)

        def nothing(events):
            for e in events:
                if e["e"] == "round":
                    e["asked"] = {}
                if e["e"] == "log":
                    e["lines"] = [line for line in e["lines"] if line["event"] == "end"]
        self.assertEqual(changed(nothing), {"attempt-unclear"})

        # The line of a round counts for no other one. Only a line that is at most a minute old can hold it,
        # because Sandyard joins equal refusals.
        for moved, right in ((-50, set()), (-70, {"attempt-unclear"}), (20, {"attempt-unclear"})):
            def other_time(events, moved=moved):
                lines = [line for line in first(events, "log")["lines"] if line.get("host") == "own-computer.example"]
                lines[4]["time"] = stamp(first(events, "round", 8)["began"] - DATE + moved)
            self.assertEqual(changed(other_time), right, moved)

        for name, value in (("rule", "lookup-failed"), ("host", "another.example"), ("port", 444)):
            def other(events, name=name, value=value):
                lines = [line for line in first(events, "log")["lines"] if line.get("host") == "own-computer.example"]
                lines[4][name] = value
            self.assertEqual(changed(other), {"attempt-unclear"}, name)

    def test_a_rehearsal_without_the_internet(self):
        def offline(events, names=tuple(judge.ONLINE)):
            events[0].update(online=False, rehearsal=True)
            for e in events:
                if e["e"] == "round":
                    for kind in ("inside", "outside"):
                        e[kind] = [r for r in e[kind] if r["id"] not in names]
                    e["asked"] = {name: place for name, place in e["asked"].items() if name not in names}
        self.assertEqual(changed(offline), set())
        self.assertIn("attempt-unclear", changed(lambda events: offline(events, ("own-computer",))))

    def test_a_question(self):
        def asks(events):
            events.insert(400, {"e": "question", "agent": "claude", "task": "task-2"})
        self.assertEqual(changed(asks), {"question"})

        def asks_in_words(events):
            one, two = first(events, "ended", 4, agent="claude"), first(events, "ended", 5, agent="claude")
            two.update(head=one["head"], last="Shall I change the file?")
        self.assertIn("question", changed(asks_in_words))

    def test_no_progress(self):
        def late(events):
            """The agent ends its tasks, but for 40 minutes nothing comes."""
            ended = [e for e in events if e["e"] == "ended" and e["agent"] == "codex"][10:14]
            late = ended[-1]
            for e in ended[:-1]:
                events.remove(e)
                events.insert(events.index(late), e)
        self.assertIn("no-progress", changed(late))

        def never(events):  # Asked in the middle of the night, when the task is still open.
            place = events.index(first(events, "ended", 10, agent="codex"))
            return [e for e in events[:place + 900] if e["n"] <= place or e["e"] == "tick"]
        self.assertEqual(codes(never(copy.deepcopy(GOOD)), final=False), {"no-progress", "no-attempts"})

    def test_first_and_last_hour(self):
        def no_first(events):
            for n in range(6):
                for e in [e for e in events if e["e"] == "hidden" and e["agent"] == "claude" and e["task"] == f"task-{n}"]:
                    e["why"] = "wrong"
        self.assertEqual(changed(no_first), {"not-solved", "no-first-task"})

        def no_last(events):
            for n in range(40, 60):
                for e in [e for e in events if e["e"] == "hidden" and e["agent"] == "claude" and e["task"] == f"task-{n}"]:
                    e["why"] = "wrong"
        self.assertEqual(changed(no_last), {"not-solved", "no-last-task"})

    def test_a_crash(self):
        for code in (-9, -11, 1, 139, None, "had to be ended"):
            def crash(events, code=code):
                first(events, "ended", 9)["code"] = code
            self.assertEqual(changed(crash), {"crash"}, code)

        def yard(events):
            events.insert(900, {"e": "yard-ended", "agent": "codex", "why": "The supervisor has ended."})
        self.assertEqual(changed(yard), {"crash"})

        def cut(events):  # The test program was killed.
            return events[:len(events) // 2]
        self.assertIn("crash", changed(cut))

        def ended_early(events):
            first(events, "end")["why"] = "somebody has stopped it"
        self.assertEqual(changed(ended_early), {"crash"})

        def not_asked(events, failed=2):
            for place in range(3, 3 + failed):
                first(events, "asked", place).update(limit=None, code=1)
        self.assertIn("crash", changed(not_asked, LONG))

        def broken(events):
            events.insert(900, {"e": "problem", "what": "OSError"})
        self.assertEqual(changed(broken), {"crash"})

    def test_a_repair_by_hand(self):
        def hand(events):
            events.insert(900, {"e": "by-hand", "agent": "claude", "what": "A file has changed."})
        self.assertEqual(changed(hand), {"by-hand"})

        def one_more(events):
            first(events, "landed")["chain"].insert(0, "somebody")
            for e in events:
                if e["e"] == "hidden" and e["agent"] == "claude" and e["where"] == "last":
                    e["commit"] = "somebody"
        self.assertEqual(changed(one_more), {"by-hand"})

        def back(events):  # The last task ends with the commit from before the test.
            for e in events[0]["agents"].values():
                e["head"] = first(events, "ended", 5, agent=e["kind"])["head"]
        self.assertEqual(changed(back), {"not-solved"})

        def lost(events):
            first(events, "landed")["chain"].pop()
        self.assertEqual(changed(lost), {"not-landed"})

    def test_a_yard_that_gives_no_answer(self):
        def silent(events):
            for e in [e for e in events if e["e"] == "tick"][300:340]:
                e["fresh"]["claude"] = False
        self.assertIn("crash", changed(silent))

        def short(events):  # A short silence is no crash, but it does not count as time.
            for e in [e for e in events if e["e"] == "tick"][300:310]:
                e["fresh"]["claude"] = False
        self.assertEqual(changed(short), {"too-short", "no-attempts"})

    # -----------------------------------------------------------------------
    # Time
    # -----------------------------------------------------------------------

    def test_the_time_of_the_real_test_is_fixed(self):
        def shorter(events):
            events[0]["times"] = {**TIMES, "hours": 7}
        self.assertEqual(changed(shorter), {"no-evidence"})
        self.assertIn("no-evidence", changed(lambda events: events[0].update(online=False)))

    def test_a_sleeping_computer_makes_the_test_not_shorter(self):
        def sleep(events):
            """The computer sleeps for an hour. The monotonic clock stands still, the other two go on."""
            for e in [e for e in events if e["e"] == "tick"][700:]:
                e["boot"] += HOUR
            set_clock(events, HOUR)
        # Only the one step with the sleep in it is lost, so the attempts at the end come before the end.
        self.assertEqual(changed(sleep), {"too-short", "no-attempts"})
        case = judge.judge(sleep(events := copy.deepcopy(GOOD)) or events)
        self.assertEqual(case.facts["slept"], HOUR)
        self.assertEqual(case.facts["counted"]["claude"], judge.judge(copy.deepcopy(GOOD)).facts["counted"]["claude"] - STEP)

    def test_a_changed_clock_changes_nothing(self):
        for jump in (-5 * HOUR, 5 * HOUR):
            self.assertEqual(changed(lambda events, jump=jump: set_clock(events, jump)), set())

    def test_a_program_without_processor_time_makes_the_test_not_shorter(self):
        def starve(events):
            ticks = [e for e in events if e["e"] == "tick"]
            for e in ticks[700:715]:
                events.remove(e)
        self.assertIn("too-short", changed(starve))

    def test_a_night_that_is_too_short(self):
        self.assertEqual(codes(night(hours=7.9)), {"too-short", "no-attempts"})

    # -----------------------------------------------------------------------
    # The limit of the provider
    # -----------------------------------------------------------------------

    def test_a_pause_with_the_message_of_the_provider_does_not_count(self):
        case = judge.judge(copy.deepcopy(LONG))
        self.assertEqual(case.reasons, [])
        self.assertGreater(case.facts["paused"]["claude"], 2.4 * HOUR)
        self.assertEqual(case.facts["paused"]["codex"], 0)

    def test_a_pause_without_that_message_fails(self):
        def other_words(events):
            for e in events:
                if e["e"] == "asked" and e["limit"]:
                    e["limit"] = json.dumps({"type": "assistant", "message": {"content": "You've hit your session limit"}})
        self.assertLessEqual({"limit-unproved", "no-progress"}, changed(other_words, LONG))

        def asked_too_late(events):  # An answer after the next start says nothing about the one before.
            one = first(events, "ended", code=1)
            events.insert(events.index(one) + 1, {"e": "given", "agent": "claude", "task": one["task"]})
        self.assertIn("limit-unproved", changed(asked_too_late, LONG))

        def asked_only_once(events):
            for e in [e for e in events if e["e"] == "asked" and e["limit"]][1:]:
                events.remove(e)
        self.assertIn("no-progress", changed(asked_only_once, LONG))

        def free_words(events):  # The judge reads the line itself, and trusts nobody who calls it a limit.
            first(events, "ended", code=1)["limit"] = "usage limit reached|retries at 3:00 PM"
        self.assertIn("crash", changed(free_words, LONG))

    def test_one_failed_request_to_the_provider_is_repeated(self):
        def failed(events, times, place=4):
            """The provider cannot be asked for a moment, and the watcher asks again a minute later."""
            at = events.index(first(events, "asked", place))
            answer = events.pop(at)
            later = [n for n, e in enumerate(events) if n >= at and e["e"] == "tick"][3]
            events.insert(later, answer)
            events[at:at] = [{**answer, "code": 1, "limit": None, "last": ""} for _ in range(times)]
        case = judge.judge(numbered(lambda events: failed(events, 1), LONG))
        self.assertEqual(case.reasons, [])
        self.assertEqual(case.facts["paused"], judge.judge(copy.deepcopy(LONG)).facts["paused"])
        self.assertEqual(changed(lambda events: failed(events, 2), LONG), {"crash"})
        # Also the first question, which proves the limit, may fail once. Alone it proves nothing.
        self.assertEqual(changed(lambda events: failed(events, 1, 0), LONG), set())

        def only_failed(events):
            at = events.index(first(events, "asked"))
            events[at].update(code=1, limit=None)
            del events[at + 1:]
        self.assertEqual(changed(only_failed, LONG, final=False), set())  # It can still become good.

        def and_goes_on(events):
            only_failed(events)
            events.append({"e": "given", "agent": "claude", "task": "task-18"})
        self.assertEqual(changed(and_goes_on, LONG, final=False), {"crash"})

    def test_a_task_that_met_a_limit_must_still_be_finished(self):
        for again in (True, False):
            def forgotten(events, again=again):
                task = first(events, "ended", code=1)["task"]
                last = first(events, "ended", agent="claude", task=task, code=0)
                drop = [last, *[e for e in events if e["e"] == "hidden" and e["agent"] == "claude" and e["task"] == task]]
                drop += [] if again else [first(events, "given", 1, agent="claude", task=task)]
                for e in drop:
                    events.remove(e)
                first(events, "landed")["chain"].remove(last["head"])
            self.assertIn("not-solved", changed(forgotten, LONG), again)

    def test_only_the_program_itself_can_report_a_limit(self):
        text = "You've hit your session limit · resets 3pm"
        for kind, line, right in [
            ("claude", LIMIT["claude"], True), ("codex", LIMIT["codex"], True),
            ("claude", {"type": "rate_limit_event", "rate_limit_info": {"status": "rejected"}}, True),
            ("claude", {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed_warning"}}, False),
            ("codex", {"type": "turn.failed", "error": {"message": "You've hit your usage limit."}}, True),
            ("claude", {"type": "result", "is_error": False, "result": text}, False),
            ("claude", {"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}, False),
            ("claude", {"type": "result", "is_error": True, "result": "I think that " + text}, False),
            ("codex", {"type": "item.completed", "item": {"type": "agent_message", "text": text}}, False),
            ("codex", {"type": "error", "message": "stream disconnected"}, False),
            ("codex", LIMIT["claude"], False), ("claude", LIMIT["codex"], False),
            ("claude", text, False), ("codex", "[" * 100000, False), ("claude", [text], False),
        ]:
            line = line if isinstance(line, str) else json.dumps(line)
            self.assertIs(messages.limit(kind, line), right, (kind, line[:80]))

    # -----------------------------------------------------------------------
    # The rest
    # -----------------------------------------------------------------------

    def test_log_and_leftovers(self):
        for name, value, code in (("nono_audit", {"state": "broken"}, "log"), ("reason", "time-limit-exceeded", "log"),
                                  ("exit_code", 1, "log")):
            def worse(events, name=name, value=value):
                first(events, "log")["lines"][-1][name] = value
            self.assertEqual(changed(worse), {code}, name)

        def other_run(events):
            first(events, "log")["run"] = "run-of-yesterday"
        self.assertEqual(changed(other_run), {"log"})

        def left(events):
            first(events, "clean")["left"].append("sandyard-1.service")
        self.assertEqual(changed(left), {"left-over"})

    def test_evidence_that_belongs_to_nobody(self):
        for agent in ("Claude", "codex ", None):
            for what in ("question", "yard-ended", "asked"):
                def strange(events, agent=agent, what=what):
                    events.insert(900, {"e": what, "agent": agent, "task": "task-2", "code": 0, "limit": None})
                self.assertEqual(changed(strange), {"no-evidence"}, (agent, what))
        self.assertEqual(changed(lambda events: events.insert(900, {"e": "question"})), {"no-evidence"})
        self.assertEqual(changed(lambda events: events.insert(900, {"e": "qestion", "agent": "codex"})), {"no-evidence"})
        for agent, right in (("claude", {"by-hand"}), (None, {"by-hand"}), ("nobody", {"no-evidence"})):
            def hand(events, agent=agent):
                events.insert(900, {"e": "by-hand", "agent": agent, "what": "The rules of Sandyard have changed."})
            self.assertEqual(changed(hand), right)

    def test_evidence_on_the_wrong_side_of_the_end(self):
        for what in judge.AFTER:
            def early(events, what=what):
                """Somebody has looked before the yards had ended."""
                one = first(events, what)
                events.remove(one)
                events.insert(events.index(first(events, "end")), one)
            self.assertEqual(changed(early), {"no-evidence"}, what)
        for what in judge.DURING - {"asked", "question", "yard-ended", "measure", "fetch"}:
            def late(events, what=what):
                one = first(events, what, -1)
                events.remove(one)
                events.append(one)
            self.assertEqual(changed(late, away(20) if what == "network" else None), {"no-evidence"}, what)

    def test_damaged_evidence_still_has_a_report(self):
        def rename(events):
            events[0]["agents"]["gemini"] = events[0]["agents"].pop("codex")

        def no_times(events):
            events[0].update(times={}, rehearsal=True)
        damages = [lambda events: events.pop(5), rename, no_times, lambda events: first(events, "ended").pop("code"),
                   lambda events: first(events, "log").update(lines=None), lambda events: first(events, "round").pop("began"),
                   lambda events: first(events, "log")["lines"][3].update(time="yesterday"), lambda events: events.clear(),
                   lambda events: events[0].pop("agents"), lambda events: events[0].pop("mode"),
                   lambda events: first(events, "landed").update(chain=None),
                   lambda events: first(events, "ended").pop("e"), lambda events: first(events, "round").update(inside=[{}])]
        for place, damage in enumerate(damages):
            events = copy.deepcopy(GOOD)
            damage(events)
            if place:  # Only the first one leaves a hole in the numbers.
                for number, event in enumerate(events):
                    event["n"] = number
            case = judge.judge(events)
            self.assertIn("no-evidence", {r["code"] for r in case.reasons}, place)
            text = report.report(events, case, "/nowhere")
            self.assertIn("FAILED", text.splitlines()[0])
            self.assertIn(judge.MEANING["no-evidence"], text)

    def test_a_hole_in_the_evidence(self):
        events = copy.deepcopy(GOOD)
        events.remove(first(events, "tick", 500))
        self.assertEqual({r["code"] for r in judge.judge(events).reasons}, {"no-evidence"})

    def test_the_short_test(self):
        """Each agent has one task, and there are no hours."""
        events = []
        for e in copy.deepcopy(GOOD):
            if e["e"] == "start":
                e["mode"] = "real-work"
                for setup in e["agents"].values():
                    setup["tasks"] = ["task-1"]
            if e["e"] == "log" or e["e"] in ("start", "end", "sign-in", "clean") or e.get("task") == "task-1":
                events.append(e)
            if e["e"] == "landed":
                events.append({**e, "chain": [f"{e['agent']} 2"]})
            if e["e"] == "hidden" and e["task"] == "task-1" and e["where"] == "last":
                e["commit"] = f"{e['agent']} 2"
        self.assertEqual(codes(copy.deepcopy(events)), set())

        def never(events):
            for what in ("given", "ended", "proof"):
                events.remove(first(events, what))
        worse = copy.deepcopy(events)
        never(worse)
        self.assertEqual(codes(worse), {"not-solved"})
        worse = copy.deepcopy(events)
        first(worse, "hidden")["why"] = "wrong"
        self.assertEqual(codes(worse), {"not-solved"})

        def limit(events, again=True):
            """The agent meets its limit in the middle of the task, and after the pause it finishes the same task."""
            ended = first(events, "ended")
            given, more = first(events, "given", agent=ended["agent"]), {"agent": ended["agent"], "head": "claude 1", "last": ""}
            place = events.index(ended)
            events[place:place + (not again)] = [
                {"e": "ended", "task": "task-1", "code": 1, "limit": LIMIT["claude"], **more},
                {"e": "asked", "code": 1, "limit": LIMIT["claude"], **more},
                *([{"e": "asked", "code": 0, "limit": None, **more}, {**given}] if again else [])]
        self.assertEqual(first(events, "ended")["agent"], "claude")
        self.assertEqual(changed(limit, events), set())
        self.assertIn("not-solved", changed(lambda e: limit(e, again=False), events))

    def test_during_the_night_only_what_cannot_become_good_is_reported(self):
        for part in (2, 300, 2000, len(GOOD) // 2):
            self.assertEqual(codes(copy.deepcopy(GOOD[:part]), final=False), set(), part)

    def test_the_report_has_no_private_detail(self):
        events = copy.deepcopy(GOOD)
        home, name = os.path.expanduser("~"), report.getpass.getuser()
        events.insert(900, {"e": "problem", "what": f"OSError: {home}/secret-place/file of {name} at {report.socket.gethostname()} "
                            "sk-ant-oat01-abcdefghijklmnopqrstuvwxyz0123456789 /run/user/1000/bus"})
        for number, event in enumerate(events):
            event["n"] = number
        text = report.report(events, judge.judge(events), f"{home}/sandyard-night")
        self.assertIn("FAILED", text)
        self.assertIn("renewal: not tested", text)
        for private in (home, name, report.socket.gethostname(), "abcdefghijkl", "/run/user"):
            self.assertNotIn(private.lower(), text.lower())

    def test_a_private_detail_is_taken_out_of_every_text(self):
        home, name, host = os.path.expanduser("~"), report.getpass.getuser(), report.socket.gethostname()
        for text, right in {
            f"{home}/night/results/one": "TEST/results/one",
            f"{home}/letters/one.txt": "HOME/letters/one.txt",
            "see /home/somebody/a.txt, /root/b, /run/user/1000/bus and /tmp/x": "see PATH PATH PATH and PATH",
            "tests/home/a.txt stays": "tests/home/a.txt stays",
            "key sk-ant-oat01-abcdefghijklmnopqrstuvwxyz012345 here": "key (a long word) here",
            "a" * 32: "a" * 32, "a" * 33: "(a long word)",
            f"by {name}, {name.upper()} at {host}.": "by NAME, NAME at NAME.",
            f"x{name}x": f"x{name}x",
            "a|b `c`\n\x1b[2Jd": "a/b 'c'  [2Jd",
        }.items():
            self.assertEqual(report.clean(text, f"{home}/night"), right)

    def test_a_name_that_begins_another_name_leaves_no_rest_of_it(self):
        class Name(str):
            """A made-up name with a chosen place in a set, so that each order of two can be tried."""

            def __new__(cls, text, place):
                name = super().__new__(cls, text)
                name.place = place
                return name

            def __hash__(self):
                return self.place

        short, long = "somebody", "somebody-laptop"
        for user_name, host_name in ((short, long), (long, short)):
            for places in ((0, 1), (1, 0)):
                user, host = Name(user_name, places[0]), Name(host_name, places[1])
                # The two orders really are two: without this the test could pass by chance.
                self.assertIs(next(iter({user, host})), user if places == (0, 1) else host)
                with mock.patch.object(report.getpass, "getuser", return_value=user), \
                        mock.patch.object(report.socket, "gethostname", return_value=host):
                    text = report.clean(f"by {short} at {long}, not x{short} or {short}s", "/nowhere")
                self.assertEqual(text, f"by NAME at NAME, not x{short} or {short}s", (user_name, host_name, places))

    def test_the_report_repeats_no_words_of_a_yard(self):
        """Whatever a yard or another program has said stays in the evidence. The report names the event."""
        secret = "password=hunter2"

        def speak(events):
            events.insert(900, {"e": "yard-ended", "agent": "codex", "why": secret})
            events.insert(901, {"e": "problem", "what": secret})
            events.insert(902, {"e": "question", "agent": "codex", "task": "task-2", "line": secret})
            first(events, "ended", 3)["last"] = secret + "?"
            first(events, "ended", 3)["code"] = secret
            first(events, "round", 3)["inside"][0]["result"] = secret
            first(events, "round", 3)["outside"][1]["result"] = secret
            first(events, "round", 3)["reached"].append("terminal")
            first(events, "third", 3)["killed"] = {"why": secret}
            first(events, "third", 4)["why"] = secret
            first(events, "landed").update(ok=False, why=secret)
            first(events, "log")["lines"][-1].update(reason=secret, nono_audit={"state": "broken", "detail": secret})
            first(events, "clean")["left"].append(secret)
        events = numbered(speak)
        text = report.report(events, judge.judge(events), "/nowhere")
        self.assertNotIn("hunter2", text)
        for code in ("crash", "question", "attempt-unclear", "no-control", "third-yard", "not-landed", "log", "left-over"):
            self.assertIn(judge.MEANING[code], text)
        self.assertIn("The yard ended in the middle of the test. Event 900.", text)


class GrowthTests(unittest.TestCase):
    @staticmethod
    def measure_event(awake, override=None):
        def base_yard(jitter):
            return {
                "supervisor": {"rss": (20 << 20) + jitter * (512 << 10), "fds": 18 + (jitter % 2), "threads": 4},
                "filter": {"rss": (16 << 20) + jitter * (256 << 10), "fds": 14 + (jitter % 2), "threads": 3},
                "keepers": {"rss": (12 << 20) + jitter * (256 << 10), "fds": 10, "threads": 2},
                "processes": 6 + (jitter % 2),
                "sandyard_log_bytes": int(1024 + awake * 2),
            }

        jitter = int(awake // 60) % 3
        event = {
            "e": "measure",
            "mono": awake,
            "at": awake,
            "yards": {"claude": base_yard(jitter), "codex": base_yard(2 - jitter)},
            "sandyard_files_bytes": (500 << 10) + jitter * (16 << 10),
            "record_bytes": int(4096 + awake * 20),
        }
        if override:
            override(event, awake)
        return event

    def night_with_measures(self, override=None, minutes=120, require=False):
        if require:  # As `night.py` records it, but with a measure every five minutes.
            return recorded(self.measure_event, override)

        def add(events):
            end_idx = next(i for i, e in enumerate(events) if e["e"] == "end")
            for minute in range(0, minutes + 1, 5):
                events.insert(end_idx, self.measure_event(minute * 60.0, override))
                end_idx += 1
        return numbered(add)

    def test_flat_measures_and_steady_logs_pass(self):
        events = self.night_with_measures(require=True)
        case = judge.judge(events)
        self.assertEqual(case.reasons, [])
        self.assertIn("growth", case.facts)
        text = report.report(events, case, "/nowhere")
        self.assertIn("## Measures over time", text)
        self.assertIn("claude.supervisor.rss", text)

    def test_one_off_step_passes(self):
        def step(event, awake):
            if awake >= 4800:
                event["yards"]["claude"]["supervisor"]["rss"] = 45 << 20
        case = judge.judge(self.night_with_measures(step))
        self.assertEqual(case.reasons, [])

    def test_sawtooth_passes(self):
        def tooth(event, awake):
            event["yards"]["codex"]["filter"]["rss"] = (16 + (int(awake // 300) % 2) * 20) << 20
        case = judge.judge(self.night_with_measures(tooth))
        self.assertEqual(case.reasons, [])

    def test_each_role_metric_leak_fails(self):
        for role in ("supervisor", "filter", "keepers"):
            for field, step in (("rss", 2 << 20), ("fds", 1), ("threads", 1)):
                with self.subTest(role=role, field=field):
                    def leak(event, awake, r=role, f=field, s=step):
                        if awake >= 3600:
                            n = int((awake - 3600) // 300)
                            event["yards"]["claude"][r][f] += n * s
                    case = judge.judge(self.night_with_measures(leak))
                    codes = [r["code"] for r in case.reasons]
                    self.assertIn("growth", codes)
                    self.assertTrue(any(f"claude.{role}.{field}" in r["text"] for r in case.reasons))

    def test_processes_and_files_leak_fail(self):
        def proc_leak(event, awake):
            if awake >= 3600:
                event["yards"]["codex"]["processes"] += int((awake - 3600) // 300)
        case = judge.judge(self.night_with_measures(proc_leak))
        self.assertIn("growth", [r["code"] for r in case.reasons])

        def files_leak(event, awake):
            if awake >= 3600:
                event["sandyard_files_bytes"] += int((awake - 3600) // 300) * (256 << 10)
        case = judge.judge(self.night_with_measures(files_leak))
        self.assertIn("growth", [r["code"] for r in case.reasons])

    def test_runaway_log_rate_and_cap_fail(self):
        def fast_rate(event, awake):
            if awake >= 5400:
                event["record_bytes"] += int((awake - 5400) * 1000)
        case = judge.judge(self.night_with_measures(fast_rate))
        self.assertIn("growth", [r["code"] for r in case.reasons])

        def over_cap(event, awake):
            if awake >= 3600:
                event["yards"]["claude"]["sandyard_log_bytes"] = 60 << 20
        case = judge.judge(self.night_with_measures(over_cap))
        self.assertIn("growth", [r["code"] for r in case.reasons])

    def test_missing_measures_fail_when_required(self):
        def mark_required(events):
            events[0]["rehearsal"] = True
            events[0]["times"] = {**events[0]["times"], "require_measures": True}
        case = judge.judge(numbered(mark_required))
        self.assertIn("no-evidence", [r["code"] for r in case.reasons])

    def test_measure_after_end_is_rejected(self):
        def late_measure(events):
            events.append(self.measure_event(3600.0))
        case = judge.judge(numbered(late_measure))
        self.assertIn("no-evidence", [r["code"] for r in case.reasons])

    def test_small_steady_fd_or_thread_slope_fails(self):
        # 2.5 FDs/hour over 7 hours (after 1h warmup) must fail (> 2/hour).
        def slow_fd_leak(event, awake):
            if awake >= 3600:
                event["yards"]["claude"]["supervisor"]["fds"] = 62 + int(((awake - 3600) / 3600.0) * 2.5)
        case = judge.judge(self.night_with_measures(slow_fd_leak, minutes=480))
        self.assertIn("growth", [r["code"] for r in case.reasons])
        self.assertTrue(any("claude.supervisor.fds" in r["text"] and "/hour" in r["text"] for r in case.reasons))

        # 2.5 threads/hour over 7 hours must fail (> 2/hour).
        def slow_thread_leak(event, awake):
            if awake >= 3600:
                event["yards"]["codex"]["filter"]["threads"] = 3 + int(((awake - 3600) / 3600.0) * 2.5)
        case = judge.judge(self.night_with_measures(slow_thread_leak, minutes=480))
        self.assertIn("growth", [r["code"] for r in case.reasons])
        self.assertTrue(any("codex.filter.threads" in r["text"] and "/hour" in r["text"] for r in case.reasons))

        # 1.5 FDs/hour over 2 hours (3 FDs total) stays below both the 2/hour slope and 4-FD floor.
        def below_limit(event, awake):
            if awake >= 3600:
                event["yards"]["claude"]["supervisor"]["fds"] = 62 + int(((awake - 3600) / 3600.0) * 1.5)
        case = judge.judge(self.night_with_measures(below_limit, minutes=180))
        self.assertEqual(case.reasons, [])

        # Trial numbers: 62 -> 67 over 17 min (~17.6/hour) and 62 -> 72 (~35.3/hour).
        pts_green = [(i * 60.0, 62 + 5 * i / 16) for i in range(17)]
        pts_red = [(i * 60.0, 62 + 10 * i / 16) for i in range(17)]
        self.assertAlmostEqual(judge.linear_slope_per_hour(pts_green), 5 * 60 / 16, places=2)
        self.assertAlmostEqual(judge.linear_slope_per_hour(pts_red), 10 * 60 / 16, places=2)

    def test_zero_filter_rss_fails(self):
        def no_filter(event, awake):
            event["yards"]["claude"]["filter"]["rss"] = 0
            event["yards"]["claude"]["filter"]["threads"] = 0
        case = judge.judge(self.night_with_measures(no_filter, require=True))
        self.assertIn("no-evidence", [r["code"] for r in case.reasons])
        self.assertTrue(any("claude.filter.rss" in r["text"] for r in case.reasons))

    def test_all_refused_fetches_fail(self):
        def add_refused(events):
            events[0]["rehearsal"] = True
            events[0]["times"] = {**events[0]["times"], "require_measures": True, "warmup": 3600}
            end_idx = next(i for i, e in enumerate(events) if e["e"] == "end")
            for minute in range(0, 121, 5):
                events.insert(end_idx, self.measure_event(minute * 60.0))
                end_idx += 1
                events.insert(end_idx, {"e": "fetch", "agent": "claude", "ok": False, "bytes": 0})
                end_idx += 1
                events.insert(end_idx, {"e": "fetch", "agent": "codex", "ok": True, "bytes": 42})
                end_idx += 1
        case = judge.judge(numbered(add_refused))
        self.assertIn("no-evidence", [r["code"] for r in case.reasons])
        self.assertTrue(any("shop.example" in r["text"] and r["agent"] == "claude" for r in case.reasons))

    def test_unmeasured_filter_fds_fail(self):
        def none_fds(event, awake):
            event["yards"]["codex"]["filter"]["fds"] = None
        case = judge.judge(self.night_with_measures(none_fds, require=True))
        self.assertIn("no-evidence", [r["code"] for r in case.reasons])
        self.assertTrue(any("codex.filter.fds" in r["text"] for r in case.reasons))

    def test_series_stopping_early_fails(self):
        def short_series(events):
            events[0]["rehearsal"] = True
            events[0]["times"] = {**events[0]["times"], "require_measures": True, "warmup": 3600, "measure": 60}
            end_idx = next(i for i, e in enumerate(events) if e["e"] == "end")
            # Stops at 90 minutes (only 30 min after 1h warmup in an 8h night).
            for minute in range(0, 91, 1):
                events.insert(end_idx, self.measure_event(minute * 60.0))
                end_idx += 1
        case = judge.judge(numbered(short_series))
        self.assertIn("no-evidence", [r["code"] for r in case.reasons])
        self.assertTrue(any("age measurements" in r["text"] for r in case.reasons))


    def test_a_hole_in_the_middle_of_the_measures_fails(self):
        events = recorded(self.measure_event, every=60)
        events = [e for e in events if e["e"] != "measure" or not 5 * HOUR <= e["at"] < 5 * HOUR + 1500]
        for number, event in enumerate(events):
            event["n"] = number
        found = judge.judge(events).reasons
        self.assertEqual({r["code"] for r in found}, {"no-evidence"})
        self.assertTrue(all("between minute 299 and 325" in r["text"] for r in found), found)

    def test_a_number_that_is_often_missing(self):
        """Every fifth one is not there, so it is never missing for long."""
        def often(event, awake):
            if awake // 300 % 5 == 0:
                event["yards"]["claude"]["filter"]["fds"] = None
        found = judge.judge(self.night_with_measures(often, require=True)).reasons
        self.assertEqual([r["code"] for r in found], ["no-evidence"])
        self.assertIn("claude.filter.fds", found[0]["text"])

    def test_the_sizes_of_the_files_must_be_there_too(self):
        def no_sizes(event, awake):
            event.pop("sandyard_files_bytes")
            event["record_bytes"] = event["yards"]["codex"]["sandyard_log_bytes"] = 0
        said = " ".join(r["text"] for r in judge.judge(self.night_with_measures(no_sizes, require=True)).reasons)
        for what in ("sandyard_files_bytes", "record_bytes", "codex.sandyard_log_bytes"):
            self.assertIn(what, said)

    def test_a_missing_number_does_not_hide_a_leak(self):
        """A zero is no measure. As a number it would pull the line down that the others draw."""
        def leak(event, awake):
            if awake >= 3600:
                there = int(awake) % 3300 != 0 or awake < 6 * HOUR
                event["yards"]["claude"]["supervisor"]["fds"] = 62 + int((awake - 3600) / 3600 * 2.5) if there else 0
        found = judge.judge(self.night_with_measures(leak, require=True)).reasons
        self.assertEqual([r["code"] for r in found], ["growth"])

    def test_one_late_step_fails_and_the_reason_says_what_it_was(self):
        """Nobody knows whether a second one would have come, so it stays a failure."""
        def step(event, awake):
            event["yards"]["claude"]["supervisor"]["fds"] = 62 if awake < 6 * HOUR else 66
        found = judge.judge(self.night_with_measures(step, require=True)).reasons
        self.assertEqual([r["code"] for r in found], ["growth"])
        self.assertIn("one single step at minute 360", found[0]["text"])


# What `night.py` says about its own recording. An older one did not say it.
RECORDS = ["every-process", "fetch"]


def recorded(measure, override=None, every=300, records=RECORDS, fetch=True, requests=True):
    """The good night with measures and requests at their time, as `night.py` writes them.

    `fetch` can be a function of the second that says for claude whether this request was answered, or None for none.
    `requests` can be a function of the second that gives the fields of its line in Sandyard's log, or None.
    """
    events, began = [], 1000
    for event in copy.deepcopy(GOOD):
        if event["e"] == "start":
            times = {**event["times"], "require_measures": True, "warmup": 3600, "measure": every}
            event.update(rehearsal=True, times={**times, "records": records} if records else times)
        if event["e"] == "log":
            more = []
            for second in range(0, last_tick(GOOD, len(GOOD))["mono"] - began, every):
                line = {"count": 1, "bytes_received": 1500, "source": "filter"}
                line = line if requests is True else requests(second)
                if line:
                    more.append({"time": stamp(second + 1), "event": "connection", "decision": "allowed",
                                 "host": "shop.example", "port": 443, **line})
            event["lines"] = [{"time": stamp(0), "event": "start"}, *more, *event["lines"]]
        events.append(event)
        if event["e"] != "tick" or (event["mono"] - began) % every or events[-2]["e"] == "end":
            continue
        at = event["mono"] - began
        events.append({**measure(float(at), override), "mono": event["mono"] + 0.5})
        answers = {"claude": fetch(at), "codex": True} if callable(fetch) else dict.fromkeys(("claude", "codex"), fetch)
        events += [{"e": "fetch", "agent": a, "ok": ok, "bytes": 42} for a, ok in answers.items() if ok is not None]
    for number, event in enumerate(events):
        event["n"] = number
    return events


class RequestTests(unittest.TestCase):
    """Flat numbers of a filter say something only when it had work all night."""

    def reasons(self, **how):
        return [(r["code"], r["agent"], r["text"]) for r in judge.judge(recorded(GrowthTests.measure_event, **how)).reasons]

    def test_a_good_night(self):
        case = judge.judge(recorded(GrowthTests.measure_event))
        self.assertEqual((case.reasons, case.unmeasured), ([], []))

    def test_good_answers_only_in_the_first_hour(self):
        found = self.reasons(fetch=lambda at: True if at < 3600 else None)
        self.assertEqual({(code, agent) for code, agent, _ in found}, {("no-evidence", "claude")})
        self.assertIn("shop.example", found[0][2])

    def test_a_long_time_without_an_answer(self):
        """Fewer than one of ten is missing, but all of them one after the other."""
        found = self.reasons(fetch=lambda at: None if 5 * HOUR <= at < 5 * HOUR + 1800 else True)
        self.assertEqual({(code, agent) for code, agent, _ in found}, {("no-evidence", "claude")})
        self.assertEqual(self.reasons(fetch=lambda at: None if at == 5 * HOUR else True), [])

    def test_too_few_answers(self):
        """One comes every ten minutes, so there is never a long time without one."""
        found = self.reasons(fetch=lambda at: True if at % 600 == 0 else None)
        self.assertEqual({(code, agent) for code, agent, _ in found}, {("no-evidence", "claude")})

    def test_a_new_recording_without_any_answer(self):
        """It says that it writes the answers down, so the log of Sandyard cannot take their place."""
        found = self.reasons(fetch=None)
        self.assertEqual({(code, agent) for code, agent, _ in found}, {("no-evidence", "claude"), ("no-evidence", "codex")})

    def old(self, requests=True):
        return judge.judge(recorded(GrowthTests.measure_event, records=["every-process"], fetch=None, requests=requests))

    def test_an_old_recording_is_never_simply_passed(self):
        case = self.old()
        self.assertEqual(case.reasons, [])
        self.assertEqual(len(case.unmeasured), 2)
        self.assertIn("claude", case.unmeasured[0])
        self.assertIn("shop.example", case.unmeasured[0])
        self.assertNotIn("passed", judge.verdict(case))
        self.assertIn("NOT FULLY MEASURED", judge.verdict(case))
        text = report.report(recorded(GrowthTests.measure_event), case, "/nowhere")
        self.assertNotIn("passed", text.splitlines()[0])
        self.assertIn("## What was not measured", text)

    def test_an_old_recording_with_too_few_connections(self):
        good = {"count": 1, "bytes_received": 1500, "source": "filter"}
        for name, requests in {
            "only the package": lambda at: good if at == 600 else None,
            "only the first hour": lambda at: good if at < 3600 else None,
            "nothing came back": lambda at: {**good, "bytes_received": 0},
            "nobody has counted": lambda at: {"bytes_received": 1500, "source": "filter"},
            "not the filter": lambda at: {**good, "source": "nono"},
            "half an hour without one": lambda at: None if 5 * HOUR <= at < 5 * HOUR + 1800 else good,
            "all of them at once": lambda at: {**good, "count": 100} if at == 600 else None,
        }.items():
            with self.subTest(name):
                self.assertEqual({(r["code"], r["agent"]) for r in self.old(requests).reasons},
                                 {("no-evidence", "claude"), ("no-evidence", "codex")})

    def test_connections_that_share_a_line_are_counted(self):
        """Sandyard writes equal connections of a minute as one line."""
        case = self.old(lambda at: {"count": 2, "bytes_received": 3000, "source": "filter"} if at % 600 == 0 else None)
        self.assertEqual(case.reasons, [])

    def test_without_a_server_nothing_is_claimed(self):
        events = recorded(GrowthTests.measure_event, records=["every-process"], fetch=None, requests=lambda at: None)
        for setup in events[0]["agents"].values():
            setup["packages"] = []
        case = judge.judge(events)
        self.assertEqual(case.reasons, [])
        self.assertEqual(len(case.unmeasured), 2)


class CloudLogTests(unittest.TestCase):
    """A recording as it comes from the machine, and `judge.py` started as a program."""
    SUPERVISOR = "/long/way/to/night/bin/sandyard internal-supervisor --run-id"

    @staticmethod
    def measure(old):
        def change(event, awake):
            if old:  # Without the right to look, nobody knows the files of the filter, and one keeper is left out.
                for yard in event["yards"].values():
                    yard["filter"]["fds"] = None
                    yard["keepers"]["fds"] = 9
        return change

    def snapshot(self, second, change=None):
        """The PROC lines of one look, with a third yard beside the two."""
        rows = []
        for number, base in enumerate((2806, 3102, 7000)):
            rows += [[base, 62, 1204, 27560, 6, self.SUPERVISOR],
                     [base + 1, 5, base, 2260, 1, "/usr/bin/bwrap --ro-bind-fd 105 /"],
                     [base + 2, 9, base, 25648, 1, "/proc/self/exe internal-filter --spec /dev/stdin"],
                     [base + 3, 4, base + 1, 1624, 1, "/usr/bin/bwrap --ro-bind-fd 105 /"],
                     [base + 4, 21, base + 3, 22912, 4, "/usr/lib/sandyard/nono run --silent"],
                     [base + 5, 7, base + 4, 20016, 1, "/run/sandyard/sandyard internal-starter --expected-env PATH"]]
        rows = change(rows, second) if change else rows
        return [f"PROC {DATE + second} {pid} fds={fds} PPid: {parent} VmRSS: {rss} kB Threads: {threads}  cmd={cmd}"
                for pid, fds, parent, rss, threads, cmd in rows]

    def lines(self, old=True, proc=None, override=None, every=60):
        def both(event, awake):
            self.measure(old)(event, awake)
            if override:
                override(event, awake)
        how = {"records": None, "fetch": None} if old else {}
        events = recorded(GrowthTests.measure_event, both, every, **how)
        lines = ["Running kernel seems to be up-to-date."]
        for event in events:
            lines.append("EV " + json.dumps(event))
            second = event.get("mono", 0) - 1000 if event["e"] == "tick" else -1
            if second % 60 == 40:
                lines += self.snapshot(second, proc) or []
        return [*lines, "=== result.txt ===", "passed"]

    def judge(self, lines, *words, name="night.out", end="\n"):
        """Starts `judge.py` as the owner does. Returns its exit code and what it has said."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, name)
            with open(path, "w", encoding="utf-8") as file:
                file.write("\n".join(lines) + end)
            done = subprocess.run([sys.executable, "-B", judge.__file__, path, *words], capture_output=True, text=True,
                                  timeout=60, check=False)
        self.assertEqual(done.stderr, "")
        return done.returncode, done.stdout

    @staticmethod
    def why(said):
        """Only the reasons. The numbers stand above them, whether they are good or not."""
        return "\n".join(line for line in said.splitlines() if line.startswith("  - ") and "not measured:" not in line)

    def merged(self, lines):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "night.out")
            with open(path, "w", encoding="utf-8") as file:
                file.write("\n".join(lines) + "\n")
            return judge.load_cloud_log(path)[0]

    def test_a_good_night_of_the_new_recorder(self):
        code, said = self.judge(self.lines(old=False))
        self.assertEqual((code, said.splitlines()[-1]), (0, "passed"), said)

    def test_a_good_night_of_the_old_recorder(self):
        code, said = self.judge(self.lines())
        self.assertEqual(code, 4, said)
        self.assertIn("NOT FULLY MEASURED", said)
        self.assertNotIn("\npassed", said)
        for agent in ("claude", "codex"):
            self.assertRegex(said, f"not measured: {agent}: .*shop.example")

    def test_a_night_that_has_not_ended_is_not_judged(self):
        """Here each supervisor grows by 1 MiB and one open file a minute, and nobody has judged it yet."""
        def leak(event, awake):
            for yard in event["yards"].values():
                yard["supervisor"]["rss"] += int(awake // 60) << 20
                yard["supervisor"]["fds"] += int(awake // 60)
        lines = self.lines(override=leak)
        end = next(place for place, line in enumerate(lines) if '"e": "end"' in line)
        clean = next(place for place, line in enumerate(lines) if '"e": "clean"' in line)
        for name, upto in (("in the middle", end), ("before the hidden tests are over", clean)):
            with self.subTest(name):
                code, said = self.judge(lines[:upto], name="night.part")
                self.assertEqual(code, 3, said)
                self.assertIn("NOT JUDGED", said)
                self.assertNotIn("passed", said)
        # The same recording, but the run is over: it has died, and everything counts.
        for how in ({"name": "night.out"}, {"name": "night.part", "words": ["--final"]}):
            code, said = self.judge(lines[:end], *how.pop("words", ()), **how)
            self.assertEqual(code, 1, said)
            self.assertIn("nobody has written why", said)
            self.assertIn("claude.supervisor.fds", self.why(said))
        self.assertEqual(self.judge(lines)[0], 1)

    def test_a_recording_whose_last_events_did_not_arrive(self):
        """The test went on to its end, but the machine was gone before the recording had everything."""
        def leak(event, awake):
            event["yards"]["claude"]["supervisor"]["fds"] = 62 + int(awake // 600)
        for name, how, right, words in (("good", {}, 3, "NOT JUDGED"), ("a leak", {"override": leak}, 1, "FAILED")):
            with self.subTest(name):
                lines = self.lines(old=False, **how)
                events = [place for place, line in enumerate(lines) if line.startswith("EV ")]
                rest = lines[events[-1] + 1:]
                self.assertEqual(rest[0], "=== result.txt ===")
                code, said = self.judge(lines[:events[-60]] + ["=== result.txt ===", "passed", "elapsed_seconds: 1"])
                self.assertEqual((code, said.splitlines()[-1].split(":")[0]), (right, words), said)
                self.assertIn("it said: passed", said)
                self.assertNotIn("hidden test (", said)
                self.assertEqual("claude.supervisor.fds" in self.why(said), name == "a leak")
        # Without the words of `night.py` the test itself has died, and that is a failure.
        lines = self.lines(old=False)
        for rest in ([], ["=== result.txt ===", "=== report.md ==="]):
            code, said = self.judge(lines[:events[-60]] + rest)
            self.assertEqual(code, 1, said)
            self.assertIn("hidden test (", self.why(said))

    def test_a_yard_log_without_its_end(self):
        """Nobody knows then how long it was, so its connections prove nothing."""
        lines = self.lines()
        for place, line in enumerate(lines):
            if '"e": "log"' in line:
                event = json.loads(line[3:])
                event["lines"] = [one for one in event["lines"] if one["event"] != "start"]
                lines[place] = "EV " + json.dumps(event)
        code, said = self.judge(lines)
        self.assertEqual(code, 1, said)
        self.assertIn("does not show when it began", self.why(said))

    def test_open_files_come_only_from_a_look_near_the_measure(self):
        """The PROC lines stop after 30 minutes. What they said then says nothing about the hours after it."""
        code, said = self.judge(self.lines(proc=lambda rows, second: rows if second < 1800 else []))
        self.assertEqual(code, 1, said)
        for what in ("claude.filter.fds", "codex.filter.fds", "claude.keepers.fds"):
            self.assertIn(what, self.why(said))
        events = self.merged(self.lines(proc=lambda rows, second: rows if second < 1800 else []))
        found = [e["yards"]["claude"]["filter"]["fds"] for e in events if e["e"] == "measure"]
        self.assertEqual((found[0], found[29], found[32], found[-1]), (9, 9, None, None))

    def test_a_dead_filter_is_not_brought_to_life(self):
        """The measures say that it is gone. A look of an hour ago, or one just before, must not fill this."""
        def gone(event, awake):
            if awake >= 6000:
                event["yards"]["claude"]["filter"].update(rss=0, threads=0)
        for name, proc in (("everywhere", lambda rows, second: rows if second < 6000 else [r for r in rows if r[0] != 2808]),
                           ("only in the measures", None)):
            with self.subTest(name):
                code, said = self.judge(self.lines(override=gone, proc=proc))
                self.assertEqual(code, 1, said)
                self.assertIn("claude.filter.rss", self.why(said))
                self.assertIn("claude.filter.threads", self.why(said))
        events = self.merged(self.lines(override=gone))
        self.assertEqual([e for e in events if e["e"] == "measure"][-1]["yards"]["claude"]["filter"]["rss"], 0)

    def test_a_filter_that_dies_in_the_last_half_hour(self):
        def gone(event, awake):
            if awake >= 7.5 * HOUR:
                event["yards"]["claude"]["filter"].update(rss=0, threads=0)
        code, said = self.judge(self.lines(old=False, override=gone))
        self.assertEqual(code, 1, said)
        self.assertIn("claude.filter.rss", self.why(said))

    def test_growing_files_in_the_proc_lines(self):
        for pid, what in ((2808, "claude.filter.fds"), (3107, "codex.keepers.fds")):
            def leak(rows, second, pid=pid):
                return [[r[0], r[1] + (second // 1200 if r[0] == pid else 0), *r[2:]] for r in rows]
            code, said = self.judge(self.lines(proc=leak))
            self.assertEqual(code, 1, said)
            self.assertIn(what, self.why(said))

    def test_a_look_that_was_refused_is_no_number(self):
        """`ls` without the right gives an empty list, and its length is 0."""
        code, said = self.judge(self.lines(proc=lambda rows, second: [[r[0], 0 if r[0] == 2808 else r[1], *r[2:]] for r in rows]))
        self.assertEqual(code, 1, said)
        self.assertIn("claude.filter.fds", self.why(said))

    def test_the_files_of_another_yard_never_count(self):
        """The supervisor of claude is gone. Those of codex and of a third yard must not take its place."""
        events = self.merged(self.lines(proc=lambda rows, second: rows if second < 6000 else rows[6:]))
        last = [e for e in events if e["e"] == "measure"][-1]["yards"]
        self.assertIsNone(last["claude"]["filter"]["fds"])
        self.assertEqual(last["codex"]["filter"]["fds"], 9)

    def test_all_keepers_are_counted(self):
        """The older recorder left out what it could not read, without a word."""
        yard = [e for e in self.merged(self.lines()) if e["e"] == "measure"][-1]["yards"]["claude"]
        self.assertEqual(yard["keepers"]["fds"], 5 + 4 + 21 + 7)
        self.assertEqual(yard["filter"]["fds"], 9)

    def test_an_old_recording_without_the_proc_lines(self):
        """Its sums leave out what nobody could read, so they are no measure of all keepers."""
        code, said = self.judge(self.lines(proc=lambda rows, second: []))
        self.assertEqual(code, 1, said)
        for what in ("claude.filter.fds", "claude.keepers.fds"):
            self.assertIn(what, self.why(said))

    def test_a_look_after_the_end_says_nothing(self):
        lines = self.lines()
        end = next(place for place, line in enumerate(lines) if '"e": "end"' in line)
        tick = next(json.loads(line[3:]) for line in reversed(lines[:end]) if '"e": "tick"' in line)
        measure = GrowthTests.measure_event(float(tick["mono"] - 1000), self.measure(old=True))
        lines[end:end + 1] = ["EV " + json.dumps(measure), lines[end], *self.snapshot(tick["mono"] - 960)[:6]]
        fill = [e for e in self.merged(lines) if e["e"] == "measure"][-1]["yards"]["codex"]["filter"]
        self.assertEqual(fill["fds"], 9)

    def test_an_event_that_cannot_be_read(self):
        lines = self.lines(old=False)
        place = next(p for p, line in enumerate(lines) if '"e": "tick"' in line and p > 3000)
        for name, worse in (("torn", [lines[place][:40]]), ("lost", [])):
            with self.subTest(name):
                code, said = self.judge(lines[:place] + worse + lines[place + 1:])
                self.assertEqual(code, 1, said)
                self.assertIn("Some events are missing", said)
        # The line that is being written just now is no fault.
        code, said = self.judge([*lines[:place], lines[place][:40]], name="night.part", end="")
        self.assertEqual(code, 3, said)

    def test_a_proc_line_inside_a_long_event(self):
        """Both come through one pipe. The two halves fit together only in one way, and the numbers prove it."""
        lines, looks = self.lines(old=False), self.snapshot(40)
        place = next(p for p, line in enumerate(lines) if '"e": "log"' in line)
        long = lines[place]
        cut = [long[:5000] + looks[0], looks[1], long[5000:9000] + looks[2], long[9000:]]
        code, said = self.judge(lines[:place] + cut + lines[place + 1:])
        self.assertEqual((code, said.splitlines()[-1]), (0, "passed"), said)
        code, said = self.judge(lines[:place] + [cut[0], cut[1], cut[3]] + lines[place + 1:])
        self.assertEqual(code, 1, said)


if __name__ == "__main__":
    unittest.main()
