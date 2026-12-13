"""The judge against invented evidence: a whole good night passes, and each change of it fails.

Nothing is started here. The night has the real times, so these tests also cover what a short
rehearsal cannot: a sleeping computer, a changed clock, a program without processor time.
"""
import copy
import datetime
import json
import os
import sys
import unittest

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
        for what in judge.DURING - {"asked", "question", "yard-ended"}:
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


if __name__ == "__main__":
    unittest.main()
