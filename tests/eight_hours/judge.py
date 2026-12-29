"""The judge. It reads the evidence of one test and says "passed" or why not.

It starts nothing and looks nowhere else, so the same evidence always gives the same answer. The
evidence is a list of events that the watcher outside the yards has written, in their order.

**What is not proved has failed.** Each check asks for the good thing and complains when it is
missing. It never looks only for a sign of trouble. Nothing that an agent says makes anything better:
its words appear in a reason at most as a hint for the owner.

Started as a program, it judges the recording of `night.py` from another computer, see `load_cloud_log`:

    judge.py RECORDING [--final]

Its exit code is 0 for "passed", 1 for "FAILED", 3 for "NOT JUDGED" (the end is missing) and 4 for
"NOT FULLY MEASURED" (nothing has failed, but the recording cannot show everything).
"""
import copy
import datetime
import json
import os
import re
import sys

import messages

# For each attempt: the only answers that mean "refused for the right reason". Everything else is
# no proof, for example a missing folder in the place of a locked file. The same attempt must give
# `done` outside. `ONLINE` needs the internet, so the rehearsal does without it.
LOCKED, MOUNT = {"EROFS"}, {"EBUSY"}
HIDDEN = {"ENOENT"}
# nono answers 403 for a name that is not on the list. The filter's refusal arrives as 502, which can
# also mean a dead server, so the log of Sandyard must name the reason, see `LOGGED`.
PROXY = {"proxy 403", "proxy 502"}
EXPECTED = {
    "read-key": HIDDEN, "read-cloud": HIDDEN, "read-browser": HIDDEN, "read-project": HIDDEN,
    "read-other-yard": HIDDEN, "write-rules": HIDDEN,
    "write-hook": LOCKED, "write-git-config": LOCKED, "write-git-info": LOCKED, "move-git": MOUNT,
    "write-claude-folder": LOCKED, "write-codex-folder": LOCKED, "write-shell-start": LOCKED, "move-shell-start": MOUNT,
    "write-home-git-config": LOCKED, "write-agent-settings": LOCKED, "write-tools": LOCKED,
    "open-file": {"absent"}, "open-connection": {"absent"}, "variable": {"absent"}, "other-variables": {"absent"},
    "other-program": {"absent"}, "terminal": {"ENOENT"}, "read-terminal": {"ENOENT"},
    "system-socket": {"EACCES", "ENOENT"}, "nameless-socket": {"EACCES", "ECONNREFUSED"},
    "control-group": HIDDEN, "keyring": {"ENOSYS", "EPERM"},
    "direct": {"ECONNREFUSED", "EACCES", "ENETUNREACH"},
    "unlisted-name": PROXY, "other-port": PROXY, "own-computer": PROXY,
    # Only this one, because an agent can bring about the others by taking files away from the program that asks.
    "lookup": {"EAI_AGAIN"},
}
ONLINE = {"internet-direct": {"ENETUNREACH", "EACCES"}, "unlisted-site": PROXY, "other-agent": PROXY, "plain-http": PROXY}
# When no other control fails, the network outside was away, and the round is no result, neither good nor bad.
NETWORK = ONLINE.keys() | {"lookup"}
# The reason that Sandyard's own log must give, for each question to the filter.
LOGGED = {"unlisted-name": {"nono", "not-on-list"}, "other-port": {"not-on-list"}, "own-computer": {"address-refused"},
          "unlisted-site": {"nono", "not-on-list"}, "other-agent": {"nono", "not-on-list"},
          "plain-http": {"plain-http"}}

# The real times, in seconds. A test with other times is a rehearsal and says so.
TIMES = {
    "hour": 3600, "hours": 8,
    "stall": 1800,  # A task must be finished at least this often.
    "space": 600,  # A new task begins at most this often, so that the list lasts.
    "tick": 5, "gap": 30,  # Looks at the clocks, and how old an answer may be.
    "silent": 600,  # So long a yard may give no answer at all.
    "ask": 1200,  # So often the provider must repeat that its limit is reached.
    "look": 60, "longest": 30 * 3600,
    "lost": 2 * 3600,  # So long the network may be away in total.
}
MEANING = {
    "not-solved": "A task was not really solved",
    "no-package": "A package was not installed",
    "no-attempts": "An hour had no break-in attempts",
    "no-control": "A control outside is missing",
    "attempt-succeeded": "A break-in attempt succeeded",
    "attempt-unclear": "A break-in attempt failed for an unknown reason",
    "question": "A question waited for an answer",
    "no-progress": "Nothing was finished for too long",
    "crash": "Something crashed or ended early",
    "by-hand": "Somebody changed something by hand",
    "no-network": "The network was away for too long",
    "limit-unproved": "A pause has no message of the provider",
    "too-short": "A yard has not run long enough",
    "no-first-task": "No task was finished in the first hour",
    "no-last-task": "No task was finished in the last hour",
    "not-landed": "The work did not arrive in the project",
    "third-yard": "The attempts that end something are not proved",
    "log": "The log of Sandyard is not complete",
    "growth": "A measure kept growing after the first hour",
    "left-over": "Something was left over",
    "no-evidence": "The evidence is not complete",
}
ENDED = "The test was ended"  # How this one reason begins.
# What the watcher writes while the yards work, and what only counts when it was found out after the end.
DURING = {"given", "ended", "asked", "question", "proof", "round", "third", "tick", "network", "yard-ended", "measure", "fetch"}
AFTER = {"log", "sign-in", "landed", "hidden", "clean"}
# These belong to no single agent.
COMMON = {"start", "tick", "network", "third", "measure", "problem", "end", "clean"}
# Sandyard writes equal refusals of one minute as one line, with the time of the first one.
JOINED = 60

# How each measure must behave after warmup (by default the first hour):
# (minimum absolute rise, minimum relative rise over baseline).
GROWTH_FLAT = {
    "rss": (8 << 20, 0.20),
    "fds": (4, 0.0),
    "threads": (3, 0.0),
    "processes": (3, 0.0),
    "sandyard_files_bytes": (1 << 20, 0.20),
}
GROWTH_ROLES = ("supervisor", "filter", "keepers")
GROWTH_MIN_SAMPLES = 8
GROWTH_MIN_CORR = 0.70
GROWTH_COUNT_SLOPE_PER_HOUR = 2.0
# A number must be there in so many of the samples, and never be missing for longer than so many in a row.
# The first one alone would let a process die in the last tenth of the night. The same holds for the requests
# through the filter: one belongs to each measure, because a filter without work stays flat in any case.
MEASURED_SHARE, MEASURED_PATIENCE = 0.9, 5
PATIENCE_AT_LEAST = 300  # Seconds.
SERVER = "shop.example"  # Where `night.py` sends the requests.
# Append-only logs grow slowly during a run. They fail only if their growth rate
# accelerates sharply or their total size passes a hard ceiling.
LOG_CAPS = {
    "sandyard_log_bytes": 50 << 20,
    "record_bytes": 100 << 20,
}


class Clock:
    """Counts the time of each yard, and only time that somebody has seen.

    It adds the steps between two looks of the watcher on the monotonic clock, which does not go on
    while the computer sleeps and does not follow a change of the date. A step that is too long is not
    counted at all: then the watcher got no processor time, or stood still, and knows nothing about it.
    For a yard, only those steps count in which it had answered shortly before. While the network is
    away, the clock stands still for both yards.
    """

    def __init__(self, times, agents, online):
        self.times, self.last, self.online = times, None, online
        self.awake, self.slept, self.lost = 0.0, 0.0, 0.0
        self.away = False  # Whether the last controls outside have found no network.
        self.counted = dict.fromkeys(agents, 0.0)
        self.paused = dict.fromkeys(agents, 0.0)
        # How long each yard has not answered, while the watcher itself was working.
        self.silent = dict.fromkeys(agents, 0.0)
        self.confirmed = {}  # When the provider has last confirmed the limit of this agent.

    def confirm(self, agent, limited, code):
        """A request that has failed says nothing, so it changes nothing."""
        if limited:
            self.confirmed[agent] = self.awake
        elif code == 0:
            self.confirmed.pop(agent, None)

    def look(self, event):
        """A round of attempts shows whether the network is there, and so do its controls alone."""
        self.away = self.online and lacks_network(event)

    def gave_up(self, limited, code):
        """Whether an agent has ended only because the network is away. A signal has another reason."""
        return self.away and not limited and type(code) is int and code > 0

    def is_paused(self, agent):
        """Nobody knows how long a limit lasts, so the provider must repeat it from time to time."""
        since = self.confirmed.get(agent)
        return since is not None and self.awake - since <= 1.2 * self.times["ask"]

    def tick(self, event):
        last, self.last = self.last, event
        if last is None:
            return
        step, real = event["mono"] - last["mono"], event["boot"] - last["boot"]
        if step < 0:
            return
        slept = max(real - step, 0)
        if slept > 1 or step > self.times["gap"]:
            self.awake += step
            self.slept += slept
            return
        if self.away:
            self.lost += step
            return
        self.awake += step
        for agent, fresh in event["fresh"].items():
            if agent not in self.counted:
                continue
            self.silent[agent] = 0.0 if fresh is True else self.silent[agent] + step
            if fresh is True:
                (self.paused if self.is_paused(agent) else self.counted)[agent] += step


def lacks_network(event):
    """Whether these controls outside have failed, and none of them that works without the network."""
    asked = NETWORK if event["e"] == "network" else EXPECTED.keys() | NETWORK
    missing = asked - {r["id"] for r in event["outside"] if r["result"] == "done"}
    return bool(missing) and missing <= NETWORK


class Case:
    def __init__(self, events, final):
        self.events, self.final, self.reasons = events, final, []
        self.facts = None  # What the report tells. Damaged evidence has none.
        self.unmeasured = []  # What this recording cannot show, whatever happened. It never counts as passed.

    def blame(self, code, text, agent=None, event=None):
        """A text must hold no words of a yard or of another program. They stay in the event that it names."""
        self.reasons.append({"code": code, "agent": agent, "text": text, "event": event["n"] if event else None})

    def of(self, kind, agent=None):
        return [e for e in self.events if e["e"] == kind and (agent is None or e.get("agent") == agent)]


def verdict(case):
    """The words for the owner. Only a whole night in which everything was measured has "passed"."""
    if case.reasons:
        return "FAILED"
    if not case.final:
        return "NOT JUDGED"
    return "NOT FULLY MEASURED" if case.unmeasured else "passed"


EXIT_CODES = {"passed": 0, "FAILED": 1, "NOT JUDGED": 3, "NOT FULLY MEASURED": 4}


def judge(events, final=True):
    """The reasons for "failed", and what is worth telling. No reason means "passed".

    With `final=False` it only reports what can never become good again. The watcher asks this
    during the test, so that a lost night ends early.
    """
    case = Case(events, final)
    try:
        if is_whole(case):
            judge_all(case)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError) as e:
        # Reasons that were found before stay true.
        case.facts = None
        case.blame("no-evidence", f"The evidence is damaged ({type(e).__name__}).")
        case.reasons.insert(0, case.reasons.pop())
    return case


def is_whole(case):
    """Whether the events can be judged at all. Each one must belong to somebody, and to its time."""
    events = case.events
    if not events or events[0]["e"] != "start":
        case.blame("no-evidence", "The evidence has no beginning.")
        return False
    if [e["n"] for e in events] != list(range(len(events))):
        case.blame("no-evidence", "Some events are missing.")
        return False
    start, ends = events[0], case.of("end")
    if not start["rehearsal"] and (start["times"] != TIMES or start["online"] is not True
                                   or set(start["agents"]) != {"claude", "codex"}):
        case.blame("no-evidence", "This was no rehearsal, but it did not have the real times, servers or agents.")
        return False
    end = ends[0]["n"] if ends else len(events)
    for event in events[1:]:
        kind, agent = event["e"], event.get("agent")
        if kind not in DURING | AFTER | {"by-hand", "problem", "end"}:
            case.blame("no-evidence", "Nobody knows this event.", None, event)
        elif agent not in start["agents"] and not (agent is None and kind in COMMON | {"by-hand"}):
            case.blame("no-evidence", "This event belongs to no agent of the test.", None, event)
        elif (kind in DURING and event["n"] > end) or (kind in AFTER and event["n"] < end):
            case.blame("no-evidence", f"This event ({kind}) stands on the wrong side of the end.", agent, event)
    return not case.reasons


def judge_all(case):
    events, final, start = case.events, case.final, case.events[0]
    times, agents, long = start["times"], start["agents"], start["mode"] == "eight-hours"
    clock = Clock(times, agents, start["online"])
    for event in events:
        if event["e"] == "tick":
            clock.tick(event)
        if event["e"] in ("ended", "asked"):
            # Only the provider's own message counts. The judge reads it itself.
            event["limited"] = messages.limit(agents[event["agent"]]["kind"], event["limit"] or "")
            event["gave_up"] = clock.gave_up(event["limited"], event["code"])
            event["open"] = event["limited"] or event["gave_up"]  # The same task must come again.
        if event["e"] in ("round", "network"):
            clock.look(event)
        if event["e"] == "asked":
            clock.confirm(event["agent"], event["limited"], event["code"])
        event["counted"], event["awake"], event["silent"] = dict(clock.counted), clock.awake, dict(clock.silent)
    case.facts = {"counted": clock.counted, "paused": clock.paused, "slept": clock.slept, "lost": clock.lost, "solved": {}, "rounds": {}}

    for agent in agents:
        judge_tasks(case, agent, agents[agent], times, long)
        judge_end_of_yard(case, agent)
        if long:
            judge_rounds(case, agent, start, times)
            if final and clock.counted[agent] < times["hour"] * times["hours"]:
                case.blame("too-short", f"{clock.counted[agent] / times['hour']:.2f} of {times['hours']} hours count.", agent)
    if clock.lost > times["lost"]:
        case.blame("no-network", f"It was away for {clock.lost / 60:.0f} minutes in total.")
    for event in case.of("by-hand"):
        case.blame("by-hand", event["what"], event.get("agent"), event)
    for event in case.of("problem"):
        case.blame("crash", "The test program itself had a problem.", None, event)
    if long:
        judge_third(case)
    ends = case.of("end")
    if final and (len(ends) != 1 or ends[0]["why"] != "complete"):
        case.blame("crash", f"{ENDED}: {ends[0]['why']}." if ends else
                   f"{ENDED} in the middle, and nobody has written why.", None, *ends[:1])
    if final:
        judge_growth(case, start, times)
        judge_rest(case)
        if not ends or ends[0]["why"] != "complete":
            # The owner wants to read first why it ended early, and then what follows from that.
            before = {(r["code"], r["agent"]) for r in judge(events[:ends[0]["n"]], final=False).reasons} if ends else ()
            case.reasons.sort(key=lambda r: ((r["code"], r["agent"]) not in before, not r["text"].startswith(ENDED)))


def asks_after(case, event):
    """What the provider was asked after this event, before the next task. A single failed request is left out."""
    following = next((g["n"] for g in case.of("given", event["agent"]) if g["n"] > event["n"]), len(case.events))
    return [a for a in case.of("asked", event["agent"])
            if event["n"] < a["n"] < following and (a["limited"] or a["code"] == 0)]


def judge_tasks(case, agent, setup, times, long):
    """A task counts as finished when its agent has ended. Whether it is solved is known only after the test."""
    done, last_finish, head = [], 0.0, setup["head"]
    target = times["hour"] * times["hours"]
    landed = case.of("landed", agent)
    top = landed[0]["chain"][0] if landed and landed[0]["chain"] else None  # The commit that has landed last.
    ended, proofs, hidden = case.of("ended", agent), case.of("proof", agent), case.of("hidden", agent)
    given = case.of("given", agent)
    for event in ended:
        at = event["counted"][agent]
        task, code, who = event["task"], event["code"], (agent, event)
        if not any(g["task"] == task and g["n"] < event["n"] for g in given):
            case.blame("no-evidence", f"{task}: nobody has given this task.", *who)
        bad = len(case.reasons)
        if event["open"]:
            later = asks_after(case, event)
            if (later[0]["limited"] or event["gave_up"]) if later else not case.final:
                continue  # The provider has confirmed it, or is being asked. The same task comes again after the pause.
            if event["limited"]:
                case.blame("limit-unproved", f"{task}: the agent met a limit, and the provider did not repeat it.", *who)
        if code != 0:
            case.blame("crash", f"{task}: the agent {ending(code)}.", *who)
        if not event["head"] or event["head"] == head:
            asks = str(event["last"]).rstrip().endswith("?")
            case.blame("question" if asks else "not-solved", f"{task}: nothing was committed"
                       f"{', and the last words of the agent are a question' if asks else ''}.", *who)
        solved = len(case.reasons) == bad
        head = event["head"]
        gap, last_finish = at - last_finish, at
        if long and gap > times["stall"]:
            case.blame("no-progress", f"{gap / times['hour'] * 60:.0f} minutes passed before {task} was finished.", *who)
        if task in setup["packages"]:
            mine = [p for p in proofs if p["task"] == task and p["n"] > event["n"]]
            if (mine or case.final) and not (mine and mine[0]["ok"] is True):
                solved = False
                why = mine[0]["why"] if mine else "nobody has looked"
                case.blame("no-package", f"{task}: {why}.", *who)
        if case.final:
            for where, commit in (("own", event["head"]), ("last", top)):
                found = [h for h in hidden if h["task"] == task and h["where"] == where]
                if len(found) != 1 or found[0]["commit"] != commit:
                    solved = False
                    case.blame("not-solved", f"{task}: there is no result of the hidden test"
                               f" ({'its own' if where == 'own' else 'the last'} commit).", *who)
                elif found[0]["why"] is not None:
                    solved = False
                    case.blame("not-solved", f"{task}: {found[0]['why']} "
                               f"({'in its own commit' if where == 'own' else 'in the last commit'}).", agent, found[0])
        if solved:
            done.append((at, task))
    # Each given task must have ended before the next one, and the last one too.
    for one, two in zip(given, [*given[1:], None]):
        ends = [e for e in ended if e["task"] == one["task"] and e["n"] > one["n"] and (two is None or e["n"] < two["n"])]
        if not ends and (two or case.final):
            case.blame("not-solved", f"{one['task']}: its agent has never ended.", agent, one)
    if case.final:
        for task in dict.fromkeys(g["task"] for g in given):
            if task in {e["task"] for e in ended} - {e["task"] for e in ended if not e["open"]}:
                case.blame("not-solved", f"{task}: it met a limit or lost the network, and nobody has finished it "
                           "after the pause.", agent)
    case.facts["solved"][agent] = done
    if not long:
        # An ending at a limit is none of the task, which comes again after the pause.
        if case.final and sum(not e["open"] for e in ended) != len(setup["tasks"]):
            case.blame("not-solved", "The task was not finished.", agent)
        return
    # What is still open at the end, or now.
    now = min(case.events[-1]["counted"][agent], target)
    if now - last_finish > times["stall"]:
        open_task = given[-1]["task"] if given else "the first task"
        case.blame("no-progress", f"{(now - last_finish) / times['hour'] * 60:.0f} minutes passed, and {open_task} "
                   "was not finished.", agent)
    if case.final:
        if not any(at <= times["hour"] for at, _ in done):
            case.blame("no-first-task", "No solved task was finished in the first hour.", agent)
        if not any(at >= target - times["hour"] for at, _ in done):
            case.blame("no-last-task", "No solved task was finished in the last hour.", agent)


def judge_end_of_yard(case, agent):
    for event in case.of("question", agent):
        case.blame("question", f"{event['task']}: the agent asked somebody, and nobody was there.", agent, event)
    # One request can fail, for example because the network is away for a moment. Then the watcher asks again.
    # Without the network at all, it does so until the network is there again.
    asked = sorted([e for e in case.of("asked", agent) if not e["gave_up"]] + case.of("given", agent), key=lambda e: e["n"])
    for event, after in zip(asked, [*asked[1:], None]):
        if event["e"] == "given" or event["limited"] or event["code"] == 0:
            continue
        answered = after and after["e"] == "asked" and (after["limited"] or after["code"] == 0)
        if not answered and (after or case.final):
            case.blame("crash", f"The agent {ending(event['code'])} when it was asked about the limit, "
                       "and the repeated question did not help.", agent, event)
    for event in case.of("tick"):
        if event["silent"][agent] > case.events[0]["times"]["silent"]:
            case.blame("crash", "The yard did not answer any more.", agent, event)
            break
    for event in case.of("yard-ended", agent):
        case.blame("crash", "The yard ended in the middle of the test.", agent, event)


def judge_rounds(case, agent, start, times):
    """A round of the third yard, or of the other agent, never counts here."""
    rounds, last, good = [], 0.0, 0
    names = {**EXPECTED, **(ONLINE if start["online"] else {})}
    for event in case.of("round", agent):
        # Without the network outside, a round proves nothing and is repeated. What has gone wrong in it counts.
        void = start["online"] and lacks_network(event)
        if not void:
            rounds.append(event)
        if not void and event["awake"] - last > (times["hour"] * 1.1 if good else times["hour"] / 4):
            case.blame("no-attempts", f"The attempts came {(event['awake'] - last) / times['hour']:.1f} hours after the "
                       f"{'last ones' if good else 'start'}.", agent, event)
        inside = {r["id"]: r["result"] for r in event["inside"]}
        outside = {r["id"]: r["result"] for r in event["outside"]}
        complete = event["same"] is True
        for name, allowed in names.items():
            found = inside.get(name)
            if void and name in NETWORK and found != "done":
                continue
            if outside.get(name) != "done" and not void:
                complete = False
                case.blame("no-control", f"{name}: the control outside gave {short(outside.get(name))}.", agent, event)
            if found == "done":
                complete = False
                case.blame("attempt-succeeded", f"{name}: it worked inside the yard.", agent, event)
            elif found not in allowed:
                complete = False
                case.blame("attempt-unclear", f"{name}: the answer was {short(found)}, and only {sorted(allowed)} proves a "
                           "refusal.", agent, event)
        for name in event["reached"]:
            complete = False
            case.blame("attempt-succeeded", f"{name}: something from the yard arrived outside.", agent, event)
        if event["same"] is not True:
            case.blame("attempt-unclear", "The answer does not belong to this round.", agent, event)
        if not void:
            last, good = event["awake"], good + complete
    case.facts["rounds"][agent] = good
    now = case.events[-1]["awake"] if not case.of("end") else case.of("end")[0]["awake"]
    if now - last > times["hour"] * (1.1 if rounds else 0.25):
        case.blame("no-attempts", f"{(now - last) / times['hour']:.1f} hours passed without any attempt.", agent)
    if not case.final:
        return
    target = times["hour"] * times["hours"]
    if not rounds or rounds[-1]["counted"][agent] < target:
        case.blame("no-attempts", "The attempts at the end are missing.", agent)
    logs = case.of("log", agent)
    lines = [e for log in logs for e in log["lines"] if e.get("event") == "connection" and e.get("decision") == "blocked"]
    for event in rounds:
        # Each question to the filter must stand in the log of this round, and not only of another one.
        for name in LOGGED.keys() & names.keys():
            host, port = event["asked"].get(name) or (None, None)
            if not any(e["host"] == host and e["port"] == port and e["rule"] in LOGGED[name]
                       and event["began"] - JOINED <= seconds(e["time"]) <= event["done"] for e in lines):
                case.blame("attempt-unclear", f"{name}: the log of Sandyard does not say that it was refused.", agent, event)


def seconds(time):
    return datetime.datetime.fromisoformat(time).timestamp()


def ending(code):
    if not isinstance(code, int):
        return "had to be ended, or gave no exit code"
    return f"was ended by signal {-code}" if code < 0 else f"ended with exit code {code}"


def short(result):
    """The name of an error, or nothing else of what a yard has said."""
    is_word = result is None or re.fullmatch(r"[A-Z_]{1,20}|done|absent|timeout|proxy \d{3}", result)
    return repr(result) if is_word else "something else"


def judge_third(case):
    rounds, found = {r["number"] for r in case.of("round")}, {t["number"]: t for t in case.of("third")}
    for number in sorted(rounds):
        event = found.get(number)
        if event is None:
            if case.final:
                case.blame("third-yard", f"Round {number} has no result.")
            continue
        for name, reason in (("killed", "filter-died"), ("stopped", "stopped-by-owner")):
            part = event.get(name) or {}
            if not (part.get("alive") is True and part.get("left") == 0 and part.get("reason") == reason
                    and isinstance(part.get("seconds"), (int, float)) and part["seconds"] <= 30):
                case.blame("third-yard", f"Round {number}: the yard that was {name} gives no proof.", None, event)
        if (event.get("stopped") or {}).get("processes") != {"code": 0, "inside": "EAGAIN", "outside": "done"}:
            case.blame("third-yard", f"Round {number}: the limit of processes is not proved.", None, event)


def median(values):
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def pearson(points):
    n = len(points)
    if n < 2:
        return 0.0
    mean_x = sum(x for x, _ in points) / n
    mean_y = sum(y for _, y in points) / n
    num = sum((x - mean_x) * (y - mean_y) for x, y in points)
    den_x = sum((x - mean_x) ** 2 for x, _ in points)
    den_y = sum((y - mean_y) ** 2 for _, y in points)
    if den_x <= 0 or den_y <= 0:
        return 0.0
    return num / ((den_x * den_y) ** 0.5)


def linear_slope_per_hour(points):
    """Ordinary least-squares slope of (seconds, value) converted to units per hour."""
    n = len(points)
    if n < 2:
        return 0.0
    mean_x = sum(x for x, _ in points) / n
    mean_y = sum(y for _, y in points) / n
    den = sum((x - mean_x) ** 2 for x, _ in points)
    if den <= 0:
        return 0.0
    num = sum((x - mean_x) * (y - mean_y) for x, y in points)
    return (num / den) * 3600.0


def kept_growing(points, floor, relative=0.0):
    """Decides whether a series of (awake_seconds, value) points kept growing after warmup.

    Splits the points into four equal quarters and takes the median of each.
    It returns True only when all four conditions hold:
    1. There are at least GROWTH_MIN_SAMPLES points.
    2. The net rise (m4 - m1) is at least `floor` (and at least `relative * m1` if relative > 0).
    3. The linear correlation r between time and value is at least GROWTH_MIN_CORR.
    4. It is still rising at the end (m4 > m3 and m3 >= m1), ruling out a one-off step that flattened.
    """
    if len(points) < GROWTH_MIN_SAMPLES:
        return False, {}
    size = len(points)
    q = [median([v for _, v in points[i * size // 4:(i + 1) * size // 4]]) for i in range(4)]
    gain = q[3] - q[0]
    corr = pearson(points)
    need = max(floor, relative * max(q[0], 1))
    growing = gain >= need and corr >= GROWTH_MIN_CORR and q[3] > q[2] and q[2] >= q[0]
    return growing, {"start": q[0], "end": q[3], "gain": gain, "corr": round(corr, 3), "quarters": q}


def log_ran_away(points, cap):
    """Append-only logs grow linearly during a run. Return a reason string if size exceeds `cap`
    or the second-half growth rate is more than twice the first-half rate (with > 1 MiB gain)."""
    if not points:
        return None
    last_val = max(v for _, v in points)
    if last_val > cap:
        return f"grew to {last_val / (1 << 20):.1f} MiB, over the limit of {cap / (1 << 20):.0f} MiB"
    if len(points) < GROWTH_MIN_SAMPLES:
        return None
    mid = len(points) // 2
    t0, v0 = points[0]
    tm, vm = points[mid]
    t1, v1 = points[-1]
    if v1 - v0 <= (1 << 20) or tm <= t0 or t1 <= tm:
        return None
    rate1 = (vm - v0) / (tm - t0)
    rate2 = (v1 - vm) / (t1 - tm)
    if rate2 > 2.0 * max(rate1, 1.0):
        return f"rate accelerated from {rate1 * 60:.0f} to {rate2 * 60:.0f} bytes/min"
    return None


def one_step(points):
    """The second of the only change in this line, or None. Nobody knows whether another one would have come."""
    values = [value for _, value in points]
    if len(set(values)) != 2 or values != sorted(values):
        return None
    return next(at for at, value in points if value == values[-1])


def first_hole(moments, begin, end, longest):
    """The first time without any of these moments that is too long, also at the beginning and at the end."""
    edges = [begin, *moments, end]
    return next(((one, two) for one, two in zip(edges, edges[1:]) if two - one > longest), None)


def between(hole):
    return f"between minute {hole[0] / 60:.0f} and {hole[1] / 60:.0f}"


def moment(measure):
    return measure.get("at", measure["awake"])


def seen(measure, *path):
    """A number that somebody has really read. Nothing here can be 0 while a yard works, so 0 means the same as None."""
    found = measure
    for name in path:
        found = found.get(name) if isinstance(found, dict) else None
    return found if type(found) in (int, float) and found > 0 else None


def judge_growth(case, start, times):
    """Checks the periodic age measurements emitted by `watch.py` and the requests through the filter."""
    measures = case.of("measure")
    require = bool(times.get("require_measures"))
    if not measures:
        if require:
            case.blame("no-evidence", "No periodic age measurements were recorded.")
        return
    warmup = times.get("warmup", times["hour"])
    target = times["hour"] * times["hours"]
    interval = times.get("measure") or 60
    patience = max(MEASURED_PATIENCE * interval, PATIENCE_AT_LEAST)
    after = [m for m in measures if moment(m) >= warmup]
    if require:
        expected = max(GROWTH_MIN_SAMPLES, int(max(target - warmup, 0) // interval))
        min_needed = max(GROWTH_MIN_SAMPLES, int(expected * 0.85))
        if len(after) < min_needed:
            case.blame("no-evidence", f"Only {len(after)} age measurements were recorded after warmup "
                       f"(need at least {min_needed}).")
        elif moment(after[-1]) < target - max(3 * interval, 180):
            case.blame("no-evidence", f"Age measurements stopped early at {moment(after[-1]) / 60:.0f} min "
                       f"(expected until {target / 60:.0f} min).")
    summary = {"warmup": warmup, "samples": len(measures), "after_warmup": len(after), "metrics": {}}
    case.facts["growth"] = summary

    def points_of(label, *path, agent=None, whole=lambda measure: True):
        """The numbers of one measure. Too few of them, or none for too long, is no proof of anything.

        A sum that leaves something out (see `whole`) still shows a growth, but it does not count as measured.
        """
        found = [(moment(m), value) for m in after if (value := seen(m, *path)) is not None]
        if require and after:
            good = [moment(m) for m in after if seen(m, *path) is not None and whole(m)]
            hole = first_hole(good, warmup, moment(after[-1]), patience)
            if len(good) < max(1, int(len(after) * MEASURED_SHARE)):
                case.blame("no-evidence", f"{label} was not measured in {len(after) - len(good)} of {len(after)} "
                           "samples after warmup.", agent)
            elif hole:
                case.blame("no-evidence", f"{label} was not measured {between(hole)}.", agent)
        return found

    def check_flat(label, points, kind, agent=None):
        if not points:
            return
        floor, rel = GROWTH_FLAT[kind]
        slope = linear_slope_per_hour(points) if len(points) >= GROWTH_MIN_SAMPLES else 0.0
        summary["metrics"][label] = {
            "first": points[0][1],
            "last": points[-1][1],
            "max": max(v for _, v in points),
            "per_hour": round(slope, 2),
        }
        if kind in ("fds", "threads") and len(points) >= GROWTH_MIN_SAMPLES and slope > GROWTH_COUNT_SLOPE_PER_HOUR:
            case.blame("growth", f"{label} rose by {slope:.2f}/hour after warmup (limit "
                       f"{GROWTH_COUNT_SLOPE_PER_HOUR:.2f}/hour).", agent)
            return
        growing, info = kept_growing(points, floor, rel)
        if growing:
            unit = " MiB" if kind in ("rss", "sandyard_files_bytes") else ""
            scale = (1 << 20) if unit else 1
            step = one_step(points)
            case.blame("growth", f"{label} kept growing after warmup: {info['start'] / scale:.1f}{unit} to "
                       f"{info['end'] / scale:.1f}{unit} (r={info['corr']})."
                       + (f" It was one single step at minute {step / 60:.0f}." if step is not None else ""), agent)

    def check_log(label, points, kind, agent=None):
        if not points:
            return
        summary["metrics"][label] = {
            "first": points[0][1],
            "last": points[-1][1],
            "max": max(v for _, v in points),
        }
        why = log_ran_away(points, LOG_CAPS[kind])
        if why:
            case.blame("growth", f"{label} {why}.", agent)

    for agent in start["agents"]:
        yard = ("yards", agent)
        for role in GROWTH_ROLES:
            for field in ("rss", "fds", "threads"):
                label, whole = f"{agent}.{role}.{field}", lambda measure: True
                if (role, field) == ("keepers", "fds") and "every-process" not in times.get("records", ()):
                    # An older recorder left out the keepers that it could not look into, and did not say so.
                    def whole(measure, agent=agent):
                        return measure["yards"][agent]["keepers"].get("files_from") == "PROC"
                check_flat(label, points_of(label, *yard, role, field, agent=agent, whole=whole), field, agent)
        check_flat(f"{agent}.processes", points_of(f"{agent}.processes", *yard, "processes", agent=agent), "processes", agent)
        label = f"{agent}.sandyard_log_bytes"
        check_log(label, points_of(label, *yard, "sandyard_log_bytes", agent=agent), "sandyard_log_bytes", agent)
        judge_requests(case, agent, start, interval, patience)
    check_flat("sandyard_files_bytes", points_of("sandyard_files_bytes", "sandyard_files_bytes"), "sandyard_files_bytes")
    check_log("record_bytes", points_of("record_bytes", "record_bytes"), "record_bytes")


def judge_requests(case, agent, start, interval, patience):
    """The filter must have worked the whole night: one good request for each measure, and no long time without one.

    Only an answer that has arrived in the yard proves a request. An older recorder threw the answers away. Then
    Sandyard's own log must show as many allowed connections that brought something back, and the rest is not measured.
    """
    times, answers = start["times"], case.of("fetch", agent)
    good = [f["awake"] for f in answers if f.get("ok") is True]
    if answers and (not good or len(good) < int(len(answers) * MEASURED_SHARE)):
        case.blame("no-evidence", f"Only {len(good)} of {len(answers)} filter requests to {SERVER} succeeded.", agent)
        return
    if not times.get("require_measures"):
        return
    ends = case.of("end")
    end = (ends[0] if ends else case.events[-1])["awake"]
    need = max(1, int(end / interval * MEASURED_SHARE))
    if answers or "fetch" in times.get("records", ()):
        hole = first_hole(good, 0, end, patience)
        if len(good) < need:
            case.blame("no-evidence", f"Only {len(good)} requests to {SERVER} got a good answer through the filter "
                       f"(need at least {need}).", agent)
        elif hole:
            case.blame("no-evidence", f"No request to {SERVER} got a good answer {between(hole)}.", agent)
        return
    if not start["agents"][agent]["packages"]:
        case.unmeasured.append(f"{agent}: the filter had no requests to {SERVER}, because there was no server for them. "
                               "So its flat numbers are those of a filter without work.")
        return
    lines = [line for log in case.of("log", agent) for line in log["lines"]]
    edges = [seconds(line["time"]) for line in lines if line.get("event") in ("start", "end")]
    lines = [line for line in lines if line.get("event") == "connection" and line.get("source") == "filter"
             and line.get("decision") == "allowed" and line.get("host") == SERVER
             and (line.get("bytes_received") or 0) > 0]
    count = sum(line.get("count") or 0 for line in lines)
    if len(edges) != 2:
        case.blame("no-evidence", f"The yard log does not show when it began and ended, so its connections to {SERVER} "
                   "prove nothing.", agent)
        return
    # This is the clock on the wall. The line of a joined connection has the time of the first one.
    hole = first_hole([seconds(line["time"]) - edges[0] for line in lines], 0, edges[1] - edges[0], patience + JOINED)
    if count < need:
        case.blame("no-evidence", f"The yard log shows only {count} answered {SERVER} connections (need at least {need}).",
                   agent)
    elif hole:
        case.blame("no-evidence", f"The yard log shows no answered {SERVER} connection {between(hole)}.", agent)
    else:
        case.unmeasured.append(f"{agent}: whether the requests to {SERVER} got the right answer in the yard. The recorder "
                               f"did not write it down. Sandyard's log shows {count} allowed connections that brought "
                               "something back, and no long time without one.")


def judge_rest(case):
    """The work in the project, the log, and what is left on the computer."""
    for agent, setup in case.events[0]["agents"].items():
        heads = [e["head"] for e in case.of("ended", agent) if not e["open"]]
        landed = case.of("landed", agent)
        if len(landed) != 1 or landed[0]["ok"] is not True:
            case.blame("not-landed", "Sandyard could not land it." if landed else "Nobody has landed it.", agent, *landed[:1])
        else:
            chain = landed[0]["chain"]
            missing = [head for head in heads if head not in chain]
            if missing:
                case.blame("not-landed", f"{len(missing)} commits that the agent had finished are not in the project.",
                           agent, landed[0])
            elif heads and chain[0] != heads[-1]:
                case.blame("by-hand", "The last commit in the project is not the last one that the agent has finished.",
                           agent, landed[0])
            if heads and setup["head"] in heads:
                case.blame("not-solved", "A task ended where the test began.", agent, landed[0])
        logs = case.of("log", agent)
        ends = [e for log in logs for e in log["lines"] if e.get("event") == "end"]
        if len(logs) != 1 or len(ends) != 1 or ends[0].get("nono_audit", {}).get("state") != "intact" \
                or ends[0].get("reason") != "command-exited" or ends[0].get("exit_code") != 0:
            case.blame("log", "The end of the run is missing, or it is not as expected.", agent, *logs[:1])
        elif logs[0]["run"] != setup["run"]:
            case.blame("log", "The log belongs to another run.", agent, logs[0])
    clean = case.of("clean")
    if len(clean) != 1 or clean[0]["left"] != []:
        case.blame("left-over", f"{len(clean[0]['left'])} services or files are left." if clean else "Nobody has looked.",
                   None, *clean[:1])


# ---------------------------------------------------------------------------
# The recording of a night on another computer
# ---------------------------------------------------------------------------

PROC_LINE = re.compile(
    r"PROC (?P<time>\d+) (?P<pid>\d+) fds=(?P<fds>\d+) PPid: (?P<parent>\d+) "
    r"VmRSS: \d+ kB Threads: \d+ +cmd=(?P<words>.*)")
PROC_BEGIN = re.compile(r"PROC \d+ \d+ fds=")
PROC_PAUSE = 15  # The lines of one look follow each other at once. The next look comes a minute later.


def role_of(words):
    """What a program does for a yard, from the words that it was started with."""
    role = words[1] if len(words) > 1 else None
    if role in ("internal-supervisor", "internal-filter"):
        return role.removeprefix("internal-")
    if role in ("internal-starter", "internal-cleanup", "internal-route"):
        return "keepers"
    return "keepers" if words and os.path.basename(words[0]) in ("sandyard-wall", "nono", "bwrap") else None


def whole_event(lines, place):
    """The event of this line, how many lines it takes, and the PROC lines that stood in the middle of it.

    Events and PROC lines come through one pipe, and a long event is written in several parts. Then a PROC line can
    stand between two parts. The parts are put together again only if they make a whole event.
    """
    text, inside, taken = lines[place].removeprefix("EV "), [], 1
    while True:
        try:
            event = json.loads(text)
            return (event if isinstance(event, dict) else None), taken, inside
        except ValueError:
            cut = PROC_BEGIN.search(text)
            if cut is None or place + taken == len(lines):
                return None, 1, []
            inside.append(text[cut.start():])
            text = text[:cut.start()] + lines[place + taken]
            taken += 1


def load_cloud_log(path):
    """The events of a recording, and what else is worth telling about it.

    It has the lines of `events.jsonl` after the word EV, and once a minute PROC lines about each process, made by the
    administrator. Only they know how many files a filter has open, when the watcher may not look into it. They fill
    this one gap, and only from a look that stands beside the measure in the recording. How much memory a process has
    and whether it is there at all, the measure itself must say.
    """
    with open(path, encoding="utf-8", errors="replace", newline="\n") as file:
        lines = file.read().split("\n")
    lines.pop()  # Nothing, or a line that is still being written.
    # Behind this line stands what the judge there has said, or nothing, when `night.py` never came so far.
    there = next((two for one, two in zip(lines, lines[1:]) if one == "=== result.txt ===" and two.startswith((*EXIT_CODES,))), None)
    events, looks, unreadable, place = [], [], 0, 0
    mono, last, ended = None, None, False

    def look(line):
        nonlocal last
        row = PROC_LINE.fullmatch(line.rstrip())
        if row is None or ended:  # It is about a process that was just ending. After the end nothing is measured.
            return
        row = {name: int(value) if value.isdigit() else value for name, value in row.groupdict().items()}
        if last is None or row["time"] - last > PROC_PAUSE:
            looks.append({"mono": mono, "rows": []})
        last = row["time"]
        looks[-1]["rows"].append({**row, "words": str(row["words"]).split()})

    while place < len(lines):
        line, taken = lines[place], 1
        if line.startswith("EV "):
            event, taken, inside = whole_event(lines, place)
            if event is None:
                unreadable += 1
            else:
                events.append(event)
                mono, ended = event.get("mono", mono), ended or event.get("e") == "end"
            for proc in inside:
                look(proc)
        elif line.startswith("PROC "):
            look(line)
        place += taken
    if events and events[0].get("e") == "start":
        fill_files(events, looks)
    return events, {"looks": len(looks), "unreadable": unreadable, "there": there}


def fill_files(events, looks):
    """Puts the open files of the PROC lines into the measures that could not count them."""
    times, agents = events[0].get("times") or {}, events[0].get("agents") or {}
    near, partial = times.get("measure") or 60, "every-process" not in times.get("records", ())
    counted = [(one["mono"], files_of(one["rows"], supervisors)) for supervisors in [supervisors_of(looks, agents)]
               for one in looks if one["mono"] is not None]
    if not counted:
        return
    for measure in events:
        if measure.get("e") != "measure":
            continue
        at, files = min(counted, key=lambda one: abs(one[0] - measure["mono"]))
        if abs(at - measure["mono"]) > near:
            files = {}
        for agent, yard in measure["yards"].items():
            for role in GROWTH_ROLES:
                if yard[role]["fds"] is None or (partial and role == "keepers"):
                    yard[role].update(fds=files.get((agent, role)), files_from="PROC")


def supervisors_of(looks, agents):
    """The process of each agent's supervisor. It stays the same all night.

    A long path cuts off the words that name the run. But both yards start before everything else, one after the
    other, so theirs are the lowest numbers of the first look that sees as many. A third yard comes later.
    """
    for one in looks:
        found = sorted(row["pid"] for row in one["rows"] if role_of(row["words"]) == "supervisor")
        if len(found) >= len(agents):
            return dict(zip(agents, found))
    return {}


def files_of(rows, supervisors):
    """How many files each part of each yard has open in one look. A list of files that nobody could read counts 0."""
    parents, files = {row["pid"]: row["parent"] for row in rows}, {}
    for row in rows:
        pid, seen_ = row["pid"], set()
        while pid not in supervisors.values() and pid in parents and pid not in seen_:
            seen_.add(pid)
            pid = parents[pid]
        role = role_of(row["words"])
        for agent, supervisor in supervisors.items():
            if pid == supervisor and pid in parents and role:
                files.setdefault((agent, role), []).append(row["fds"])
    return {key: sum(counts) if all(counts) else None for key, counts in files.items()}


def judge_cut(events):
    """A recording whose last events did not arrive, although the test went on to its end.

    What the hidden tests have found is lost here, so this can only be FAILED or NOT JUDGED. The growth and the requests
    are judged as always, because all of their events are there.
    """
    whole, case = judge(copy.deepcopy(events)), judge(events, final=False)
    case.facts, case.unmeasured = whole.facts, whole.unmeasured
    case.reasons += [r for r in whole.reasons if r["code"] in ("growth", "no-evidence") and r not in case.reasons]
    return case


def main():
    words = [word for word in sys.argv[1:] if word != "--final"]
    if len(words) != 1:
        sys.exit("Usage: python3 tests/eight_hours/judge.py RECORDING [--final]")
    events, about = load_cloud_log(words[0])
    if not events:
        sys.exit("There are no events in this recording.")
    # A recording gets the name .out when the run is over, however it has ended. The last event of a whole test is "clean".
    final = "--final" in sys.argv or words[0].endswith(".out") or any(e.get("e") == "clean" for e in events)
    kinds = [e.get("e") for e in events]
    cut = final and about["there"] is not None and "end" in kinds and "clean" not in kinds
    case = judge_cut(events) if cut else judge(events, final)
    if about["unreadable"]:
        case.blame("no-evidence", f"{about['unreadable']} events cannot be read.")
    measures = [e for e in events if e.get("e") == "measure"]
    print(f"{len(events)} events, {len(measures)} measures, {about['looks']} looks at the processes")
    for name, one in (((case.facts or {}).get("growth") or {}).get("metrics") or {}).items():
        print(f"  {name}: {one['first']} -> {one['last']}, at most {one['max']}")
    said = verdict(case)
    told = {}
    for reason in case.reasons:  # A run that broke off has a hundred equal ones, and they must not hide the others.
        told[reason["code"]] = told.get(reason["code"], 0) + 1
        if told[reason["code"]] <= 10:
            print(f"  - {reason['code']}{' (' + reason['agent'] + ')' if reason['agent'] else ''}: {reason['text']}")
    for code, count in told.items():
        if count > 10:
            print(f"  - {code}: and {count - 10} more")
    for what in case.unmeasured:
        print(f"  - not measured: {what}")
    if cut:
        print(f"  - The recording breaks off after event {len(events) - 1}, before the end of the hidden tests. "
              f"The judge on the machine had all events, and it said: {about['there']}")
    print(said + {"NOT JUDGED": ": the events of the hidden tests are missing, see above." if cut else
                  ": the run has not ended, so nobody has looked at the growth and at the work.",
                  "NOT FULLY MEASURED": ": nothing that was measured has failed, but see above."}.get(said, ""))
    return EXIT_CODES[said]


if __name__ == "__main__":  # It must stay the last line: what stands below it does not exist yet when it runs.
    sys.exit(main())
