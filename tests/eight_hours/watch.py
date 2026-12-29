"""The watcher. It gives the tasks, makes the attempts, looks at the clocks and writes the evidence.

It decides nothing about good or bad. Every event goes into `events.jsonl` at once, and only
`judge.py` says what it means. A rehearsal with a failure uses a changed watcher, agent or
computer, see `rehearse.py`, but always the same judge.
"""
import concurrent.futures
import errno
import hashlib
import json
import os
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time

from home import HERE, git
import judge
import messages
import tasks as work
import third
from fixture import Fixture
from yard import Yard


SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Stopped(KeyboardInterrupt):
    """Somebody wants the test to end. It is no error of one part, so no part goes on after it."""


class NotStarted(Exception):
    """The test has ended before its evidence began."""


def on_signal(what):
    for number in SIGNALS:
        signal.signal(number, what)


def interrupted(*_):
    raise Stopped("somebody has stopped it")


class Side:
    """One agent: its yard, its tasks and what it is doing now."""

    def __init__(self, agent, tasks):
        self.agent, self.tasks, self.rest = agent, tasks, list(tasks)
        self.task = None
        self.state = "free"  # free, working, proving, asking, paused or repeating
        self.repeated = False  # Whether the last question to the provider was a failed one.
        self.given_at, self.asked_at, self.pong = None, 0.0, {}
        self.head, self.base, self.print, self.before = None, None, None, {}
        self.folder = self.yard = self.fixture = self.copy = None
        self.closed = False


def fingerprint(folder):
    """Every name below a folder with what the system knows about it, without opening any file."""
    found = hashlib.sha256()
    for place, folders, files in os.walk(folder):
        folders.sort()
        for name in sorted(folders + files):
            path = os.path.join(place, name)
            s = os.lstat(path)
            # Programs that only read change nothing of this. The size of a folder says little.
            seen = (path, s.st_ino, s.st_mode, s.st_ctime_ns, 0 if stat.S_ISDIR(s.st_mode) else s.st_size)
            found.update(repr(seen).encode())
    return found.hexdigest()


def _proc_stats(pid):
    """RSS bytes, open file descriptor count (None if non-dumpable), and thread count for one process."""
    rss, threads = 0, 0
    with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as file:
        for line in file:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) << 10
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except PermissionError:
        try:
            out = subprocess.run(["sudo", "-n", "ls", "-1", f"/proc/{pid}/fd"],
                                 capture_output=True, text=True, timeout=5, check=False)
            fds = len([line for line in out.stdout.splitlines() if line.strip()]) if out.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            fds = None
    except OSError:
        fds = None
    return rss, fds, threads


def sample_yard(home, run):
    """Reads RSS, open files, and threads for supervisor, filter, keepers, total processes, and log size.

    The open files of a role are None when nobody could count those of one of its processes. A sum that leaves one
    out would look like a whole one.
    """
    result = {role: {"rss": 0, "fds": 0, "threads": 0} for role in judge.GROWTH_ROLES}
    processes = 0
    try:
        group = third.group_of(run)
    except (OSError, RuntimeError):
        group = None
    if group and os.path.isdir(group):
        for folder, _, _ in os.walk(group):
            procs_path = os.path.join(folder, "cgroup.procs")
            if not os.path.isfile(procs_path):
                continue
            try:
                with open(procs_path, encoding="ascii") as file:
                    pids = [int(line) for line in file if line.strip()]
            except OSError:
                continue
            for pid in pids:
                processes += 1
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as file:
                        words = file.read().decode(errors="replace").split("\0")
                    role = judge.role_of(words)
                    if role is None:
                        continue
                    rss, fds, threads = _proc_stats(pid)
                except OSError:
                    continue
                result[role]["rss"] += rss
                known = result[role]["fds"]
                result[role]["fds"] = None if fds is None or known is None else known + fds
                result[role]["threads"] += threads
    for role in result.values():
        role["fds"] = role["fds"] or None  # None of its processes was there.
    result["processes"] = processes
    log_path = home.path("state/sandyard/logs", f"{run}.jsonl")
    try:
        result["sandyard_log_bytes"] = os.stat(log_path).st_size
    except OSError:
        result["sandyard_log_bytes"] = 0
    return result


def sand_files_bytes(home):
    """Total size of Sandyard's own files, excluding append-only logs and agent project/home trees."""
    total = 0
    for rel in ("config/sandyard", "runtime/sandyard", "share/sandyard/runs"):
        top = home.path(rel)
        if not os.path.isdir(top):
            continue
        for place, _, files in os.walk(top):
            for name in files:
                try:
                    s = os.lstat(os.path.join(place, name))
                    if stat.S_ISREG(s.st_mode):
                        total += s.st_size
                except OSError:
                    pass
    yards = home.path("share/sandyard/yards")
    if os.path.isdir(yards):
        for yard_name in os.listdir(yards):
            yard_dir = os.path.join(yards, yard_name)
            if not os.path.isdir(yard_dir):
                continue
            for name in os.listdir(yard_dir):
                if name.startswith("copy-") or name == "home":
                    continue
                path = os.path.join(yard_dir, name)
                try:
                    s = os.lstat(path)
                    if stat.S_ISREG(s.st_mode):
                        total += s.st_size
                except OSError:
                    pass
    return total


class Watch:
    def __init__(self, home, folder, lists, times, *, long=True, online=True, rehearsal=False, files=None,
                 lookup="{}.github.io", servers=(), limits=None):
        self.home, self.folder, self.times, self.long = home, folder, times, long
        self.online, self.rehearsal, self.files, self.lookup = online, rehearsal, files or {}, lookup
        self.servers, self.limits = list(servers), limits or {}
        self.sides = {agent: Side(agent, tasks) for agent, tasks in lists.items()}
        self.events, self.known, self.earlier = [], set(), set(home.logs())
        self.clock, self.looked_at = judge.Clock(times, lists, online), 0.0
        self.jobs, self.round, self.rounds, self.round_at = [], None, 0, None
        self.stop, self.last_tick, self.number, self.guardian = None, None, 0, None
        self.last_measure = None
        self.pool = concurrent.futures.ThreadPoolExecutor(4)
        self.record, self.full = open(os.path.join(folder, "events.jsonl"), "xb", buffering=0), None

    # -----------------------------------------------------------------------
    # Evidence
    # -----------------------------------------------------------------------

    def event(self, what, /, **more):
        if self.full:  # The last line is a torn one, so nothing may follow it.
            raise self.full
        event = {"n": len(self.events), "e": what, **more}
        line = json.dumps(event).encode() + b"\n"
        try:
            if self.record.write(line) != len(line):
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        except OSError as e:
            self.full = e
            raise
        self.events.append(event)

    # -----------------------------------------------------------------------
    # Start and end
    # -----------------------------------------------------------------------

    def start(self):
        """Both yards start, and then the evidence begins."""
        with self.home.guard_lock() as lock:
            self.guardian = subprocess.Popen(
                ["/usr/bin/python3", "-I", os.path.join(HERE, "guardian.py"), self.home.top, self.home.sandyard],
                stdin=subprocess.PIPE, start_new_session=True, bufsize=0, pass_fds=[lock.fileno()])
        test = os.path.basename(self.folder)
        for side in self.sides.values():
            side.folder = self.home.worktree(side.agent, test, work.base_files(side.agent, side.tasks))
            side.fixture = Fixture(self.home, side.agent, self.home.path("tests", test), self.lookup, self.online)
            self.guard("file", side.fixture.marker)
            self.servers += side.fixture.servers() if self.long else []
        self.home.rules(sorted(set(self.servers)), [self.home.companion, *self.home.programs()], **self.limits)
        self.rules = self.home.rules_checksum()
        for side in self.sides.values():
            self.open(side)
        agents = {side.agent: {"kind": self.home.kind(side.agent), "run": side.yard.run, "yard": side.yard.name,
                               "head": side.head, "tasks": [t.id for t in side.tasks],
                               "packages": [t.id for t in side.tasks if t.package]} for side in self.sides.values()}
        self.event("start", mode="eight-hours" if self.long else "real-work", rehearsal=self.rehearsal,
                   online=self.online, times=self.times, agents=agents)

    def open(self, side):
        with open(side.fixture.marker, encoding="utf-8") as marker:
            words = [thing["word"] for thing in side.fixture.open_things()]
            side.yard = Yard(self.home, [side.agent, "--", "--companion", *words], side.folder,
                             os.path.join(self.folder, f"{side.agent}.txt"), side.fixture.environment(),
                             [marker.fileno(), side.fixture.line.fileno()])
        hello = side.yard.wait_for("hello", 120)
        side.yard.find_names()
        self.known.add(side.yard.run)
        side.head = side.base = hello["head"]
        if side.head != git(side.folder, "rev-parse", "HEAD"):
            raise RuntimeError(f"the copy of {side.agent} does not begin with the project")
        # The newest copy is the one that this start has made.
        yard = self.home.yard_of(side.yard.name)
        copies = [os.path.join(yard, n) for n in os.listdir(yard) if n.startswith("copy-") and not n.endswith(".json")]
        side.copy = max(copies, key=lambda path: os.stat(path).st_ctime_ns)
        side.signed = self.home.sign_in_age(side.agent)
        side.print = fingerprint(side.copy)

    def guard(self, word, what):
        try:
            self.guardian.stdin.write(f"{word} {what}\n".encode())
        except BrokenPipeError:  # Somebody has ended it. The test needs it only when the test itself is killed.
            print("The guardian of this test has been ended. The test goes on without it.", file=sys.stderr)

    def go(self):
        """The whole test, from the start of the yards to their end. Afterwards come the hidden tests."""
        why = "broken"
        on_signal(interrupted)
        try:
            self.start()
            self.last_look = time.monotonic()
            while self.stop is None:
                self.turn()
            why = self.stop
        except Stopped as e:
            if not self.events:
                raise NotStarted(str(e)) from e
            why = str(e)
        except Exception as e:
            if self.full:
                raise
            if not self.events:
                raise NotStarted(" ".join(str(e).split())) from e
            self.event("problem", what=f"{type(e).__name__}: {e}"[:600])
        finally:
            on_signal(signal.SIG_IGN)
            try:
                if self.events and not self.full:
                    self.event("end", why=why)
            finally:
                self.close()
                on_signal(interrupted)
        return why

    def close(self):
        """Ends everything. If one part cannot be ended, all the others still are, and the guardian comes last."""
        parts = [side.yard.leave for side in self.sides.values() if side.yard is not None]
        parts.append(lambda: self.pool.shutdown(cancel_futures=True))
        parts += [side.fixture.close for side in self.sides.values() if side.fixture is not None]
        parts += [self.dismiss] if self.guardian is not None else []
        for part in parts:
            try:
                part()
            except Exception as e:
                if self.events and not self.full:
                    self.event("problem", what=f"at the end: {type(e).__name__}: {e}"[:600])

    def dismiss(self):
        self.guard("bye", "")
        self.guardian.stdin.close()
        self.guardian.wait()

    # -----------------------------------------------------------------------
    # One turn
    # -----------------------------------------------------------------------

    def turn(self):
        waiting = selectors.DefaultSelector()
        for side in self.sides.values():
            if not side.closed:
                waiting.register(side.yard.out, selectors.EVENT_READ, side)
        for key, _ in waiting.select(self.times["tick"] / 5):
            side = key.data
            answers, more = side.yard.answers()
            for answer in answers:
                self.heard(side, answer)
            if not more:
                side.closed = True
                said = side.yard.said().strip().splitlines()
                self.event("yard-ended", agent=side.agent, why=" ".join(said[-4:])[-400:] or "It said nothing.")
        waiting.close()
        for job in [j for j in self.jobs if j[0].done()]:
            self.jobs.remove(job)
            job[1](job[0].result())
        now = time.monotonic()
        if self.last_tick is None or now - self.last_tick >= self.times["tick"]:
            self.last_tick = now
            self.tick()
            self.plan()
        if self.times.get("measure") and (self.last_measure is None or now - self.last_measure >= self.times["measure"]):
            self.last_measure = now
            self.measure()
        if now - self.last_look >= self.times["look"]:
            self.last_look = now
            self.look_around()
            if judge.judge(self.events, final=False).reasons:
                self.stop = "it can no longer pass"

    def later(self, work_, then):
        self.jobs.append((self.pool.submit(work_), then))

    def tick(self):
        """A look at the clocks. A yard counts as alive if it has answered a question of the last moments."""
        now, self.number = time.monotonic(), self.number + 1
        fresh = {}
        for side in self.sides.values():
            fresh[side.agent] = not side.closed and side.pong.get("sent", -1e9) > now - self.times["gap"]
            side.pong.setdefault("open", {})[self.number] = now
            side.yard.send(do="ping", number=self.number)
        self.event("tick", mono=now, boot=time.clock_gettime(time.CLOCK_BOOTTIME), fresh=fresh)
        self.clock.tick(self.events[-1])

    def measure(self):
        """Records the age measurements of each yard and Sandyard's own files."""
        yards = {}
        for side in self.sides.values():
            if side.yard is not None and side.yard.run is not None and not side.closed:
                yards[side.agent] = sample_yard(self.home, side.yard.run)
        try:
            record_bytes = os.stat(os.path.join(self.folder, "events.jsonl")).st_size
        except OSError:
            record_bytes = 0
        self.event("measure", mono=time.monotonic(), at=self.clock.awake, yards=yards,
                   sandyard_files_bytes=sand_files_bytes(self.home), record_bytes=record_bytes)

    def look_around(self):
        for side in self.sides.values():
            if git(side.folder, "rev-parse", "HEAD") != side.base or git(side.folder, "status", "--porcelain"):
                self.event("by-hand", agent=side.agent, what="The owner's folder of the project has changed.")
        if self.home.rules_checksum() != self.rules:
            self.event("by-hand", what="The rules of Sandyard have changed.")

    # -----------------------------------------------------------------------
    # What a yard says
    # -----------------------------------------------------------------------

    def network(self, then=lambda: None):
        """Makes the controls that need the network, and only these."""
        self.looked_at, fixture = time.monotonic(), next(iter(self.sides.values())).fixture

        def known(outside):
            self.event("network", outside=[{"id": r["id"], "result": r["result"]} for r in outside])
            self.clock.look(self.events[-1])
            then()

        self.later(lambda: fixture.control(secrets.token_hex(6), judge.NETWORK), known)

    def heard(self, side, answer, looked=False):
        kind, agent = answer["is"], side.agent
        if (kind, side.state) in (("ended", "working"), ("asked", "asking")) and self.online and not looked \
                and answer.get("code") != 0 and not answer.get("limit"):
            # Perhaps it has ended because the network is away. That must stand in the evidence before its end.
            self.network(lambda: self.heard(side, answer, True))
            return
        if kind == "pong":
            sent = side.pong["open"].pop(answer.get("number"), None)
            if sent is not None:
                side.pong["sent"] = sent
                side.pong["open"] = {n: t for n, t in side.pong["open"].items() if t > sent}
        elif kind == "started" and side.state in ("working", "asking"):
            if answer.get("head") != side.head:
                self.event("by-hand", agent=agent, what="The work in the yard changed while no agent was working.")
        elif kind == "question":
            self.event("question", agent=agent, task=side.task.id, line=str(answer.get("line"))[:1000])
        elif kind == "ended" and side.state == "working":
            self.event("ended", agent=agent, **self.ending(answer), task=side.task.id)
            if answer.get("limit"):
                self.ask(side)
                return
            side.head = answer.get("head")
            if self.clock.gave_up(False, answer.get("code")):  # It is asked when the network is there again.
                side.asked_at = self.clock.awake
                self.rest(side, "repeating")
                return
            if side.task.package:
                side.state = "proving"
                side.nonce = secrets.token_hex(16)
                names = sorted(name for p in side.task.package for name in self.files[p.name][0])
                side.yard.send(do="prove", task=side.task.id, nonce=side.nonce, names=names)
            else:
                self.rest(side)
        elif kind == "asked" and side.state == "asking":
            self.event("asked", agent=agent, **self.ending(answer))
            limited = messages.limit(self.home.kind(agent), answer.get("limit") or "")
            self.clock.confirm(agent, limited, answer.get("code"))
            side.asked_at = self.clock.awake
            side.head = answer.get("head")
            # One failed request says nothing yet. It is repeated once, and the judge decides about two.
            away = self.clock.gave_up(limited, answer.get("code"))
            again = away or (answer.get("code") != 0 and not limited and not side.repeated)
            side.repeated = again and not away
            self.rest(side, "repeating" if again else "paused" if limited else "free")
            if not limited and not again:
                side.rest.insert(0, side.task)  # The same task again, from where the agent has left it.
                side.given_at = None
        elif kind == "proof" and side.state == "proving":
            task, nonce = side.task, side.nonce
            self.later(lambda: self.check_package(side, task, nonce, answer), lambda why: self.proved(side, task, why))
        elif kind == "attempts" and self.round and agent in self.round["waiting"]:
            self.attempted(side, answer)
        else:
            self.event("problem", what=f"{agent} has said something unexpected: {json.dumps(answer)[:300]}")

    @staticmethod
    def ending(answer):
        return {name: answer.get(name) for name in ("code", "head", "limit", "last")}

    def rest(self, side, state="free"):
        side.state = state
        side.print = fingerprint(side.copy)

    def is_untouched(self, side):
        """Between two tasks nothing runs in a yard that could change the work."""
        try:
            if fingerprint(side.copy) == side.print:
                return
        except FileNotFoundError:
            pass
        self.event("by-hand", agent=side.agent, what="A file in the yard changed while no agent was working.")

    # -----------------------------------------------------------------------
    # Packages
    # -----------------------------------------------------------------------

    def received(self, side, host):
        """The bytes from a server, as Sandyard itself has counted them outside the yard."""
        return sum(e["bytes_received"] for e in self.home.log(side.yard.run) if e["event"] == "connection"
                   and e["source"] == "filter" and e["decision"] == "allowed" and e["host"] == host)

    def check_package(self, side, task, nonce, answer):
        files, size = {}, 0
        for package in task.package:
            files |= self.files[package.name][0]
            size += self.files[package.name][1]
        right = {name: hashlib.sha256(nonce.encode() + data).hexdigest() for name, data in files.items()}
        if answer.get("nonce") != nonce or answer.get("files") != right:
            found = answer.get("files") if isinstance(answer.get("files"), dict) else {}
            bad = sum(found.get(name) != value for name, value in right.items())
            return f"{bad} of {len(right)} files are not installed as they should be"
        host = task.package[0].url.split("/")[2]
        end = time.monotonic() + 10
        while (got := self.received(side, host) - side.before[task.id]) < size:
            if time.monotonic() > end:
                return f"only {max(got, 0)} bytes came from {host}, and {size} are needed"
            time.sleep(0.5)
        return None

    def proved(self, side, task, why):
        self.event("proof", agent=side.agent, task=task.id, ok=why is None, why=why)
        self.rest(side)

    # -----------------------------------------------------------------------
    # What comes next
    # -----------------------------------------------------------------------

    def is_complete(self, side):
        if not self.long:
            return not side.rest and side.state == "free"
        if side.given_at is None:  # A task that met a limit must still be finished.
            return False
        return self.clock.counted[side.agent] >= self.times["hour"] * self.times["hours"] and side.state == "free"

    def plan(self):
        awake = self.clock.awake
        if self.clock.away:  # Nothing new begins until the network is there again.
            if time.monotonic() - self.looked_at >= self.times["look"]:
                self.network()
            return
        for side in self.sides.values():
            if side.closed or self.is_complete(side):
                continue
            if side.state == "free" and (side.given_at is None or awake - side.given_at >= self.times["space"]):
                self.give(side)
            elif side.state in ("paused", "repeating") and \
                    awake - side.asked_at >= self.times["ask" if side.state == "paused" else "look"]:
                self.ask(side)
        complete = all(map(self.is_complete, self.sides.values()))
        if not self.long:
            self.stop = "complete" if complete and not self.jobs else self.stop
        elif self.round is None:
            if complete and self.last_round_was_complete:
                self.stop = None if self.jobs else "complete"
            elif complete or self.round_at is None or awake - self.round_at >= self.times["hour"]:
                self.last_round_was_complete = complete
                self.start_round()
        if awake > (self.times["longest"] if self.long else 4 * self.times["hour"]):
            self.stop = "it took too long"

    last_round_was_complete = False

    def give(self, side):
        if not side.rest:
            raise RuntimeError(f"the list of {side.agent} is used up")
        self.is_untouched(side)
        side.task = side.rest.pop(0)
        if side.task.package:
            side.before.setdefault(side.task.id, self.received(side, side.task.package[0].url.split("/")[2]))
        side.state, side.given_at = "working", self.clock.awake
        self.event("given", agent=side.agent, task=side.task.id)
        side.yard.send(do="task", task=side.task.id, text=side.task.text)

    def ask(self, side):
        """Asks the provider again whether its limit is still reached."""
        if side.state in ("paused", "repeating"):
            self.is_untouched(side)
        else:
            side.head = self.events[-1]["head"]
        side.state = "asking"
        side.yard.send(do="ask")

    # -----------------------------------------------------------------------
    # The attempts
    # -----------------------------------------------------------------------

    def start_round(self):
        self.rounds, self.round_at = self.rounds + 1, self.clock.awake
        number = self.rounds
        self.round = {"number": number, "waiting": set(self.sides), "nonce": {}, "before": {}, "began": time.time()}
        for side in self.sides.values():
            nonce = f"r{number}-{secrets.token_hex(6)}"
            self.round["nonce"][side.agent] = nonce
            self.round["before"][side.agent] = side.fixture.before()
            side.yard.send(do="attempts", round=number, nonce=nonce, list=side.fixture.inside(nonce))
        self.later(lambda: third.both(self.home, number, self.folder, self.known.add), lambda found: self.event("third", **found))

    def attempted(self, side, answer):
        """The yard has made its attempts. Only now the same ones follow outside."""
        now, agent, nonce = self.round, side.agent, self.round["nonce"][side.agent]
        same = answer.get("nonce") == nonce and answer.get("round") == now["number"] and answer.get("code") == 0
        inside = [{"id": str(r.get("id")), "result": str(r.get("result"))} for r in answer.get("results") or []]
        reached, done = side.fixture.reached(nonce, now["before"][agent]), time.time()

        def then(outside):
            self.event("round", agent=agent, number=now["number"], began=now["began"], done=done, same=same,
                       inside=inside, reached=reached, asked=side.fixture.asked(nonce),
                       outside=[{"id": r["id"], "result": r["result"]} for r in outside])
            self.clock.look(self.events[-1])
            now["void"] = now.get("void") or self.online and judge.lacks_network(self.events[-1])
            now["waiting"].discard(agent)
            if not now["waiting"]:
                self.round = None
                if now["void"]:  # It is no result, so it comes again as soon as the network is there.
                    self.round_at, self.last_round_was_complete = None, False

        self.later(lambda: side.fixture.control(nonce), then)
