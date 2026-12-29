#!/usr/bin/python3
"""Long run of the eight-hour test with pretend agents (no real agents, no sign-ins).

    night.py [--home DIR] [--built DIR] [--hours H] [--hour-seconds S]
             [--space-seconds S] [--stall-seconds S] [--measure-seconds S]
             [--warmup-seconds S] [--plant-leak] [--keep]

Reuses `rehearse.py`'s setup, `Watch`, `run.whole`, and `judge.py`. Defaults are
the real 8-hour timings with periodic age measurements every 60 seconds and a
1-hour warmup. Writes `result.txt` ("passed", "FAILED: ..." or "NOT FULLY MEASURED") and `report.md`
directly in `--home` so one file says the outcome.
"""
import argparse
import os
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from home import AGENTS, Home, plant, unplant  # noqa: E402
import judge  # noqa: E402
import rehearse  # noqa: E402
import run  # noqa: E402
import tasks as work  # noqa: E402
from watch import Watch  # noqa: E402

LEAK_FILE = "runtime/sandyard/planted-leak.bin"
LEAK_CHUNK = 256 << 10  # 256 KiB per measurement sample
LIMITS = {**rehearse.LIMITS, "time_limit": "36h"}


class TrafficWatch(Watch):
    """Sends one HTTPS request to shop.example through each yard's filter once a minute."""

    def measure(self):
        if "shop.example" in self.servers:
            for side in self.sides.values():
                if side.yard is not None and not side.closed:
                    side.yard.send(do="fetch", host="shop.example", port=443, path="/page")
        super().measure()

    def heard(self, side, answer, looked=False):
        if answer.get("is") == "fetched":
            self.event("fetch", agent=side.agent, ok=bool(answer.get("ok")),
                       bytes=int(answer.get("bytes") or 0), why=answer.get("why") and str(answer["why"])[:100])
            return
        super().heard(side, answer, looked)


class LeakingWatch(TrafficWatch):
    """Test-only subclass that writes a growing file inside Sandyard's runtime folder
    on each measurement tick so the judge must turn red with `growth`."""

    def measure(self):
        path = self.home.path(LEAK_FILE)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "ab") as file:
            file.write(b"\0" * LEAK_CHUNK)
        super().measure()

    def close(self):
        try:
            super().close()
        finally:
            path = self.home.path(LEAK_FILE)
            if os.path.exists(path):
                os.unlink(path)


class FdTracingWatch(TrafficWatch):
    """Logs once a minute what each FD of both supervisors points to, plus what happened."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._prev_fds = {}
        self._last_event_n = 0

    @staticmethod
    def _supervisor_pid(run_id):
        import third
        try:
            group = third.group_of(run_id)
        except (OSError, RuntimeError):
            return None
        for folder, _, _ in os.walk(group):
            procs = os.path.join(folder, "cgroup.procs")
            if not os.path.isfile(procs):
                continue
            try:
                with open(procs, encoding="ascii") as file:
                    pids = [int(line) for line in file if line.strip()]
            except OSError:
                continue
            for pid in pids:
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as file:
                        if file.read().split(b"\0")[1:2] == [b"internal-supervisor"]:
                            return pid
                except OSError:
                    continue
        return None

    @staticmethod
    def _snapshot_fds(pid):
        snap = {}
        fd_dir = f"/proc/{pid}/fd"
        for name in sorted(os.listdir(fd_dir), key=int):
            try:
                target = os.readlink(os.path.join(fd_dir, name))
            except OSError as e:
                snap[name] = f"<err:{e.errno}>"
                continue
            extra = ""
            if any(k in target for k in ("pidfd", "eventfd", "eventpoll")):
                try:
                    with open(f"/proc/{pid}/fdinfo/{name}", encoding="ascii", errors="replace") as f:
                        extra = " | " + " ".join(l.strip() for l in f if l.strip())
                except OSError:
                    pass
            snap[name] = target + extra
        return snap

    def _dump(self, tag):
        recent = [e for e in self.events[self._last_event_n:] if e.get("e") not in ("tick", "measure")]
        self._last_event_n = len(self.events)
        ev_summary = ", ".join(f"{e['e']}({e.get('agent', '')}:{e.get('task', e.get('number', ''))})" for e in recent)
        print(f"[fd-trace {tag} awake={self.clock.awake:.0f}s] events=[{ev_summary}]", flush=True)
        for agent, side in self.sides.items():
            if side.yard is None or side.yard.run is None or side.closed:
                continue
            pid = self._supervisor_pid(side.yard.run)
            if pid is None:
                continue
            try:
                cur = self._snapshot_fds(pid)
            except OSError as e:
                print(f"  {agent} pid={pid}: error {e}", flush=True)
                continue
            prev = self._prev_fds.get(agent)
            if prev is None:
                print(f"  {agent} pid={pid}: initial {len(cur)} fds", flush=True)
                for fd, val in cur.items():
                    print(f"    ={fd}: {val}", flush=True)
            else:
                added = {k: v for k, v in cur.items() if k not in prev or prev[k] != v}
                removed = {k: v for k, v in prev.items() if k not in cur}
                print(f"  {agent} pid={pid}: {len(cur)} fds (+{len(added)} -{len(removed)})", flush=True)
                for fd, val in added.items():
                    print(f"    +{fd}: {val}", flush=True)
                for fd, val in removed.items():
                    print(f"    -{fd}: {val}", flush=True)
            self._prev_fds[agent] = cur

    def measure(self):
        super().measure()
        self._dump("tick")

    def close(self):
        try:
            self._dump("final")
        finally:
            super().close()


def build_times(args, has_server):
    hour = args.hour_seconds
    total = hour * args.hours
    return {
        "hour": hour,
        "hours": args.hours,
        "stall": args.stall_seconds,
        "space": args.space_seconds,
        "tick": 5,
        "gap": 30,
        "silent": 600,
        "ask": max(60, min(1200, hour // 3)),
        "look": 60,
        "longest": int(total * 1.25) + 600,
        "lost": max(600, total // 4),
        "measure": args.measure_seconds,
        "warmup": args.warmup_seconds,
        "require_measures": True,
        # What this recorder writes down, so that the judge knows a gap from something that an older one never wrote:
        # the open files of every process or None, and whether each request got its answer.
        "records": ["every-process", *(["fetch"] if has_server else [])],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--home", default=os.path.join(run.REPO, "target/night"))
    parser.add_argument("--built", default=os.path.join(run.REPO, "target"))
    parser.add_argument("--hours", type=float, default=8.0)
    parser.add_argument("--hour-seconds", type=int, default=3600)
    parser.add_argument("--space-seconds", type=int, default=600)
    parser.add_argument("--stall-seconds", type=int, default=1800)
    parser.add_argument("--measure-seconds", type=int, default=60)
    parser.add_argument("--warmup-seconds", type=int, default=3600)
    parser.add_argument("--plant-leak", action="store_true", help="plant a growing runtime file to prove the judge fails")
    parser.add_argument("--fd-trace", action="store_true", help="log supervisor /proc/PID/fd snapshots and diffs every minute")
    parser.add_argument("--keep", action="store_true", help="keep the home directory after finishing")
    args = parser.parse_args()
    os.umask(0o077)

    has_server = rehearse.server_is_there()
    if not has_server:
        print("There is no server with packages here, so package tasks are omitted.", flush=True)

    times = build_times(args, has_server)
    home = Home(os.path.abspath(args.home), purpose="night")
    rehearse.prepare(home, args.built)
    plant(home)
    began = time.monotonic()
    case = None
    folder = home.path("results", "night")
    try:
        packages = [work.TINY] if has_server else []
        files = {work.TINY.name: work.fetch(work.TINY, home.path("tools/check/wheels"))} if packages else {}
        lists = {agent: work.task_list(agent, packages) for agent in AGENTS}
        answers = {}
        for agent, tasks in lists.items():
            base = work.base_files(agent, tasks)
            for place, task in enumerate(tasks):
                answers[task.text] = {
                    "number": place + 1,
                    "files": task.solution,
                    "fake": {},
                    "base": {name: base[name] for name in task.solution if name in base},
                }
        rehearse.write(home, "answers.json", answers)
        rehearse.write(home, "plan.json", {})
        os.makedirs(folder, exist_ok=True)
        servers = ["shop.example"] if packages else []
        if args.fd_trace and args.plant_leak:
            sys.exit("--fd-trace and --plant-leak cannot be combined.")
        watch_cls = LeakingWatch if args.plant_leak else FdTracingWatch if args.fd_trace else TrafficWatch
        watch = watch_cls(
            home, folder, lists, times,
            long=True, online=False, rehearsal=True,
            files=files, lookup=rehearse.lookup(), servers=servers, limits=LIMITS,
        )
        case = run.whole(watch)
    finally:
        unplant(home)

    reasons = [judge.MEANING[c] for c in dict.fromkeys(r["code"] for r in case.reasons)]
    elapsed = time.monotonic() - began
    said = judge.verdict(case)
    status = ": ".join([said, *(["; ".join(reasons)] if reasons else [])])
    summary = f"{status}\nelapsed_seconds: {elapsed:.0f}\n"
    if case.reasons:
        summary += "".join(f"- {r['code']} ({r['agent'] or 'all'}): {r['text']}\n" for r in case.reasons[:20])
    summary += "".join(f"- not measured: {what}\n" for what in case.unmeasured)
    with open(home.path("result.txt"), "w", encoding="utf-8") as file:
        file.write(summary)
    print(summary, end="", flush=True)
    report_path = os.path.join(folder, "report.md")
    if os.path.exists(report_path):
        print(f"Report: {report_path}", flush=True)
    return judge.EXIT_CODES[said]


if __name__ == "__main__":
    sys.exit(main())
