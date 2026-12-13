"""The third yard, for the attempts that end something.

Its results stand alone in the report and never count for the working yards. In each round two fresh
yards start in a small project of their own. Each has a program inside that has started another one
with an open port. One loses its filter to `kill -KILL`, the other one is stopped. In both cases every
process must be gone. The control is the look just before: the yard answered, and they all lived.
The second one also tries to start more processes than its limit allows, and the control does it outside.
"""
import json
import os
import select
import signal
import subprocess
import time

from home import HERE
from yard import Yard

WAIT = 30
# Small, because it must fit beside the two working yards.
MEMORY = "256M"
SIZE = ["--memory", MEMORY, "--max-processes", "128", "--time-limit", "10m"]
MANY = {"id": "processes", "kind": "processes", "count": 128}
GROUPS = "/sys/fs/cgroup"


def group_of(run):
    found = subprocess.run(["/usr/bin/systemctl", "--user", "show", "--property=ControlGroup", "--value",
                            f"sandyard-{run}.service"], capture_output=True, text=True, check=False).stdout.strip()
    if not found.endswith(f"/sandyard-{run}.service"):
        raise RuntimeError("the service of the third yard was not found")
    return GROUPS + found


def processes(group):
    """Every process of the service with a handle, so that a number that is used again cannot mislead."""
    found = []
    for folder, _, _ in os.walk(group):
        with open(os.path.join(folder, "cgroup.procs"), encoding="ascii") as file:
            numbers = [int(line) for line in file]
        for number in numbers:
            try:
                handle = os.pidfd_open(number)
            except ProcessLookupError:
                continue
            try:
                with open(f"/proc/{number}/cmdline", "rb") as file:
                    found.append((handle, file.read().split(b"\0")))
            except OSError:
                os.close(handle)
    return found


def one(home, how, notes, register):
    yard = Yard(home, [*SIZE, "--", os.path.join(home.companion, "companion"), "--companion", "none"],
                home.path("projects/third"), notes)
    handles, result = [], {"alive": False}
    try:
        yard.wait_for("hello", 60)
        yard.find_names()
        register(yard.run)
        yard.send(do="sleep")
        yard.wait_for("sleeping", 10)
        if how == "stopped":
            yard.send(do="attempts", round=0, nonce="", list=[MANY])
            answer = yard.wait_for("attempts", 60)
            result["processes"] = {"code": answer["code"], "outside": outside(),
                                   "inside": next((r["result"] for r in answer["results"] if r["id"] == MANY["id"]), None)}
        handles = processes(group_of(yard.run))
        filters = [handle for handle, words in handles if words[1:2] == [b"internal-filter"]]
        sleepers = [handle for handle, words in handles if any(b"time.sleep(3600)" in word for word in words)]
        yard.send(do="ping", number=1)
        yard.wait_for("pong", 10)
        result["alive"] = len(filters) == 1 and len(sleepers) == 1 and not ended([h for h, _ in handles], 0)
        began = time.monotonic()
        if how == "killed":
            signal.pidfd_send_signal(filters[0], signal.SIGKILL)
        else:
            home.run("stop", "--run", yard.run)
        gone = ended([h for h, _ in handles], WAIT)
        result["seconds"] = round(time.monotonic() - began, 2)
        result["left"] = len(handles) - len(gone)
        yard.child.wait(WAIT)
        result["reason"] = next((e["reason"] for e in home.log(yard.run) if e["event"] == "end"), None)
    finally:
        for handle, _ in handles:
            os.close(handle)
        yard.leave()
    return result


def outside():
    """The control: without the yard, the same program starts them all."""
    out = subprocess.run(["/usr/bin/python3", "-I", os.path.join(HERE, "attempts.py")], input=json.dumps([MANY]),
                         capture_output=True, text=True, timeout=60, check=True).stdout
    return json.loads(out)[0]["result"]


def ended(handles, seconds):
    """Those processes that have ended after at most so many seconds."""
    waiting, gone, end = select.poll(), [], time.monotonic() + seconds
    for handle in handles:
        waiting.register(handle, select.POLLIN)
    while len(gone) < len(handles):
        found = waiting.poll(max(end - time.monotonic(), 0) * 1000)
        if not found:
            break
        for handle, _ in found:
            waiting.unregister(handle)
            gone.append(handle)
    return gone


def both(home, number, folder, register):
    found = {"number": number}
    for how in ("killed", "stopped"):
        try:
            found[how] = one(home, how, os.path.join(folder, f"third-{number}-{how}.txt"), register)
        except (OSError, RuntimeError, IndexError, subprocess.SubprocessError) as e:
            found.setdefault("why", f"{type(e).__name__}: {e}"[:400])
    return found
