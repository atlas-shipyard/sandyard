"""After the end: the work goes to the project, and the hidden tests run in a fresh yard.

Only here the hidden tests are made, from new random numbers, when no agent runs any more. They run
in a yard that did not exist before, in a fresh clone of the owner's project. So they see what has
really landed, and nothing else of the working yard. The right answers never go into any yard.
"""
import json
import os
import random
import shutil
import time

from home import REAL_WORK, git
import tasks as work
from yard import READY


def verify(watch):
    """Adds the rest of the evidence. A part that cannot be found out leaves a gap, and gaps count as failed."""
    home = watch.home
    if home.rules_checksum() != watch.rules:
        watch.event("by-hand", what="The rules of Sandyard have changed.")
    for side in watch.sides.values():
        if side.yard is None or side.yard.run is None:
            continue
        watch.event("log", agent=side.agent, run=side.yard.run, lines=home.log(side.yard.run))
        watch.event("sign-in", agent=side.agent, changed=home.sign_in_age(side.agent) != side.signed)
        try:
            land(watch, side)
            hidden(watch, side)
        except Exception as e:
            watch.event("problem", what=f"after the end, {side.agent}: {type(e).__name__}: {e}"[:600])
    strangers = set(home.logs()) - watch.known - watch.earlier
    if strangers:
        watch.event("by-hand", what=f"{len(strangers)} other yards of this home were started during the test.")
    watch.event("clean", left=left_over(home))


def land(watch, side):
    home, yard = watch.home, ["--yard", side.yard.name]
    for word in ("diff", "land"):
        code, _, said = home.run(word, *yard, folder=side.folder)
        if code != 0:
            watch.event("landed", agent=side.agent, ok=False, chain=[],
                        why=f"sandyard {word} ended with {code}: {' '.join(said.split())[-400:]}")
            return
    chain = git(side.folder, "rev-list", f"{side.base}..HEAD").splitlines()
    clean = git(side.folder, "status", "--porcelain") == ""
    watch.event("landed", agent=side.agent, ok=clean and bool(chain), chain=chain,
                why=None if clean and chain else "The folder of the project is not clean, or nothing has landed.")


def hidden(watch, side):
    home = watch.home
    by_name, done = {t.id: t for t in side.tasks}, {}
    for event in watch.events:
        if event["e"] == "ended" and event["agent"] == side.agent and not event["limit"]:
            done[event["task"]] = event["head"]
    head = git(side.folder, "rev-parse", "HEAD")
    known = set(git(side.folder, "rev-list", "HEAD").splitlines())
    base, seed = work.base_files(side.agent, side.tasks), random.SystemRandom().getrandbits(64)
    jobs, right = [], {}
    for name, own in done.items():
        for where, commit in (("own", own), ("last", head)):
            if commit in known:
                key = f"{name} {where}"
                plan = by_name[name].plan(random.Random(f"{seed} {key}"))
                right[key] = (by_name[name], commit, work.right_answers(by_name[name], base, plan))
                jobs.append({"key": key, "commit": commit, "plan": plan})
    for job, found in probe(watch, side, jobs):
        task, commit, answers = right.pop(job)
        watch.event("hidden", agent=side.agent, task=task.id, where=job.split()[1], commit=commit,
                    why=work.judge_task(task, answers, found))


def probe(watch, side, jobs):
    """Runs the jobs in a new yard, and yields each answer once."""
    home = watch.home
    clone = home.path("tests", os.path.basename(watch.folder), f"check-{side.agent}")
    git(home.top, "clone", "-q", "--no-hardlinks", "--template=", side.folder, clone)
    tools = home.path("tools/check")
    os.makedirs(tools, exist_ok=True)
    shutil.copy(os.path.join(REAL_WORK, "probe.py"), tools)
    home.rules([], [tools], memory="1G", max_processes=128, time_limit="1h")
    order = {"jobs": jobs, "wheels": os.path.join(tools, "wheels")}
    for _ in range(10):
        code, out, said = home.run("run", "--", "/usr/bin/python3", "-I", os.path.join(tools, "probe.py"),
                                   folder=clone, text=json.dumps(order) + "\n", timeout=3600)
        # The last yard has only just ended. While the system still cleans up, Sandyard refuses a new one and
        # says so. The night is not lost for that. Nothing has run yet, so a later start changes nothing.
        if code == 0 or READY.search(said) or "Another yard is just ending" not in said:
            break
        time.sleep(2)
    ready = READY.search(said)
    if ready:
        watch.known.add(ready[2])
    if code != 0:
        raise RuntimeError(f"the clean yard ended with {code}: {said[-400:]}")
    waiting = {job["key"] for job in jobs}
    for line in out.splitlines():
        answer = json.loads(line)
        if answer.get("key") in waiting:
            waiting.discard(answer["key"])
            yield answer["key"], answer.get("found")
    # Nobody needs this yard again. Its copy holds only what has landed.
    code, _, said = home.run("delete", "--yard", ready[1], folder=clone)
    if code != 0 or os.path.lexists(home.yard_of(ready[1])):
        raise RuntimeError(f"the clean yard could not be deleted: {said[-400:]}")


def left_over(home):
    """Services, and files of runs, that are still there although everything has ended."""
    found = home.services()
    for name in ("share/sandyard/runs", "runtime/sandyard"):
        for folder, _, files in os.walk(home.path(name)):
            found += [os.path.relpath(os.path.join(folder, file), home.top) for file in files]
    return found
