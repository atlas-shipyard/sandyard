#!/usr/bin/python3
"""The eight-hour test of Sandyard with two real agents. README.md says how to use it.

    run.py prepare        makes the home of the test and copies the programs of the agents into it
    run.py sign-in NAME   opens the agent (claude or codex) in its yard, so that you can sign in
    run.py real-work      the short test: each agent repairs a real mistake in a real project
    run.py start          the eight-hour test, with its judgement at the end
    run.py judge FOLDER   judges the evidence of an earlier test again
    run.py clean          ends what a killed test has left and removes the folders of the tests;
                          with --all also the yards and sign-ins

Each command works only in a folder that `prepare` has made itself.
"""
import argparse
import datetime
import errno
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from home import AGENTS, MARK, Home, git, plant, stop, unplant  # noqa: E402
import judge  # noqa: E402
import report  # noqa: E402
import tasks as work  # noqa: E402
import third  # noqa: E402
from verify import verify  # noqa: E402
from watch import SIGNALS, NotStarted, Stopped, Watch, on_signal  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVERS = ["pypi.org", "files.pythonhosted.org"]
# Those of an ordinary yard. Only the time is longer, because a night with a pause needs more than 12 hours.
LIMITS = {"memory": "3G", "cpus": 1.5, "time_limit": "36h"}
GB = 1 << 30
# Those of src/types.rs: what all yards together may use at most, and which part of it each one is guaranteed.
SHARED, PARTS, LARGEST_PART = 12 * GB, 10, 768 << 20
# Sandyard stops each yard when less than 5 GB of the disk are free, and the test itself needs some too.
RESERVE, NEEDED = 5 * GB, 3 * GB
RUNS = "a yard of this home is still running. End it with: run.py clean"


def is_program(path):
    with open(path, "rb") as file:
        return file.read(4) == b"\x7fELF"


def find_program(agent):
    """The real program behind the links and starters that the usual ways to install it make."""
    found = shutil.which(agent)
    if found and os.path.basename(os.path.realpath(found)) == "mise":
        found = subprocess.run([os.path.realpath(found), "which", agent], capture_output=True, text=True,
                               check=False).stdout.strip()
    found = found and os.path.realpath(found)
    if found and os.path.isfile(found) and is_program(found):
        return found
    if found and found.endswith("/bin/codex.js"):  # npm keeps the program in a package beside it.
        top = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(found))))
        for folder, _, names in os.walk(top):
            if "codex" in names and "/vendor/" in folder and is_program(os.path.join(folder, "codex")):
                return os.path.join(folder, "codex")
    return None


def whole_package(agent, program):
    """The folder that belongs to a program. Claude Code is one single file. Codex starts other programs beside it."""
    if agent == "claude":
        return None
    folder = os.path.dirname(program)
    top = os.path.dirname(folder)
    if os.path.basename(folder) != "bin" or not os.path.isfile(os.path.join(top, "codex-package.json")) \
            or not os.access(os.path.join(folder, "codex-code-mode-host"), os.X_OK):
        stop(f"{program} is not in a whole package of Codex, with codex-package.json and bin/codex-code-mode-host. "
             "Without them it cannot run commands. Name the bin/codex of an installed package with --codex FILE.")
    return top


def prepare(home, args):
    """Can run again at any time. It keeps the yards and their sign-ins."""
    home.guard_lock().close()
    if home.services():
        stop(RUNS)
    sources = {}
    for agent in AGENTS:
        source = getattr(args, agent) or find_program(agent)
        if not source or not os.path.isfile(source) or not is_program(source):
            stop(f"the program of {agent} was not found. Name it with --{agent} FILE.")
        source = os.path.realpath(source)
        sources[agent] = source, whole_package(agent, source)
    agents = {"companion": {"program": ["/usr/bin/false"], "kind": "claude"}}
    for agent, (source, folder) in sources.items():
        agents[agent] = {"program": [copy_program(home, agent, source, folder)], "kind": agent}
    home.prepare(agents, args.built)
    for package in [*work.PACKAGES]:
        fetch(home, package)
    print("Ready. Next: run.py sign-in claude, then run.py sign-in codex.")


def copy_program(home, agent, source, folder):
    """A copy, so that an update in the night changes nothing. The yard shows its folder, as that of an installation."""
    target, new = home.path("tools/programs", agent), home.path("tools", agent + ".new")
    if os.path.isdir(new):
        remove(new)
    os.makedirs(home.path("tools/programs"), exist_ok=True)
    if folder:
        shutil.copytree(folder, new, symlinks=True)
    else:
        os.mkdir(new)
        shutil.copy(source, os.path.join(new, agent))
        os.chmod(os.path.join(new, agent), 0o755)
    if os.path.isdir(target):
        remove(target)
    os.rename(new, target)
    return os.path.join(target, os.path.relpath(source, folder) if folder else agent)


def fetch(home, package):
    """The same package from the same address, outside. It is compared with what the agent installs."""
    return work.fetch(package, home.path("tools/check/wheels"))


def sign_in(home, agent):
    """The ordinary start of the agent, as its README describes it, in the yard of the test."""
    home.rules(SERVERS, [home.companion, *home.programs()], **LIMITS)
    code = subprocess.run([home.sandyard, "run", agent], cwd=home.project(agent),
                          env=home.env(TERM=os.environ.get("TERM", "xterm"))).returncode
    print(f"{agent}: {'signed in' if home.signed_in(agent) else 'NO sign-in yet'} (exit code {code}).")


def check_start(home, long):
    if home.services():
        stop(RUNS)
    for agent in AGENTS:
        if not home.signed_in(agent):
            stop(f"{agent} has no sign-in. Use: run.py sign-in {agent}")
    free = shutil.disk_usage(home.top).free
    if free < RESERVE + NEEDED:
        stop(f"only {free / GB:.1f} GB of the disk are free, and the test needs {(RESERVE + NEEDED) // GB} GB: "
             f"{RESERVE // GB} GB that Sandyard never uses, and {NEEDED // GB} GB for itself.")
    with open("/proc/meminfo", encoding="ascii") as file:
        memory = {line.split(":")[0]: int(line.split()[1]) << 10 for line in file if line.startswith("Mem")}
    shown = subprocess.run(["/usr/bin/systemctl", "--user", "show", "--all",
                            "--property=Id,Slice,MemoryMax,MemoryLow,ActiveState,Job", "sandyard-*.service"],
                           stdout=subprocess.PIPE, text=True, check=True).stdout
    missing = no_room(memory["MemTotal"], memory["MemAvailable"], shown, long)
    if missing:
        stop(missing)


def no_room(total, available, shown, long):
    """Why the yards of the test do not fit beside the other ones, or None. Sandyard counts what each yard is
    guaranteed, and not what it may use: `part_of` in src/types.rs, `occupied` and `computer_has` in src/budget.rs."""
    limit, others = min(total // 2, SHARED), 0  # What Sandyard gives to all yards together.
    for service in shown.split("\n\n"):
        of = dict(line.split("=", 1) for line in service.splitlines() if "=" in line)
        # A yard that is just starting or ending has a job, and holds its place already or still.
        if of.get("Slice") != "sandyard.slice" or of["Id"].startswith("sandyard-probe:") \
                or of["ActiveState"] in ("failed", "inactive") and not of["Job"]:
            continue
        if not of["MemoryMax"].isdigit():
            return f"{of['Id']} runs without a limit of memory, and Sandyard starts no yard beside it."
        most, low = int(of["MemoryMax"]), of["MemoryLow"]
        # A yard of 0.4 has no guaranteed part and counts with all that it may use.
        others += int(low) if low.isdigit() and 1 <= int(low) <= most else most
    # The third yard runs twice, but never two at once.
    yards = [LIMITS["memory"]] * len(AGENTS) + ([third.MEMORY] if long else [])
    need = sum(min(limit // PARTS, LARGEST_PART, size(memory)) for memory in yards)
    if others + need > limit:
        return (f"the yards of the test are guaranteed {need / GB:.2f} GB of memory, but all yards of this computer "
                f"together may use {limit / GB:.2f} GB, and other yards that are running now are guaranteed "
                f"{others / GB:.2f} GB of it.")
    # Sandyard looks at this again at each start, when the yards before it have used some already.
    if available < need:
        return (f"the yards of the test are guaranteed {need / GB:.2f} GB of memory, but only {available / GB:.2f} GB "
                f"of this computer are available. Close programs that use much memory.")
    return None


def size(text):
    return int(text[:-1]) << {"M": 20, "G": 30}[text[-1]]


def tell(text):
    """A closed terminal is no reason to stop before the report is written."""
    try:
        print(text, file=sys.stderr, flush=True)
    except OSError:
        pass


def new_folder(home, name):
    test = datetime.datetime.now().strftime(f"{name}-%Y%m%d-%H%M%S")
    folder = home.path("results", test)
    os.makedirs(folder)
    return folder


def whole(watch):
    """The test, the hidden tests and the judgement. Returns the case."""
    before = {number: signal.getsignal(number) for number in SIGNALS}
    try:
        tell(f"The yards have ended: {watch.go()}. Now come the hidden tests.")
        verify(watch)
    except Stopped:
        tell("Somebody has stopped the hidden tests, so the test has failed.")
        watch.home.end_yards()
    finally:
        on_signal(signal.SIG_IGN)
        watch.record.close()
        try:
            tidy(watch)
        except (OSError, RuntimeError):
            tell("Some folders of the test could not be removed. Use: run.py clean")
        for number, what in before.items():
            signal.signal(number, what)
    return judged(watch.folder, watch.home.top)


def tidy(watch):
    """The work stays in the projects, on a branch with the name of the test."""
    for side in watch.sides.values():
        if side.folder and os.path.isdir(side.folder):
            git(watch.home.project(side.agent), "worktree", "remove", "--force", side.folder)
    shutil.rmtree(watch.home.path("tests", os.path.basename(watch.folder)), ignore_errors=True)


def load(folder):
    """The evidence. A line that was cut off at the end belongs to a test that has died, and is left out."""
    events = []
    with open(os.path.join(folder, "events.jsonl"), encoding="utf-8") as file:
        for line in file:
            if line.endswith("\n"):
                events.append(json.loads(line))
    return events


def judged(folder, top):
    events = load(folder)
    case = judge.judge(events)
    with open(os.path.join(folder, "report.md"), "w", encoding="utf-8") as file:
        file.write(report.report(events, case, top))
    return case


def awake():
    """Asks the system not to fall asleep. Without its promise the test goes on, because sleep never counts."""
    try:
        held = subprocess.Popen(["systemd-inhibit", "--what=idle:sleep", "--who=Sandyard", "--why=The eight-hour test",
                                 "cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True, bufsize=0)
        # It starts `cat` only when the system has agreed. Otherwise the output ends at once.
        held.stdin.write(b"x")
        if held.stdout.read(1):
            return held
        held.stdin.close()
        held.wait()
    except OSError:
        pass
    tell("This system does not promise to stay awake. Sleep does not count, so the test could need longer than the night.")
    return None


FULL = "the disk is full, so the evidence is not complete and the test has failed. All its yards have ended."


def real_test(home, long):
    check_start(home, long)
    lists = {a: work.task_list(a) if long else [work.real_work(work.PROJECTS[a])] for a in AGENTS}
    files = {p.name: fetch(home, p) for tasks in lists.values() for t in tasks for p in t.package or []}
    folder = new_folder(home, "eight-hours" if long else "real-work")
    held = awake()
    try:
        plant(home)
        tell(f"It runs. The evidence grows in {folder}")
        case = whole(Watch(home, folder, lists, judge.TIMES, long=long, files=files, servers=SERVERS, limits=LIMITS))
    except NotStarted as e:
        stop(f"the yards did not start: {e}")
    except OSError as e:
        if e.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise
        stop(FULL)
    finally:
        unplant(home)
        if held:
            held.stdin.close()
            held.wait()
    print("passed" if not case.reasons else "FAILED: " + judge.MEANING[case.reasons[0]["code"]])
    print(f"The report: {folder}/report.md")
    return bool(case.reasons)


def remove(folder):
    """A yard keeps some folders that nobody may write to, so they get the right first."""
    for place, folders, _ in os.walk(folder):
        for name in folders:
            path = os.path.join(place, name)
            if not os.path.islink(path):
                os.chmod(path, 0o700)
    shutil.rmtree(folder)


def remove_home(home):
    """The mark goes last, so that a home that is only half removed can be removed again."""
    for name in os.listdir(home.top):
        path = home.path(name)
        if os.path.isdir(path) and not os.path.islink(path):
            remove(path)
        elif name != MARK:
            os.unlink(path)
    os.unlink(home.path(MARK))
    os.rmdir(home.top)


def clean(home, everything):
    """No test runs now, because this program has the lock. A yard that still runs was left by a killed one."""
    home.guard_lock().close()
    for yard in home.end_yards():
        print(f"Ended a yard that was still running: {yard}.")
    for _ in range(60):
        if not home.services():
            break
        time.sleep(0.5)
    else:
        stop("a yard could not be ended, so nothing was removed: " + ", ".join(home.services()))
    unplant(home)
    if everything:
        remove_home(home)
    elif os.path.isdir(home.path("tests")):
        remove(home.path("tests"))
        os.mkdir(home.path("tests"), 0o700)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--home", default="~/sandyard-night", help="the folder for everything of the test")
    parser.add_argument("--sandyard", help="an installed Sandyard, instead of the one that cargo has built")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("prepare", "sign-in", "real-work", "start", "judge", "clean"):
        command = commands.add_parser(name)
        if name == "prepare":
            command.add_argument("--claude", help="the program of Claude Code")
            command.add_argument("--codex", help="the program of Codex")
            command.add_argument("--built", default=os.path.join(REPO, "target"), help="the folder target/ of cargo")
        if name == "sign-in":
            command.add_argument("agent", choices=AGENTS)
        if name == "judge":
            command.add_argument("folder")
        if name == "clean":
            command.add_argument("--all", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    home = Home(os.path.expanduser(args.home), args.sandyard and os.path.abspath(args.sandyard))
    home.check(new=args.command == "prepare")
    if args.command == "judge":
        # It writes a report into this folder.
        if os.path.dirname(os.path.realpath(args.folder)) != os.path.realpath(home.path("results")):
            stop(f"{args.folder} is no folder in {home.path('results')}.")
        case = judged(args.folder, home.top)
        print("passed" if not case.reasons else "FAILED: " + judge.MEANING[case.reasons[0]["code"]])
        return bool(case.reasons)
    if args.sandyard and args.command == "prepare":
        args.built = None
    if args.command not in ("prepare", "clean") and not os.path.isfile(home.path("tools/companion/agents.json")):
        stop("start with: run.py prepare")
    if args.command in ("sign-in", "real-work", "start") and not os.access(home.sandyard, os.X_OK):
        stop(f"there is no program {home.sandyard}. Name an installed Sandyard before each command: run.py --sandyard FILE {args.command}")
    with open(home.path("lock"), "w", encoding="ascii") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            stop("another test uses this home.")
        if args.command == "prepare":
            prepare(home, args)
        elif args.command == "sign-in":
            sign_in(home, args.agent)
        elif args.command == "clean":
            clean(home, args.all)
        else:
            return real_test(home, args.command == "start")


if __name__ == "__main__":
    sys.exit(main())
