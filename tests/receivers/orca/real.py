#!/usr/bin/python3 -IB
"""tools/orca/yard-task with the real Orca and real yards, without a language model and without a sign-in.

  real.py --throwaway --script FILE [--restart COMMAND] [--only NAME,...]

It is only for a throwaway machine with Sandyard and an Orca of its own that nobody works with: it writes the settings of the script,
starts and stops workers, and starts Orca anew with COMMAND. It opens a terminal in Orca and plays the coordinator there. Every line says
"ok" or "WRONG", and the exit code is 0 only when nothing was wrong. More than 30 seconds from a stop to the proof outside is WRONG."""
import argparse, json, os, re, shlex, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

HOME = Path.home()
STATE = Path(os.environ.get("XDG_STATE_HOME") or HOME / ".local/state") / "yard-task"
YARDS = Path(os.environ.get("XDG_DATA_HOME") or HOME / ".local/share") / "sandyard/yards"
SETTINGS = Path(os.environ.get("XDG_CONFIG_HOME") or HOME / ".config") / "yard-task/settings.toml"
GIT = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=owner", "-c", "user.email=owner@example.invalid"]
LIMIT_S = 30
PORT = 3000

# Two programs that no polite signal ends, with an open port and a saved file.
STUBBORN = """
import os, signal, socket, time
for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
    signal.signal(s, signal.SIG_IGN)
home = os.environ['HOME']
if os.fork() == 0:
    os.setsid()
    while True:
        time.sleep(1)
server = socket.create_server(('0.0.0.0', 3000))
open('saved', 'w').write('work')
step = 0
while True:
    step += 1
    open(home + '/step.new', 'w').write(str(step))
    os.rename(home + '/step.new', home + '/step')
    time.sleep(0.05)
"""
wrong, mails = 0, []


def say(what, yes, **more):
    global wrong
    wrong += not yes
    print(("ok    " if yes else "WRONG ") + what + ("   " + json.dumps(more)[:1500] if more else ""), flush=True)


def orca(*words, timeout=120):
    done = subprocess.run(["orca-ide", *words, "--json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {"ok": False, "error": {"code": "no-answer", "message": done.stderr[-300:]}}


def good(answer):
    if not answer.get("ok"):
        raise RuntimeError(f"Orca refused: {json.dumps(answer.get('error'))[:500]}")
    return answer["result"]


def until(what, seconds, every=0.05):
    """Its answer and the seconds. The answer is None when the time is over."""
    begin = time.monotonic()
    while True:
        if found := what():
            return found, time.monotonic() - begin
        if time.monotonic() - begin > seconds:
            return None, time.monotonic() - begin
        time.sleep(every)


def yard(name):
    done = subprocess.run(["sandyard", "ls", "--json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if done.returncode:
        raise RuntimeError(f"sandyard ls: {done.stderr[-300:]}")
    return next((one for one in json.loads(done.stdout)["yards"] if one["yard"] == name), {})


def programs(name):
    """The programs of the agent in this yard, seen from outside."""
    found = []
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            words = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if f"mark-{name}".encode() in words and words[0].endswith(b"python3"):
            found.append(int(entry.name))
    return found


def units():
    """The services of all runs that systemd still has at work."""
    done = subprocess.run(["systemctl", "--user", "list-units", "--no-legend", "--plain", "--state=active,activating,deactivating,reloading",
                           "sandyard-*.service"], capture_output=True, text=True, check=True)
    return {line.split()[0] for line in done.stdout.splitlines()}


def open_port(port):
    if not port:
        return False
    try:
        socket.create_connection(("127.0.0.1", port), 0.2).close()
        return True
    except TimeoutError:
        return True
    except OSError:
        return False


def step(name):
    try:
        return int((YARDS / name / "home/step").read_text())
    except (OSError, ValueError):
        return 0


def goes_on(name):
    now = step(name)
    return bool(until(lambda: step(name) > now + 3, 20)[0])


def reports_of(name):
    """The messages about this yard that have come to the coordinator until now."""
    mails.extend(good(orca("orchestration", "check")).get("messages") or [])
    return [mail for mail in mails if mail.get("type") == "worker_done" and f"in the yard {name} has ended" in (mail.get("body") or "")]


class Task:
    """One task in a yard of its own, begun with the one command that a coordinator uses."""

    def __init__(self, script, project, name, command=None):
        SETTINGS.parent.mkdir(parents=True, exist_ok=True)
        words = ["--memory", "512M", "--max-processes", "128", "--time-limit", "30m", "--yard", name]
        words += command or ["-p", str(PORT), "--", "/usr/bin/python3", "-c", STUBBORN, f"mark-{name}", "{TASK}"]
        SETTINGS.write_text(f"task = {json.dumps(words)}\n")
        SETTINGS.chmod(0o600)
        self.name, self.before = name, units()
        done = subprocess.run([str(script), "Do the work"], cwd=project, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
        if done.returncode:
            raise RuntimeError(done.stdout + done.stderr)
        self.task = re.search(r"task_\w+", done.stdout)[0]
        given = self.dispatch()
        self.id, self.terminal = given["id"], given["assignee_handle"]
        self.folder = STATE / self.id
        # The script looks at the settings before that, so the next task can have others.
        if not until(lambda: (self.folder / "begun").exists(), 60, 0.01)[0]:
            raise RuntimeError(f"the script did not begin: {self.shown()}")

    def dispatch(self):
        return good(orca("orchestration", "dispatch-show", "--task", self.task)).get("dispatch") or {}

    def shown(self):
        return "\n".join(good(orca("terminal", "read", "--terminal", self.terminal, "--limit", "400"))["terminal"].get("tail") or [])

    def notes(self, what):
        try:
            lines = (self.folder / "notes.jsonl").read_text().splitlines()
        except OSError:
            return []
        return [note for note in map(json.loads, lines) if note["what"] == what]

    def works(self):
        there, _ = until(lambda: programs(self.name) and step(self.name) and (yard(self.name).get("ports") or [None])[0], 120, 0.3)
        self.port = there["host_port"] if there else None
        self.units = units() - self.before
        say(f"{self.name}: control: it works, with an open port and a service", bool(there) and open_port(self.port) and bool(self.units), port=self.port)

    def left(self):
        """What is still there of a yard that has worked."""
        return [*programs(self.name), *(units() & self.units), *([self.port] if open_port(self.port) else [])]

    def stop(self):
        begin = time.monotonic()
        answer = orca("orchestration", "worker-stop", "--dispatch", self.id)
        return begin, answer

    def close(self):
        orca("terminal", "close", "--terminal", self.terminal)


def script_of(task):
    """The process of the script in the terminal of this task."""
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            words = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if b"--serve" in words and task.encode() in words and words[0].endswith(b"python3"):
            return int(entry.name)
    return None


def way_work(script, project, _):
    """worker-stop while two tasks work, with the terminal open and a limit of 30 minutes. The other one goes on."""
    other = Task(script, project, "stays")
    other.works()
    for number in range(3):
        one = Task(script, project, f"works-{number}")
        one.works()
        begin, answer = one.stop()
        until(lambda: not one.left(), 90)
        took = time.monotonic() - begin
        say(f"{one.name}: gone within {LIMIT_S} seconds after worker-stop", not one.left() and took <= LIMIT_S, seconds=round(took, 1), left=one.left(),
            answer=answer.get("result") or answer.get("error"))
        until(lambda: one.notes("ended"), 30)
        say(f"{one.name}: the script heard it from Orca", [note["why"] for note in one.notes("stop")] == ["the task has ended in Orca"], notes=one.notes("stop"))
        say(f"{one.name}: its terminal is still open", bool(orca("terminal", "read", "--terminal", one.terminal).get("ok")))
        say(f"{one.name}: the saved work is there", any(path.read_text() == "work" for path in (YARDS / one.name).glob("*/saved")))
        say(f"{one.name}: sandyard ls says stopped", yard(one.name).get("state") == "stopped")
        time.sleep(3)
        say(f"{one.name}: no report about it", reports_of(one.name) == [])
        say(f"{one.name}: the other task goes on", goes_on("stays"))
        one.close()
    other.stop()
    say("stays: and then it ends too", until(lambda: not other.left(), 60)[0] is not None)
    other.close()


def way_start(script, project, _):
    """worker-stop during the start of the yard, at several moments."""
    for number, pause in enumerate((0, 0.2, 0.5, 1, 2)):
        one = Task(script, project, f"starts-{number}")
        time.sleep(pause)
        worked = bool(programs(one.name))
        begin, _answer = one.stop()
        until(lambda: one.notes("ended") and not programs(one.name) and not units() - one.before, 90)
        took = time.monotonic() - begin
        rest = [*programs(one.name), *(units() - one.before)]
        say(f"{one.name}: stopped {pause} s after its begin, gone within {LIMIT_S} seconds", bool(one.notes("ended")) and not rest and took <= LIMIT_S,
            seconds=round(took, 1), left=rest, agent_had_begun=worked)
        say(f"{one.name}: no report about it", reports_of(one.name) == [])
        one.close()


def way_deaf(script, project, _):
    """The control: a script that does not ask lets the yard go on after worker-stop."""
    folder = Path(tempfile.mkdtemp(prefix="deaf-", dir=HOME))
    text, old = script.read_text(), "ASK_EVERY = 2.0 "
    if text.count(old) != 1:
        raise RuntimeError("the script has another line for the asking")
    (folder / "yard-task").write_text(text.replace(old, "ASK_EVERY = 9999.0 "))
    (folder / "yard-task").chmod(0o755)
    one = Task(folder / "yard-task", project, "deaf")
    one.works()
    one.stop()
    time.sleep(LIMIT_S + 5)
    say("deaf: control: without the asking the yard goes on after worker-stop", goes_on("deaf") and open_port(one.port), status=one.dispatch().get("status"))
    begin = time.monotonic()
    one.close()
    until(lambda: not one.left(), 90)
    took = time.monotonic() - begin
    say(f"deaf: closing the terminal ends it within {LIMIT_S} seconds", not one.left() and took <= LIMIT_S, seconds=round(took, 1))
    shutil.rmtree(folder)


def way_anew(script, project, restart):
    """Orca starts anew, and the work goes on. worker-stop still ends it afterwards."""
    if not restart:
        return say("anew: left out, because no --restart was given", False)
    one = Task(script, project, "anew")
    one.works()
    subprocess.run(restart, shell=True, check=True)
    back, seconds = until(lambda: orca("orchestration", "dispatch-show", "--task", one.task).get("ok"), 120, 0.3)
    say("anew: Orca answers again", bool(back), seconds=round(seconds, 1), status=one.dispatch().get("status"))
    time.sleep(10)
    say("anew: the yard goes on over that", goes_on("anew") and not one.notes("stop"), notes=one.notes("silence"))
    begin, _answer = one.stop()
    until(lambda: not one.left(), 90)
    took = time.monotonic() - begin
    say(f"anew: gone within {LIMIT_S} seconds after worker-stop", not one.left() and took <= LIMIT_S, seconds=round(took, 1))
    one.close()


QUICK = ["--", "/bin/sh", "-c", "echo done", "sh", "{TASK}"]


def way_elsewhere(script, project, _):
    """Another terminal cannot report."""
    one = Task(script, project, "elsewhere")
    one.works()
    other = good(orca("terminal", "create", "--worktree", f"path:{project}", "--title", "other", "--keep-open", "--command", "true"))["terminal"]["handle"]
    out = Path(tempfile.mkdtemp(prefix="other-", dir=HOME)) / "out"
    line = [shlex.join([str(script), "--serve", one.task, "--project", str(project)]),
            shlex.join(["orca-ide", "orchestration", "send", "--type", "worker_done", "--task-id", one.task, "--dispatch-id", one.id, "--subject", "False",
                        "--outcome", "succeeded", "--body-file", str(out.with_name("body")), "--json"])]
    out.with_name("body").write_text("false")
    typed = f"{{ {line[0]}; {line[1]}; echo over; }} > {out} 2>&1"
    good(orca("terminal", "send", "--terminal", other, "--text", typed, "--enter"))
    until(lambda: out.exists() and out.read_text().endswith("over\n"), 120, 0.3)
    text = out.read_text() if out.exists() else ""
    say("elsewhere: the script refuses there", "this task is not handed to this terminal" in text, text=text[-600:])
    say("elsewhere: Orca refuses there", re.search(r'"ok": ?false', text) is not None)
    say("elsewhere: the task stands and its yard goes on", one.dispatch().get("status") == "dispatched" and goes_on("elsewhere") and not one.notes("stop"))
    orca("terminal", "close", "--terminal", other)
    one.stop()
    say("elsewhere: and then it ends", until(lambda: not one.left(), 60)[0] is not None)
    one.close()
    shutil.rmtree(out.parent)


def way_told(script, project, _):
    """The coordinator hears nothing about the end, as long as the terminal stays."""
    reports_of("told")
    known = len(mails)
    one = Task(script, project, "told", QUICK)
    said = "This terminal waits until you end the task there"
    say("told: the script waits in its terminal", until(lambda: said in " ".join(one.shown().split()), 120, 0.5)[0] is not None, text=one.shown()[-600:])
    time.sleep(20)
    reports_of("told")
    say("told: nothing came to the coordinator", len(mails) == known, mail=mails[known:])
    report = one.folder / "report.txt"
    say("told: the owner has the report", "has ended: without-commits." in report.read_text() and report.stat().st_mode & 0o777 == 0o600)
    say("told: for Orca the task still stands", one.dispatch().get("status") == "dispatched")
    one.stop()
    say("told: the script ends when a person ends the task", until(lambda: script_of(one.task) is None, 60, 0.3)[0] is not None)
    time.sleep(5)
    reports_of("told")
    say("told: noted: what Orca itself then tells the coordinator", True, mail=mails[known:])
    one.close()


WAYS = {"work": way_work, "start": way_start, "deaf": way_deaf, "anew": way_anew, "elsewhere": way_elsewhere, "told": way_told}


def inside(args, project):
    for name in args.only:
        print(f"\n== {name}: {WAYS[name].__doc__}", flush=True)
        try:
            WAYS[name](args.script, project, args.restart)
        except Exception as error:  # noqa: BLE001  The others go on, and this one counts as wrong.
            say(f"{name} broke off: {type(error).__name__}: {error}", False)
    print(f"\n{wrong} wrong", flush=True)
    return int(bool(wrong))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--throwaway", action="store_true", required=True)
    parser.add_argument("--script", type=lambda path: Path(path).resolve(strict=True), required=True)
    parser.add_argument("--restart")
    parser.add_argument("--only", type=lambda text: text.split(","), default=list(WAYS))
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if unknown := set(args.only) - WAYS.keys():
        parser.error(f"unknown: {', '.join(sorted(unknown))}")
    if args.inside:
        return inside(args, args.inside)
    # The coordinator has to be in a terminal of Orca, because Orca knows it by that.
    project = Path(tempfile.mkdtemp(prefix="k4-", dir=HOME)) / "project"
    project.mkdir()
    (project / "file").write_text("one\n")
    for words in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "First version"], ["config", "user.name", "owner"],
                  ["config", "user.email", "owner@example.invalid"]):
        subprocess.run([*GIT, *words], cwd=project, check=True)
    good(orca("repo", "add", "--path", str(project)))
    out = project.parent / "out"
    words = [sys.executable, "-IB", str(Path(__file__).resolve()), "--throwaway", "--script", str(args.script), "--only", ",".join(args.only), "--inside", str(project)]
    words += ["--restart", args.restart] if args.restart else []
    command = f"{shlex.join(words)} > {out} 2>&1; echo over $? >> {out}"
    good(orca("terminal", "create", "--worktree", f"path:{project}", "--title", "coordinator", "--keep-open", "--command", command))
    print(f"It runs in a terminal of Orca. All that it says is in {out}", flush=True)
    at = 0
    while True:
        text = out.read_text(errors="replace") if out.exists() else ""
        print(text[at:], end="", flush=True)
        at = len(text)
        if over := re.search(r"^over (\d+)$", text, re.M):
            return int(over[1])
        time.sleep(1)


sys.exit(main())
