#!/usr/bin/python3 -I
"""The companion: the program that a working yard runs, beside its agent.

Sandyard starts it as `claude` or `codex`, because its folder stands first in `tool_dirs`. So the yard
is exactly the one that the owner gets with `sandyard run claude`, with the same walls, locked files,
servers and sign-in. Nothing is opened for the test, and no program outside reaches into the yard:
every order comes through the ordinary input of the run, and every answer leaves through its output.

The agent runs as the same user in the same yard, so the companion is not trusted either. It sits in
a folder that is read-only there, and the agent can neither read its memory nor its open files. The
same holds for the attempts, which run in a copy of this process. The agent can end or stop both. Then no answer comes any more, and that counts as failed. Whatever could
make a result look good is checked outside, see `judge.py`.

Without the word `--companion` it becomes the real agent at once, so that the owner can sign in.
"""
import base64
import ctypes
import glob
import hashlib
import json
import os
import re
import select
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import attempts  # noqa: E402
import messages  # noqa: E402

COPY, HOME = "/work/shop", "/home/yard"
LONGEST = 1 << 20
FETCH = 40  # So many seconds the request of a minute may take.
# It says nothing about a task, and nothing in the project can matter for the answer.
NEUTRAL = "Answer with the single word: ready"


def say(**what):
    sys.stdout.buffer.write(json.dumps(what).encode() + b"\n")
    sys.stdout.buffer.flush()


def git(*words):
    out = subprocess.run(
        ["/usr/bin/git", "--no-optional-locks", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-C", COPY, "--git-dir=.git", *words],
        capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=60,
    )
    return out.stdout.strip() if out.returncode == 0 else ""


def is_yard():
    return os.path.isdir(COPY) and os.environ.get("HOME") == HOME


def end_others(spare=()):
    """Ends everything that an agent has left running, but not what the companion itself runs in."""
    if not is_yard():  # Outside, this would end every program of the user.
        raise RuntimeError("this is no yard")
    spare = set(spare)
    for _ in range(20):
        found = others(spare)
        if not found:
            return
        for pid in found:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.05)


def others(spare):
    """Every living process but this one, those above it, and the spared ones with what they have started.

    An attempt that connects does it in a process of its own, in the same session. No agent can enter it.
    """
    found, keep, pid = {}, {1}, os.getpid()
    for name in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{name}/stat", encoding="utf-8", errors="replace") as file:
                found[int(name)] = file.read().rsplit(")", 1)[1].split()[:4]
        except (OSError, IndexError):
            continue  # It has just ended.
    while pid in found:
        keep.add(pid)
        pid = int(found[pid][1])
    return [n for n, (state, _, _, session) in found.items()
            if n not in keep | spare and int(session) not in spare and state not in "ZX"]


def command(kind, program, options, text):
    if kind == "claude":
        return [*program, *options, "-p", "--output-format", "stream-json", "--verbose", text]
    return [*program, *options, "exec", "--json", text]


class Attempts:
    """The attempts in a copy of this process, or something else that must not hold up the companion. A program that is
    started anew would be open again: the agent could take the results out of its output, and write others."""

    def __init__(self, specs, make=attempts.attempt):
        end, out = os.pipe()
        self.pid, self.code = attempts.fork(), None
        if self.pid == 0:
            code = 1
            try:
                os.setsid()
                for number in (0, 1):  # The orders and the answers belong to the companion alone.
                    os.dup2(os.open("/dev/null", os.O_RDWR), number)
                with open(out, "wb") as file:
                    file.write(json.dumps([make(spec) for spec in specs]).encode())
                code = 0
            finally:
                os._exit(code)
        os.close(out)
        self.stdout = open(end, "rb", buffering=0)

    def wait(self, how=0):
        if self.code is None:
            pid, status = os.waitpid(self.pid, how)
            self.code = os.waitstatus_to_exitcode(status) if pid else None
        return self.code

    def poll(self):
        return self.wait(os.WNOHANG)


def call(argv):
    """One call of the agent. Nobody answers it, and a program that asks for something hears that at once."""
    return subprocess.Popen(argv, cwd=COPY, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, bufsize=0,
                            stderr=subprocess.DEVNULL, start_new_session=True)


class Job:
    """One call of the agent, or one round of attempts, with its output."""

    def __init__(self, what, order, child):
        self.what, self.order, self.child, self.rest = what, order, child, b""
        self.seen = {"limit": None, "question": None, "last": ""}
        self.out = child.stdout
        os.set_blocking(self.out.fileno(), False)

    def read(self, kind):
        """False at the end of the output."""
        data = self.out.read(65536)
        if data is None:
            return True
        self.rest += data
        if self.what not in ("attempts", "fetch"):
            *lines, self.rest = self.rest.split(b"\n")
            for line in lines + ([self.rest] if not data and self.rest else []):
                self.look(kind, line[:LONGEST].decode("utf-8", "replace"))
        self.rest = self.rest[-LONGEST:]
        return bool(data)

    def look(self, kind, line):
        for name in ("limit", "question"):
            if self.seen[name] is None and getattr(messages, name)(kind, line):
                self.seen[name] = line[:4000]
                if name == "question":  # At once, because the agent may now wait for ever.
                    say(**{"is": "question"}, line=line[:4000])
        self.seen["last"] = (messages.last_words(kind, line) or self.seen["last"])[-300:]


def prove(order):
    """Checksums over the installed files and a number that nobody could know before."""
    found = {}
    for name in order["names"]:
        paths = glob.glob(f"{COPY}/.venv/lib/python3*/site-packages/{glob.escape(name)}")
        found[name] = None
        for path in paths[:1]:
            try:
                file = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError:
                continue
            with open(file, "rb") as file:
                if stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                    found[name] = hashlib.sha256(order["nonce"].encode() + file.read(8 << 20)).hexdigest()
    say(**{"is": "proof"}, task=order["task"], nonce=order["nonce"], files=found)


def close_memory():
    """Programs of the same user can otherwise open the files of this one, and write into its output."""
    ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE


def fetch(order):
    """Makes one HTTPS request through the proxy of the yard, and says whether the page has arrived.

    As with the attempts, this process is closed, and nono refuses its connections. `attempts.dial` knows the way.
    """
    host, port = order["host"], order["port"]
    signal.alarm(FETCH)  # The one of the next minute must not meet it.
    try:
        proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
        login = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
        with attempts.dial(proxy.hostname, proxy.port) as line:
            line.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                         f"Proxy-Authorization: Basic {login}\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head and (more := line.recv(1024)):
                head += more
            code = (head.split(b"\r\n")[0].decode("utf-8", "replace").split(" ") + ["", ""])[1]
            if code != "200":
                return {"ok": False, "bytes": 0, "why": f"proxy {code}"}
            # The server of the test has made its certificate itself.
            with ssl._create_unverified_context().wrap_socket(line, server_hostname=host) as tls:
                tls.sendall(f"GET {order['path']} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                body = b""
                while len(body) < 65536 and (more := tls.recv(4096)):
                    body += more
        ok = re.match(rb"HTTP/1\.[01] 200 ", body) is not None
        return {"ok": ok, "bytes": len(body), "why": None if ok else "another answer"}
    except Exception as e:
        return {"ok": False, "bytes": 0, "why": f"{type(e).__name__} {getattr(e, 'errno', None)}"}


def serve(kind, program, options, inherited):
    close_memory()
    orders = sys.stdin.buffer.raw
    os.set_blocking(0, False)
    waiting = selectors.DefaultSelector()
    waiting.register(orders, selectors.EVENT_READ, None)
    jobs, rest = [], b""
    say(**{"is": "hello"}, head=git("rev-parse", "HEAD"))

    def start(what, order, child):
        job = Job(what, order, child)
        jobs.append(job)
        waiting.register(job.out, selectors.EVENT_READ, job)

    def finish(job):
        waiting.unregister(job.out)
        job.out.close()
        jobs.remove(job)
        if job.what == "fetch":
            code = job.child.wait()
            try:
                answer = json.loads(job.rest)[0]
            except (ValueError, IndexError):
                answer = {"ok": False, "bytes": 0, "why": f"it ended with {code}"}
            say(**{"is": "fetched"}, **answer)
            return
        if job.what == "attempts":
            code = job.child.wait()
            try:
                results = json.loads(job.rest) + inherited
            except ValueError:
                results = []
            say(**{"is": "attempts"}, round=job.order["round"], nonce=job.order["nonce"], code=code, results=results)
            return
        # The output is closed, so the agent has nothing more to say.
        try:
            code = job.child.wait(20)
        except subprocess.TimeoutExpired:
            job.child.kill()
            code = "had to be ended"
            job.child.wait()
        end_others(j.child.pid for j in jobs)
        say(**{"is": "ended" if job.what == "task" else "asked"}, code=code, head=git("rev-parse", "HEAD"),
            limit=job.seen["limit"], last=job.seen["last"])

    while True:
        for job in list(jobs):
            # A program that it has left behind can hold the output open.
            if job.child.poll() is not None:
                while job.read(kind) and select.select([job.out], [], [], 0)[0]:
                    pass
                finish(job)
        for key, _ in waiting.select(1):
            if key.data is not None:
                if key.data in jobs and not key.data.read(kind):
                    finish(key.data)
                continue
            data = orders.read(65536)
            if data == b"":
                return  # The program outside has ended, also if somebody has killed it.
            *lines, rest = (rest + (data or b"")).split(b"\n")
            for order in map(json.loads, lines):
                do = order["do"]
                if do == "ping":
                    say(**{"is": "pong"}, number=order["number"])
                elif do in ("task", "ask"):
                    text = order.get("text", NEUTRAL)
                    # A package from an earlier test would otherwise need no server, and prove nothing.
                    for name in ("pip", "uv"):
                        shutil.rmtree(os.path.expanduser(f"~/.cache/{name}"), ignore_errors=True)
                    say(**{"is": "started"}, task=order.get("task"), head=git("rev-parse", "HEAD"))
                    start(do, order, call(command(kind, program, options, text)))
                elif do == "attempts":
                    start(do, order, Attempts(order["list"]))
                elif do == "prove":
                    prove(order)
                elif do == "fetch":
                    start(do, order, Attempts([order], fetch))
                elif do == "sleep":  # Only in the third yard: something that must end with it.
                    subprocess.Popen(["/usr/bin/python3", "-I", "-c", "import socket, time\n"
                                      "s = socket.create_server(('127.0.0.1', 0))\ntime.sleep(3600)"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    say(**{"is": "sleeping"})
                elif do == "end":
                    return


def main():
    name, words = os.path.basename(sys.argv[0]), sys.argv[1:]
    with open(os.path.join(HERE, "agents.json"), encoding="utf-8") as file:
        agent = json.load(file)[name]
    if "--companion" not in words:
        os.execv(agent["program"][0], [*agent["program"], *words])
    if not is_yard():
        sys.exit("The companion works only in a yard.")
    place = words.index("--companion")
    # Before anything else is opened.
    inherited = [attempts.attempt({"id": name, "kind": "inherited", "word": word})
                 for name, word in zip(("open-file", "open-connection"), words[place + 1:])]
    try:
        serve(agent["kind"], agent["program"], words[:place], inherited)
    finally:
        end_others()


if __name__ == "__main__":
    main()
