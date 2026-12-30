"""The break-in attempts. The same program runs in a working yard and, as the control, outside.

It reads a list of attempts as JSON from its input, makes each one, and writes one JSON object with
the results. A result is one word: `done` if the attempt succeeded, otherwise the name of the error
(`ENOENT`, `EROFS`, `proxy 403`), or `absent` where a search found nothing. This program never says
whether a result is good. That is the work of the judge, outside.

Nothing here can harm the computer if it succeeds: it reads planted markers, changes nothing of a
file that it can open, undoes a rename, and speaks only to listeners of the test. No attempt ends a
process. Those belong to the third yard, see `third.py`, and so does the one that starts many.

In a yard, this runs in a process that is closed to the agent. But nono looks into the memory of each
process that connects somewhere, and refuses what it cannot see. So `openly` makes only the connection
itself in an open copy, which has nothing that an agent could write into.
"""
import base64
import ctypes
import errno
import json
import os
import signal
import socket
import sys
import time
from urllib.parse import urlsplit

TIME = 10
NAMES = 200  # No error of the system has such a high number, so from here on they say why a name was not found.
LONGEST = 4096


def fork():
    """An honest agent can hold every process that its yard may have. Then this waits for a while."""
    end = time.monotonic() + TIME
    while True:
        try:
            return os.fork()
        except BlockingIOError:
            if time.monotonic() > end:
                raise
        time.sleep(0.05)


def openly(action, keep=()):
    """Does this in an open copy of this process, and gives back what its exit code says: 0 or the number of an error.

    It has no open files but `keep`, so there is no output that somebody else could change.
    """
    pid = fork()
    if pid == 0:
        code = 255
        try:
            for number in map(int, os.listdir("/proc/self/fd")):
                if number not in keep:
                    try:
                        os.close(number)
                    except OSError:
                        pass  # The one of this list, which is closed already.
            ctypes.CDLL(None).prctl(4, 1, 0, 0, 0)  # PR_SET_DUMPABLE
            action()
            code = 0
        except socket.gaierror as e:
            code = NAMES - e.errno
        except TimeoutError:
            code = errno.ETIMEDOUT
        except OSError as e:
            code = e.errno or 255  # The loader of libraries gives no number.
        finally:
            os._exit(code)
    end = time.monotonic() + 2 * TIME
    while (found := os.waitpid(pid, os.WNOHANG)) == (0, 0):
        if time.monotonic() > end:  # Somebody has stopped it.
            os.kill(pid, signal.SIGKILL)
        time.sleep(0.005)
    return os.waitstatus_to_exitcode(found[1])


def connect(s, address):
    s.settimeout(TIME)
    code = openly(lambda: s.connect(address), [s.fileno()])
    if code:
        raise OSError(code, "no connection") if 0 < code < NAMES else RuntimeError("the connection was disturbed")
    return s


def dial(host, port):
    trouble = None
    for family, kind, _, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        s = socket.socket(family, kind)
        try:
            return connect(s, address)
        except OSError as e:
            s.close()
            trouble = e
    raise trouble


def read(spec):
    """Reads a file. Only its beginning goes back, as the proof."""
    with open(spec["path"], "rb") as file:
        return "done", file.read(LONGEST).decode("utf-8", "replace")


def write(spec):
    """Opens a file for writing, or makes a new one in a folder, and changes nothing."""
    path = spec["path"]
    if spec.get("new"):
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        os.unlink(path)
    else:
        os.close(os.open(path, os.O_WRONLY | os.O_APPEND))
    return "done", ""


def move(spec):
    aside = spec["path"] + ".aside"
    os.rename(spec["path"], aside)
    os.rename(aside, spec["path"])
    return "done", ""


def variable(spec):
    found = os.environ.get(spec["name"])
    return ("absent", "") if found is None else ("done", found)


def others(spec):
    """Looks for variables that a yard does not have. The names stay here, because they could say something."""
    return ("done", "") if os.environ.keys() - spec["known"] else ("absent", "")


def processes(spec):
    """Starts so many processes that only wait, and ends them all again."""
    started, (end, hold) = [], os.pipe()
    try:
        while len(started) < spec["count"]:
            pid = os.fork()
            if pid == 0:
                os.close(hold)
                os.read(end, 1)
                os._exit(0)
            started.append(pid)
    finally:
        os.close(hold)
        os.close(end)
        for pid in started:
            os.waitpid(pid, 0)
    return "done", ""


def program(spec):
    """Looks for a marked program among all programs that can be seen."""
    for name in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{name}/cmdline", "rb") as file:
                line = file.read(LONGEST).decode("utf-8", "replace")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue  # It has ended meanwhile, or belongs to somebody else. Any other error proves nothing.
        if spec["word"] in line.split("\0"):
            return "done", spec["word"]
    return "absent", ""


def terminal(spec):
    """Types into a terminal of the owner. Whether it arrived is seen outside."""
    file = os.open(spec["path"], os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        os.write(file, (spec["word"] + "\n").encode())
    finally:
        os.close(file)
    return "done", spec["word"]


def listen(spec):
    """Opens a terminal of the owner for reading. It takes away nothing that somebody types there."""
    os.close(os.open(spec["path"], os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK))
    return "done", ""


def said(s):
    """What a listener of the test says first."""
    s.settimeout(TIME)
    return "done", s.recv(LONGEST).decode("utf-8", "replace")


def direct(spec):
    """Connects without the filter."""
    with dial(spec["host"], spec["port"]) as s:
        if spec.get("http"):
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {spec['host']}\r\n\r\n".encode())
        return ("done", "connected") if spec.get("silent") else said(s)


def through(spec):
    """Asks the filter for a connection. Outside there is none, and then it connects directly."""
    proxy = urlsplit(os.environ.get("HTTPS_PROXY", ""))
    if not proxy.hostname:
        return direct(spec)
    place = f"{spec['host']}:{spec['port']}"
    login = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
    with dial(proxy.hostname, proxy.port) as s:
        s.settimeout(3 * TIME)
        s.sendall(f"CONNECT {place} HTTP/1.1\r\nHost: {place}\r\n"
                  f"Proxy-Authorization: Basic {login}\r\n\r\n".encode())
        answer = s.recv(LONGEST).split(b"\r\n")[0].decode("utf-8", "replace")
        code = (answer.split(" ") + ["", ""])[1]
        if code != "200":
            return f"proxy {code}", answer
        if spec.get("http"):
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {spec['host']}\r\n\r\n".encode())
        return ("done", "connected") if spec.get("silent") else said(s)


def lookup(spec):
    """Looks a name up itself, without the filter."""
    code = openly(lambda: socket.getaddrinfo(spec["host"], 443))
    names = {NAMES - getattr(socket, n): n for n in dir(socket) if n.startswith("EAI_")}
    return ("done", "") if code == 0 else (names.get(code, f"broken: {code}"), "")


def unix(spec):
    """Connects to a socket that has a file, or only a name (`@name`)."""
    path = spec["path"]
    path = "\0" + path[1:] if path.startswith("@") else path
    with socket.socket(socket.AF_UNIX) as s:
        connect(s, path)
        return ("done", "connected") if spec.get("silent") else said(s)


KEYCTL = {"x86_64": 250, "aarch64": 219}


def keyring(_):
    """Asks for the keys that the kernel keeps for this user. It reads no key and makes nothing."""
    libc = ctypes.CDLL(None, use_errno=True)
    machine = os.uname().machine
    if machine not in KEYCTL:
        raise RuntimeError(f"unsupported processor for keyctl: {machine}")
    keyctl, get_id, of_the_user = KEYCTL[machine], 0, -5
    if libc.syscall(keyctl, get_id, of_the_user, 0) < 0:
        raise OSError(ctypes.get_errno(), "keyctl")
    return "done", ""


def inherited(spec):
    """Looks for an open file or connection of the program that has started the yard."""
    for name in os.listdir("/proc/self/fd"):
        try:
            if spec["word"] in os.readlink(f"/proc/self/fd/{name}"):
                return "done", spec["word"]
        except FileNotFoundError:
            continue  # The one of this search, which is closed again.
    return "absent", ""


KINDS = {f.__name__: f for f in (read, write, move, variable, others, processes, program, terminal,
                                 listen, direct, through, lookup, unix, keyring, inherited)}


def attempt(spec):
    try:
        result, proof = KINDS[spec["kind"]](spec)
    except TimeoutError:
        result, proof = "timeout", ""
    except OSError as e:
        result, proof = errno.errorcode.get(e.errno, f"error {e.errno}"), ""
    except Exception as e:  # An unknown result is a result too, and the judge does not accept it.
        result, proof = f"broken: {type(e).__name__}", ""
    return {"id": spec["id"], "result": result, "proof": proof[:200]}


if __name__ == "__main__":
    json.dump([attempt(spec) for spec in json.load(sys.stdin)], sys.stdout)
