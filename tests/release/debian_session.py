#!/usr/bin/env python3
"""What closed terminals, real logouts and a restart do to the runs, the work and the keys of an owner.

  debian_session.py no-logins                  ends every login of this user, and nothing else
  debian_session.py before-restart ARCHIVE     installs this release archive and checks all until the restart
  debian_session.py after-restart [--out FILE] checks the rest, after `systemctl reboot` from outside, and writes a JSON result file

It logs this user out, takes the encryption of systemd away and back, trusts a certificate of its own
and plays a server with a public address. So it runs only on a throwaway virtual machine with
Debian 13, as a user who may use sudo without a password, and refuses everywhere else.

It uses the installed program as its owner does, in the real home folder and from real logins: the
GNOME session with windows of GNOME Terminal where there is one, and SSH connections elsewhere. The
key, the certificates and the server are made up here. Nothing asks the Internet, except the
installer for its checked downloads.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
import pty
import pwd
import re
import secrets
import select
import shlex
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Iterator

ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / "packaging"))
import evidence  # noqa: E402

PLACE = ROOT / "target" / "debian-session"
SANDYARD = Path.home() / ".local/bin/sandyard"
UID = os.getuid()
ME = pwd.getpwuid(UID).pw_name
RUNTIME = Path(f"/run/user/{UID}")
CREDS, CREDS_SOCKET = Path("/usr/bin/systemd-creds"), Path("/run/systemd/io.systemd.Credentials")
# A public address that only this machine knows, on the other side of a pair of network devices.
SERVER, HOST = "51.15.20.30", "shop.example"
GIT = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0"]
LIMITS = ["--memory", "512M", "--max-processes", "128", "--cpus", "1", "--time-limit", "1h"]
ENCRYPTED, PRIVATE = b"sandyard-secret-v1:systemd-creds\n", b"sandyard-secret-v1:raw\n"
VERSION_LINE_RE = re.compile(r"^sandyard\s+([0-9]+\.[0-9]+\.[0-9]+(?:-dev)?)\s+\(source ([0-9a-f]{12})\)$")
SESSION_CHECKS = ("logout", "linger", "restart", "encryption")

# The agent. It notes what it finds from earlier runs, saves work of its own, uses the key, and then
# goes on step by step. Every answer of the server lands in its home: the server echoes the key.
AGENT = r"""
import json, os, subprocess, sys, time, urllib.error, urllib.request
name, marker = sys.argv[1:]
home = os.environ["HOME"]
def put(file, text):
    with open(f"{home}/{file}.new", "w") as f:
        f.write(text)
    os.rename(f"{home}/{file}.new", f"{home}/{file}")
def git(*words):
    words = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", *words]
    return subprocess.run(words, check=True, capture_output=True, text=True).stdout
def lines(file):
    try:
        with open(file) as f:
            return [word for word in f.read().split() if word.startswith("work-")]
    except FileNotFoundError:
        return []
def ask():
    if "SANDYARD_KEY_SHOP_URL" not in os.environ:
        return "no key"
    request = urllib.request.Request(os.environ["SANDYARD_KEY_SHOP_URL"] + "/v1/messages",
        json.dumps({"run": name}).encode(), {"x-api-key": os.environ["SANDYARD_KEY_SHOP"]})
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            status, body = answer.status, answer.read()
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read()
    except OSError as e:
        return repr(e)
    with open(f"{home}/answers", "ab") as f:
        f.write(body)
    return status
commits = [c for c in git("log", "--format=%s").split() if c.startswith("work-")]
put(f"found-{name}", json.dumps({"commits": commits[::-1], "draft": lines("draft"), "home": lines(f"{home}/notes")}))
with open("saved", "a") as f:
    f.write(f"{name} {marker}\n")
for shown in (sys.stdout, sys.stderr):
    print(marker, file=shown, flush=True)
git("add", "saved")
git("commit", "-qm", name)
for file in ("draft", f"{home}/notes"):
    with open(file, "a") as f:
        f.write(name + "\n")
# A blocked server, whose name the log keeps.
subprocess.run(["curl", "-s", "--max-time", "10", f"https://{marker}.example/"], capture_output=True)
put(f"asked-{name}", json.dumps(ask()))
step = 0
while not name.startswith("once-"):
    step += 1
    put("step", str(step))
    print("step", step, flush=True)
    if step % 20 == 0:
        ask()
    time.sleep(0.1)
"""


class Problem(Exception):
    """A check that failed."""


def check(good: object, what: str) -> None:
    if not good:
        raise Problem(what)


def say(text: str) -> None:
    print(f"--- {time.strftime('%H:%M:%S')} {text}", flush=True)


def until(what: str, seconds: float, question: Callable[[], object]) -> object:
    end = time.monotonic() + seconds
    while not (answer := question()):
        check(time.monotonic() < end, f"waited {seconds:.0f} s in vain: {what}")
        time.sleep(0.1)
    return answer


def quiet(*command: object, **options: object) -> subprocess.CompletedProcess:
    """Runs a program and keeps what it says."""
    if command[0] == "git":
        options.setdefault("env", evidence.git_env())
    return subprocess.run([str(c) for c in command], capture_output=True, **options)


def must(*command: object, **options: object) -> str:
    done = quiet(*command, text=True, stdin=subprocess.DEVNULL, **options)
    line = shlex.join(map(str, command))[:200]
    check(done.returncode == 0, f"{line} ended with {done.returncode}: {done.stdout}{done.stderr}")
    return done.stdout


def everything_from(*command: object) -> bytes:
    """All that a program says, for a search. One that fails, or complains, may have left out something.

    Git ends with 0 also when it cannot read an object, and only complains.
    """
    done = quiet(*command, stdin=subprocess.DEVNULL)
    line = shlex.join(map(str, command))[:200]
    check(done.returncode == 0 and not done.stderr, f"{line} ended with {done.returncode}: {done.stderr!r}")
    return done.stdout


def root(*command: object) -> str:
    return must("sudo", "-n", *command)


def read(path: Path) -> str:
    try:
        return path.read_text()
    except FileNotFoundError:
        return ""


# ---------------------------------------------------------------------------
# The machine
# ---------------------------------------------------------------------------


def why_not_here(environ: dict[str, str], os_release: str, virtual: str) -> str | None:
    """The reason why this computer is none that may be used up."""
    if environ.get("GITHUB_ACTIONS") != "true":
        return "GITHUB_ACTIONS=true is not set, which only a throwaway machine has"
    fields = dict(line.split("=", 1) for line in os_release.splitlines() if "=" in line)
    if (fields.get("ID", "").strip('"'), fields.get("VERSION_ID", "").strip('"')) != ("debian", "13"):
        return "this is not Debian 13"
    if virtual in ("", "none"):
        return "this is no virtual machine"
    return None


def answer_of(*command: object) -> str | None:
    """What a program says, or None when it fails or is not there."""
    try:
        done = quiet(*command, text=True, stdin=subprocess.DEVNULL)
    except OSError:
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def a_machine_to_throw_away() -> None:
    virtual = answer_of("/usr/bin/systemd-detect-virt", "--vm") or ""
    reason = why_not_here(dict(os.environ), read(Path("/etc/os-release")), virtual)
    # sudo is asked last, because it notes every refusal.
    if not reason and answer_of("sudo", "-n", "true") is None:
        reason = "sudo does not work here without a password"
    if reason:
        print(f"Refusing to run on this computer: {reason}.", file=sys.stderr)
        raise SystemExit(2)


def without_kvm() -> None:
    for module in ("kvm_intel", "kvm_amd", "kvm"):
        quiet("sudo", "-n", "modprobe", "-r", module)
    check(not Path("/dev/kvm").exists(), "/dev/kvm is still there")


def boot() -> str:
    return read(Path("/proc/sys/kernel/random/boot_id")).strip()


# ---------------------------------------------------------------------------
# Logins, as a person has them
# ---------------------------------------------------------------------------


def sessions() -> list[dict[str, str]]:
    """The sessions of this user, without the one that systemd 256 and newer open for its manager.

    Only the class `user` is a login of a person. Where nobody may be logged in, any other class
    counts too: a session of the background also keeps the user's systemd alive.
    """
    found = []
    for line in must("loginctl", "list-sessions", "--no-legend").splitlines():
        number = line.split()[0]
        done = quiet("loginctl", "show-session", number, text=True)
        if done.returncode != 0:
            # The session can end between the list and this question. Any other failure is no answer.
            check("No session" in done.stderr and "known" in done.stderr,
                  f"loginctl does not say what session {number} is: {done.returncode} {done.stderr}")
            continue
        session = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
        check(session.get("Name") and session.get("Class"), f"session {number} has no name or class: {done.stdout}")
        if session["Name"] == ME and not session["Class"].startswith("manager"):
            found.append(session)
    return found


def logins() -> list[dict[str, str]]:
    return [session for session in sessions() if session["Class"] == "user"]


def manager() -> str:
    return must("systemctl", "show", "-p", "ActiveState", "--value", f"user@{UID}.service").strip()


def lingers() -> bool:
    return Path("/var/lib/systemd/linger", ME).exists()


def the_setting_is(on: bool) -> None:
    """Asks systemd too, which knows this user only while a login or the setting is there."""
    said = must("loginctl", "show-user", ME, "--property=Linger", "--value").strip()
    check((said, lingers()) == ("yes" if on else "no", on), f"lingering is {said}, and its file {lingers()}")


def with_runtime() -> dict[str, str]:
    return {**os.environ, "XDG_RUNTIME_DIR": str(RUNTIME)}


def check_user_bus(when: str) -> None:
    """Ask the manager through the same bus as a start. systemctl alone can use its private socket."""
    try:
        answer = quiet("/usr/bin/busctl", "--user", "--", "get-property", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                       "org.freedesktop.systemd1.Manager", "Version", env={"XDG_RUNTIME_DIR": str(RUNTIME)},
                       stdin=subprocess.DEVNULL, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Problem(f"{when}: could not check the user bus with busctl: {error}") from error
    check(answer.returncode == 0, f"{when}: missing prerequisite, no working user bus for systemd: {answer.stderr.strip()}")
    say(f"{when}: the systemd user manager answered on the user bus")


def session_environment() -> dict[str, str]:
    """What the programs of the GNOME session have, from the user's systemd."""
    said = must("systemctl", "--user", "show-environment", env=with_runtime())
    wanted = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_CURRENT_DESKTOP",
              "XDG_SESSION_TYPE")
    found = dict(line.split("=", 1) for line in said.splitlines() if "=" in line)
    return {**with_runtime(), **{k: found[k] for k in wanted if k in found}}


class Window:
    """A terminal in which a line for the shell runs. Its errors go to a file, so that they can be
    read; the input and the output are the terminal."""

    count = 0

    def __init__(self, line: str, folder: Path) -> None:
        Window.count += 1
        self.files = PLACE / f"window-{os.getpid()}-{Window.count}"
        script = self.files.with_suffix(".sh")
        script.write_text(f"tty >{self.files}.tty\necho $$ >{self.files}.pid\ncd {shlex.quote(str(folder))}\n"
                          f"{line} 2>{self.files}.err\necho $? >{self.files}.code\n")
        self.open(script)
        until("the terminal opens", 30, lambda: read(self.files.with_suffix(".pid")).endswith("\n"))
        self.shell = int(read(self.files.with_suffix(".pid")))
        self.tty = read(self.files.with_suffix(".tty")).strip()
        check(self.tty.startswith("/dev/pts/"), f"no terminal: {self.tty!r}")

    def errors(self) -> str:
        return read(self.files.with_suffix(".err"))

    def code(self) -> int:
        """Waits for the end of the line."""
        return int(str(until("the line in the window ends", 60, lambda: read(self.files.with_suffix(".code")).strip())))

    def close(self) -> None:
        """Closes the window, and sees that everything that ran in it is gone."""
        def programs() -> list[str]:
            return quiet("ps", "-o", "pid=", "-t", self.tty.removeprefix("/dev/"), text=True).stdout.split()

        check(str(self.shell) in programs(), f"nothing runs in {self.tty}")
        self.shut()
        until("the programs of the closed window end", 30,
              lambda: not Path(f"/proc/{self.shell}").exists() and not programs())


class SshWindow(Window):
    """A connection. It is a login of its own, and closing the terminal of its owner cuts it."""

    def open(self, script: Path) -> None:
        self.owner, inner = pty.openpty()
        command = ["ssh", "-F", "/dev/null", "-tt", "-i", str(PLACE / "login")]
        for option in ("IdentitiesOnly=yes", "IdentityAgent=none", "LogLevel=ERROR",
                       f"UserKnownHostsFile={PLACE}/known-hosts", "StrictHostKeyChecking=accept-new"):
            command += ["-o", option]
        command += [f"{ME}@127.0.0.1", f"bash {script}"]
        self.client = subprocess.Popen(command, stdin=inner, stdout=inner, stderr=inner, start_new_session=True)
        os.close(inner)
        self.done = threading.Event()
        self.reader = threading.Thread(target=self.take, daemon=True)
        self.reader.start()

    def take(self) -> None:
        with open(self.files.with_suffix(".out"), "wb") as out:
            while not self.done.is_set():
                if select.select([self.owner], [], [], 0.1)[0]:
                    try:
                        out.write(os.read(self.owner, 65536))
                    except OSError:
                        return
                    out.flush()

    def shut(self) -> None:
        self.done.set()
        self.reader.join()
        os.close(self.owner)
        # The terminal program is gone, and with it the client.
        self.client.kill()
        self.client.wait()


class GnomeWindow(Window):
    """A window of GNOME Terminal. It closes as with a click, by the action of the same name."""

    BUS, WINDOWS = ["--session", "--dest", "org.gnome.Terminal", "--object-path"], "/org/gnome/Terminal/window"

    def open(self, script: Path) -> None:
        env = session_environment()
        # Otherwise a person would have to say yes in a dialog.
        must("gsettings", "set", "org.gnome.Terminal.Legacy.Settings", "confirm-close", "false", env=env)
        before = self.numbers(env)
        must("gnome-terminal", "--window", "--", "bash", script, env=env)
        self.number = until("the window", 30, lambda: self.numbers(env) - before).pop()

    @staticmethod
    def numbers(env: dict[str, str]) -> set[int]:
        bus, windows = GnomeWindow.BUS, GnomeWindow.WINDOWS
        tree = quiet("gdbus", "introspect", *bus, windows, "--recurse", "--only-properties", env=env, text=True).stdout
        return {int(n) for n in re.findall(rf"node {windows}/(\d+)", tree)}

    def shut(self) -> None:
        must("gdbus", "call", *self.BUS, f"{self.WINDOWS}/{self.number}", "--method", "org.gtk.Actions.Activate",
             "close", '[<"window">]', "{}", env=session_environment())


class Login:
    """A person at this computer. `log_out` leaves no session of this user."""

    desktop = Path("/usr/sbin/gdm3").exists()

    def __init__(self) -> None:
        check(not sessions(), f"somebody is logged in already: {sessions()}")
        if self.desktop:
            # GDM logs in by itself when it starts.
            root("systemctl", "restart", "gdm3.service")
        else:
            self.first = SshWindow("sleep 3600", Path.home())
        self.wait()

    @classmethod
    def that_is_there(cls) -> "Login":
        """The GNOME session that came with the start of the computer."""
        login = cls.__new__(cls)
        login.wait()
        return login

    def wait(self) -> None:
        kinds = ("wayland", "x11") if self.desktop else ("tty",)
        states = ("active", "online")
        until("the login", 60, lambda: any(s["Type"] in kinds and s["State"] in states for s in logins()))
        until("the user's systemd", 30, lambda: manager() == "active")
        until("missing prerequisite, the user bus socket", 30, lambda: (RUNTIME / "bus").exists())
        check_user_bus("at login")
        if self.desktop:
            ask = ("systemctl", "--user", "is-active", "--quiet", "graphical-session.target")
            until("the GNOME session", 90, lambda: quiet(*ask, env=with_runtime()).returncode == 0
                  and "WAYLAND_DISPLAY" in session_environment())
        for s in logins():
            say(f"logged in: session {s['Id']}, {s['Service']}, {s['Type']}, class {s['Class']}")

    def window(self, line: str, folder: Path) -> Window:
        return (GnomeWindow if self.desktop else SshWindow)(line, folder)

    def log_out(self) -> None:
        if self.desktop:
            must("gnome-session-quit", "--logout", "--no-prompt", env=session_environment())
        else:
            self.first.close()
        until("the last session ends", 60, lambda: not sessions())
        say("logged out: no session of this user is left")


def no_logins() -> None:
    """Ends what a machine for tests has instead of a person, and a GNOME session."""
    if Login.desktop and any(s["Type"] in ("wayland", "x11") for s in logins()):
        Login.that_is_there().log_out()
    for session in sessions():
        say(f"ending the artificial session {session['Id']}: {session['Service']}, class {session['Class']}")
        root("loginctl", "terminate-session", session["Id"])
    until("no session of this user", 60, lambda: not sessions())
    if not lingers():
        until("the user's systemd ends", 60, lambda: manager() == "inactive")


# ---------------------------------------------------------------------------
# The server and its network
# ---------------------------------------------------------------------------


def serve() -> None:
    """The server, in its own network. It knows the checksums of the keys, and never notes a key."""
    import http.server
    import ssl

    class Answer(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            key = self.headers.get("x-api-key", "")
            known = json.loads((PLACE / "known-keys.json").read_text())
            name = known.get(hashlib.sha256(key.encode()).hexdigest())
            line = json.dumps({"time": time.time(), "path": self.path, "run": json.loads(body)["run"], "key": name})
            with open(PLACE / "requests", "a") as f:
                f.write(line + "\n")
            answer = f"you sent {key} and {base64.b64encode(key.encode()).decode()}\n".encode()
            self.send_response(200 if name else 401)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *_: object) -> None:
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(PLACE / "server.pem", PLACE / "server.key")
    server = http.server.ThreadingHTTPServer((SERVER, 443), Answer)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()


def make_certificates() -> None:
    def openssl(*words: object) -> None:
        must("openssl", *words, cwd=PLACE)

    new = ("req", "-newkey", "rsa:2048", "-nodes")
    openssl(*new, "-x509", "-subj", "/CN=A made-up authority", "-days", "2",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    openssl(*new, "-subj", f"/CN={HOST}", "-keyout", "server.key", "-out", "server.csr")
    (PLACE / "server.ext").write_text(
        f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST}\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "2", "-extfile", "server.ext", "-out", "server.pem")
    # The released program trusts only the certificates of the system, so this one goes there.
    root("install", "-m644", PLACE / "ca.pem", "/usr/local/share/ca-certificates/debian-session.crt")
    root("update-ca-certificates")


def start_server() -> None:
    for line in ("ip netns add outside", "ip link add v0 type veth peer name v1 netns outside",
                 "ip addr add 10.77.0.1/24 dev v0", "ip link set v0 up", "ip -n outside link set lo up",
                 "ip -n outside addr add 10.77.0.2/24 dev v1", "ip -n outside link set v1 up",
                 f"ip -n outside addr add {SERVER}/32 dev lo", f"ip route add {SERVER} via 10.77.0.2"):
        root(*line.split())
    if HOST not in read(Path("/etc/hosts")):
        root("sh", "-c", f"echo '{SERVER} {HOST}' >>/etc/hosts")
    root("systemd-run", "--quiet", "--unit=server-of-the-test", "-p", "NetworkNamespacePath=/run/netns/outside",
         "/usr/bin/python3", "-I", Path(__file__).resolve(), "serve")
    ask = ("curl", "-s", "--max-time", "3", "-d", '{"run": "control"}', f"https://{HOST}/v1/messages")
    until("the server answers", 20, lambda: quiet(*ask).stdout.startswith(b"you sent"))


def requests(run: str) -> list[dict[str, object]]:
    lines = [json.loads(line) for line in read(PLACE / "requests").splitlines()]
    return [line for line in lines if line["run"] == run]


# ---------------------------------------------------------------------------
# An owner with projects, keys and yards
# ---------------------------------------------------------------------------


class Owner:
    def __init__(self, home: Path, key_name: str, marker: str) -> None:
        self.home, self.key_name, self.marker = home, key_name, marker
        self.project, self.other = home / "project", home / "another-project"
        self.data, self.state = home / ".local/share/sandyard", home / ".local/state/sandyard"
        self.yard = self.data / "yards/yard-1"
        self.secret = self.data / "secrets/api-key.shop"

    def env(self) -> dict[str, str]:
        return {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "XDG_RUNTIME_DIR": str(RUNTIME), "LANG": "C.UTF-8"}

    def sandyard(self, *words: str, given: str = "", folder: Path | None = None) -> subprocess.CompletedProcess[str]:
        """Without a terminal, as from a script of the owner."""
        return subprocess.run([str(SANDYARD), *words], input=given, text=True, capture_output=True, env=self.env(),
                              cwd=folder or self.project, timeout=120)

    def good(self, *words: str, given: str = "", folder: Path | None = None) -> str:
        done = self.sandyard(*words, given=given, folder=folder)
        line = " ".join(words)[:200]
        check(done.returncode == 0, f"sandyard {line} ended with {done.returncode}: {done.stdout}{done.stderr}")
        return done.stdout

    def set_up(self) -> None:
        for project in (self.project, self.other):
            project.mkdir(parents=True)
            git = [*GIT, "-C", project, "--git-dir=.git"]
            must(*git, "init", "-q", "--template=", "-b", "main")
            must(*git, "config", "user.name", "Owner")
            must(*git, "config", "user.email", "owner@example.invalid")
            (project / "file").write_text(f"{self.marker}\n")
            must(*git, "add", "file")
            must(*git, "commit", "-qm", "first")
        rules = self.home / ".config/sandyard/config.toml"
        rules.parent.mkdir(parents=True, exist_ok=True)
        rules.write_text(f'allowed_servers = ["{HOST}"]\n')

    def add_key(self, name: str, key: str) -> subprocess.CompletedProcess[str]:
        # The second path is only there to be found in the binding by the search for keys.
        return self.sandyard("key", "add", name, "--project", str(self.project), "--host", HOST, "--header",
                             "x-api-key", "--method", "POST", "--path", "/v1/messages", "--path", f"/{self.marker}",
                             given=key + "\n")

    def agent(self, name: str, marker: str) -> list[str]:
        return ["run", *LIMITS, "--", "/usr/bin/python3", "-I", "-c", AGENT, name, marker]

    def start(self, login: Login, name: str, marker: str) -> tuple[Window, str]:
        """`sandyard run --unattended` in a window. Returns it and the name of the run."""
        words = self.agent(name, marker)
        words.insert(1, "--unattended")
        before = set(self.runs())
        window = login.window(shlex.join([str(SANDYARD), *words]), self.project)
        ended = window.files.with_suffix(".code")
        until("the agent works", 90, lambda: self.asked(name) is not None or ended.exists())
        check(self.asked(name) is not None, f"the run ended at once: {window.errors()}")
        (run,) = set(self.runs()) - before
        return window, run

    def runs(self) -> list[str]:
        return sorted(p.stem for p in (self.state / "logs").glob("*.jsonl"))

    def events(self, run: str) -> list[dict[str, object]]:
        return [json.loads(line) for line in (self.state / f"logs/{run}.jsonl").read_text().splitlines()]

    def end_of(self, run: str) -> object:
        return self.events(run)[-1].get("reason")

    def asked(self, name: str) -> object:
        text = read(self.yard / f"home/asked-{name}")
        return json.loads(text) if text else None

    def used_its_key(self, name: str) -> None:
        """The agent got its answer, and the server saw the key of this owner and no other."""
        asked, keys = self.asked(name), {use["key"] for use in requests(name)}
        check((asked, keys) == (200, {self.key_name}), f"{name} got the answer {asked}, and the server the keys {keys}")

    def step(self) -> int:
        return int(read(self.yard / "home/step") or 0)

    def goes_on(self, run: str, name: str) -> None:
        """The agent makes more steps, uses the key once more, and the owner sees the run."""
        step, uses = self.step(), len(requests(name))
        until("the agent goes on", 60, lambda: self.step() >= step + 25 and len(requests(name)) > uses)
        self.used_its_key(name)
        check(f"Run {run}, yard yard-1" in self.good("log", "--run", run), "the log does not show the run")
        check("running" in self.good("ls"), f"ls does not show the run: {self.good('ls')}")

    def stands_still(self) -> None:
        step = self.step()
        time.sleep(2)
        check(self.step() == step, "the agent still works")

    def found(self, name: str, earlier: list[str]) -> None:
        """What the run `name` found of the work of the `earlier` runs: all of it."""
        found = json.loads(read(self.yard / f"home/found-{name}"))
        wanted = {"commits": earlier, "draft": earlier, "home": earlier}
        check(found == wanted, f"{name} found {found}, not the work of {earlier}")
        say(f"{name} found the commits, the open changes and the home of {earlier or 'nobody'}")

    def nothing_runs(self) -> None:
        units = must("systemctl", "--user", "list-units", "--all", "--no-legend", "sandyard-*", env=with_runtime())
        check(not units.strip(), f"left behind: {units}")
        left = [p.name for p in (RUNTIME / "sandyard").glob("*")] if (RUNTIME / "sandyard").exists() else []
        check(not left, f"left behind: {left}")


# ---------------------------------------------------------------------------
# The encryption of systemd
# ---------------------------------------------------------------------------


def encrypts() -> bool:
    if not CREDS.exists():
        return False
    done = quiet(CREDS, "--user", "encrypt", "--name=probe", "-", "-", input=b"probe")
    return done.returncode == 0 and bool(done.stdout) and b"probe" not in done.stdout


@contextlib.contextmanager
def without_encryption(how: str) -> Iterator[None]:
    """Takes the service away, only its answers, or the program, and puts it back."""
    check(encrypts(), "the control: systemd-creds --user does not work before")
    if how != "program":
        root("systemctl", "stop", "systemd-creds.socket")
        # systemd leaves the name of the closed socket. A computer without the service has none.
        check(CREDS_SOCKET.is_socket(), f"{CREDS_SOCKET} is gone")
        if how == "service":
            root("rm", CREDS_SOCKET)
    else:
        root("mv", CREDS, f"{CREDS}.away")
    try:
        check(not encrypts(), "systemd-creds --user still works")
        yield
    finally:
        if how != "program":
            root("systemctl", "start", "systemd-creds.socket")
        else:
            root("mv", f"{CREDS}.away", CREDS)
    check(encrypts(), "systemd-creds --user does not come back")


def store_of(owner: Owner) -> dict[str, tuple[int, bytes]]:
    """Every file and folder of the keys, with its mode and content."""
    found = [p for name in ("secrets", "keys") for p in (owner.data / name).rglob("*")]
    return {str(p): (p.lstat().st_mode, p.read_bytes() if p.is_file() else b"") for p in found}


def a_key_is_encrypted(owner: Owner, name: str, key: str) -> None:
    done = owner.add_key(name, key)
    check(done.returncode == 0 and "encrypted with systemd-creds --user" in done.stdout,
          f"not encrypted: {done.stdout}{done.stderr}")
    stored = (owner.data / f"secrets/api-key.{name}").read_bytes()
    check(stored.startswith(ENCRYPTED) and key.encode() not in stored, "the stored key is not encrypted")
    # systemd itself has encrypted it, for this user.
    plain = quiet(CREDS, "--user", "--newline=no", "decrypt", f"--name=api-key.{name}", "-", "-",
                  input=stored.removeprefix(ENCRYPTED))
    check(plain.stdout == key.encode(), f"systemd-creds does not know the stored key: {plain.stderr!r}")
    only_for_its_owner(owner, name)


def only_for_its_owner(owner: Owner, name: str) -> None:
    secret = owner.data / f"secrets/api-key.{name}"
    modes = [stat.S_IMODE(path.lstat().st_mode) for path in (secret, secret.parent)]
    check(modes == [0o600, 0o700], f"others can read the stored key {name}: {[oct(mode) for mode in modes]}")


def the_store_refuses_a_plain_key(owner: Owner, how: str) -> None:
    """A store with an encrypted key takes no other, and none in its place, without encryption."""
    before = store_of(owner)
    for name in ("late", "shop"):
        done = owner.add_key(name, made_up_key())
        check(done.returncode == 1 and done.stderr.startswith("sandyard: refused: missing-protection\n"),
              f"{name}, without the {how}: {done.returncode} {done.stdout}{done.stderr}")
        reason = "pinned to `systemd-creds --user`" if name == "late" else "decrypt"
        check(reason in done.stderr, f"another reason: {done.stderr}")
        check(store_of(owner) == before, "the refusal has changed the store")
        say(f"without the {how} the key {name} is refused: {done.stderr.splitlines()[1][:160]}")


def made_up_key() -> str:
    return f"sk-{secrets.token_hex(24)}-madeup-key"


# ---------------------------------------------------------------------------
# No key where an agent or a reader of logs could find it
# ---------------------------------------------------------------------------


def forms(word: str) -> list[bytes]:
    """The word as it is, its first part, and how it looks inside of base64 and as hexadecimal."""
    raw = word.encode()
    found = [raw, raw[:14], raw.hex().encode()]
    for shift in range(3):
        coded = base64.b64encode(b"a" * shift + raw)
        whole = coded[4 if shift else 0 : -4]
        found += [whole, whole.replace(b"+", b"-").replace(b"/", b"_")]
    return found


# Runs as root: the processes of Sandyard close themselves, so that their own user cannot read their
# environment. Only a process that has ended meanwhile may be missing.
PROCESSES = r"""
import os, sys
for number in filter(str.isdigit, os.listdir("/proc")):
    for name in ("cmdline", "environ"):
        try:
            with open(f"/proc/{number}/{name}", "rb") as f:
                sys.stdout.buffer.write(f.read() + b"\n")
        except (FileNotFoundError, ProcessLookupError):
            pass
"""

# A process that closes itself in the same way, with a word in its environment.
CLOSED = r"""
import ctypes, sys, time
if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
    sys.exit("prctl(PR_SET_DUMPABLE, 0) failed")
print("closed", flush=True)
time.sleep(600)
"""


def files_below(folder: Path) -> Iterator[Path]:
    """Every file and link. A folder that cannot be read is a failure, and one that is gone is not."""
    def failed(error: OSError) -> None:
        if not isinstance(error, FileNotFoundError):
            raise Problem(f"cannot search {error.filename}: {error}")

    for place, folders, files in os.walk(folder, onerror=failed):
        yield from (Path(place, name) for name in folders + files)


def objects_of(repository: Path) -> bytes:
    """Everything in a repository, because what Git has packed is not readable in its files."""
    # With the folder named, Git does not look for another repository above this one.
    return everything_from(*GIT, f"--git-dir={repository}/.git", "cat-file", "--batch-all-objects", "--batch")


def copies(owner: Owner) -> list[Path]:
    """The copies in the yards. Beside each one lies a file about it, with the same beginning."""
    return [path for path in (owner.data / "yards").glob("*/copy-*") if path.is_dir() and not path.is_symlink()]


def places(owners: list[Owner]) -> Iterator[tuple[str, bytes]]:
    """Everything that a yard keeps, every log, and everything that the terminals showed."""
    def below(kind: str, folder: Path) -> Iterator[tuple[str, bytes]]:
        for file in files_below(folder):
            # An agent that works can take a file away meanwhile.
            with contextlib.suppress(FileNotFoundError):
                if file.is_symlink():
                    yield kind, os.fsencode(os.readlink(file))
                elif stat.S_ISREG(file.lstat().st_mode):
                    yield kind, file.read_bytes()

    for owner in owners:
        yield from below("yard", owner.data / "yards")
        yield from below("review", owner.data / "reviews")
        yield from below("binding", owner.data / "keys")
        yield from below("log", owner.state)
        yield from below("project", owner.project)
        yield "git", objects_of(owner.project)
        for copy in copies(owner):
            yield "git of a yard", objects_of(copy)
    yield from below("log", RUNTIME / "sandyard")
    for file in PLACE.glob("window-*"):
        # The line for the shell is no output.
        if file.suffix != ".sh":
            yield "terminal", file.read_bytes()
    yield "journal", everything_from("sudo", "-n", "journalctl", "--no-pager", "-o", "export")
    yield "process", everything_from("sudo", "-n", "/usr/bin/python3", "-I", "-c", PROCESSES)


def no_key_leaks(owners: list[Owner], keys: list[str], marker: str) -> None:
    must("systemd-cat", "-t", "marker-of-the-test", "echo", marker)
    must("sudo", "-n", "journalctl", "--sync")
    # The arguments of the agents have the marker too, so the closed process has a word of its own.
    closed = f"closed-{secrets.token_hex(8)}"
    process = subprocess.Popen([sys.executable, "-I", "-c", CLOSED], env={"MARK": closed}, stdout=subprocess.PIPE)
    try:
        check(process.stdout.readline() == b"closed\n", "the process of the control has not closed itself")
        with contextlib.suppress(PermissionError):
            Path(f"/proc/{process.pid}/environ").read_bytes()
            raise Problem("this user can read the process of the control")
        words = {form: key for key in keys for form in forms(key)}
        seen, leaks, size = set(), [], 0
        for kind, content in places(owners):
            size += len(content)
            if (closed if kind == "process" else marker).encode() in content:
                seen.add(kind)
            leaks += [kind for form in words if form in content]
    finally:
        process.kill()
        process.communicate()
    # The control: the same search finds a word that was put into each kind of place.
    wanted = {"yard", "log", "project", "binding", "git", "git of a yard", "terminal", "journal", "process"}
    check(wanted <= seen, f"the search does not see everything: no {sorted(wanted - seen)}")
    check(not leaks, f"a key is in: {sorted(set(leaks))}")
    say(f"no key in {size // 1024} KiB of yards, logs, bindings, journal, terminals and processes")
    say(f"the same search finds the marker in each of: {', '.join(sorted(seen))}")


# ---------------------------------------------------------------------------
# The two halves
# ---------------------------------------------------------------------------


def os_info(os_release: str) -> tuple[str, str, str]:
    """Return (pretty_name, os_id, version_id) parsed from /etc/os-release."""
    fields = dict(line.split("=", 1) for line in os_release.splitlines() if "=" in line)
    os_id = fields.get("ID", "").strip().strip('"').strip("'")
    version_id = fields.get("VERSION_ID", "").strip().strip('"').strip("'")
    pretty = fields.get("PRETTY_NAME", "").strip().strip('"').strip("'") or f"{os_id} {version_id}".strip()
    return pretty, os_id, version_id


def installed_binary_info(current: Path) -> dict[str, str]:
    """Checksums, version, and source of the installed sandyard and sandyard-wall."""
    sandyard = current / "sandyard"
    wall = current / "sandyard-wall"
    sum_s = hashlib.sha256(sandyard.read_bytes()).hexdigest()
    sum_w = hashlib.sha256(wall.read_bytes()).hexdigest()
    done = quiet(
        sandyard,
        "--version",
        env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())},
        text=True,
        stdin=subprocess.DEVNULL,
    )
    check(done.returncode == 0, f"sandyard --version failed: {done.stderr}")
    line = done.stdout.strip().splitlines()[0].strip() if done.stdout.strip() else ""
    match = VERSION_LINE_RE.fullmatch(line)
    check(match is not None, f"unexpected sandyard --version output: {line!r}")
    assert match is not None
    return {
        "version": match.group(1),
        "source": match.group(2),
        "sandyard_sha256": sum_s,
        "sandyard_wall_sha256": sum_w,
    }


def tests_tree() -> str:
    """The Git tree of the files here, or nothing when they are not exactly those of a commit."""
    return evidence.clean_tree(ROOT)


def the_same_installation(state: dict[str, object]) -> dict[str, str]:
    """The installed Sandyard that the launcher starts now, when it is the one from before the restart."""
    now = installed_binary_info(SANDYARD.resolve().parent)
    before = {key: state.get(key) for key in now}
    check(now == before, f"another Sandyard is installed than before the restart: {before} -> {now}")
    return now


def build_session_result(
    state: dict[str, object],
    *,
    os_release: str,
    kernel: str,
    desktop: bool,
    when: str,
    tree: str = "",
) -> dict[str, object]:
    """Small JSON evidence record consumed by packaging/release.py --session."""
    pretty, os_id, version_id = os_info(os_release)
    return {
        "format_version": 1,
        "script": "tests/release/debian_session.py",
        "result": "passed",
        "system": pretty,
        "os_id": os_id,
        "os_version_id": version_id,
        "kind": "desktop" if desktop else "server",
        "kernel": kernel,
        "time": when,
        "version": str(state.get("version", "")),
        "source": str(state.get("source", "")),
        # packaging/release.py takes this for a later commit too when this script is the same there.
        "tests_tree": tree,
        "sandyard_sha256": str(state.get("sandyard_sha256", "")),
        "sandyard_wall_sha256": str(state.get("sandyard_wall_sha256", "")),
        "checks": list(SESSION_CHECKS),
    }


def before_restart(archive: Path) -> None:
    check(not PLACE.exists(), f"{PLACE} is left from another run")
    check(not lingers(), "lingering is on already")
    # Keep the original package evidence even if this image starts with nobody logged in.
    package = answer_of("dpkg-query", "--show", "--showformat=${Status}", "dbus-user-session")
    say(f"before installation: dbus-user-session {package or 'not reported by dpkg-query'}")
    if manager() == "active":
        check_user_bus("before installation")
    else:
        say("before installation: no active user manager, checking the bus at login")
    PLACE.mkdir(parents=True, mode=0o700)
    without_kvm()
    # The files from before the first check, not those that are here when the last one has passed.
    tree = tests_tree()
    say("installing the archive")
    print(must("sh", ROOT / "packaging/install.sh", archive.resolve()), flush=True)
    binary_info = installed_binary_info(Path.home() / ".local/lib/sandyard/current")
    must("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", PLACE / "login")
    allowed = Path.home() / ".ssh/authorized_keys"
    allowed.parent.mkdir(mode=0o700, exist_ok=True)
    check(not allowed.exists(), f"{allowed} is there already")
    allowed.write_text((PLACE / "login.pub").read_text())
    allowed.chmod(0o600)
    make_certificates()
    marker = f"marker-{secrets.token_hex(8)}"
    owner, plain = Owner(Path.home(), "encrypted", marker), Owner(PLACE / "second-owner", "private", marker)
    keys = {"encrypted": made_up_key(), "private": made_up_key()}
    known = {hashlib.sha256(key.encode()).hexdigest(): name for name, key in keys.items()}
    (PLACE / "known-keys.json").write_text(json.dumps(known))
    start_server()
    owner.set_up()
    plain.set_up()

    no_logins()
    say("nobody is logged in, and the user's systemd has ended")
    login = Login()
    print(owner.good("check"), flush=True)
    a_key_is_encrypted(owner, "shop", keys["encrypted"])
    say("a new store encrypts its key with systemd-creds --user")
    with without_encryption("service"):
        the_store_refuses_a_plain_key(owner, "service")
        done = plain.add_key("shop", keys["private"])
        check(done.returncode == 0 and "stored in a private 0600 file" in done.stdout,
              f"no private file: {done.stdout}{done.stderr}")
    with without_encryption("answers"):
        third = Owner(PLACE / "third-owner", "none", marker)
        third.set_up()
        done = third.add_key("shop", made_up_key())
        check(done.returncode == 1 and done.stderr.startswith("sandyard: refused: missing-protection\n")
              and "This host provides" in done.stderr and not third.secret.exists(),
              f"not refused: {done.stdout}{done.stderr}")
    say("a new store takes no key while the service is there and does not answer")
    check(plain.secret.read_bytes() == PRIVATE + keys["private"].encode(), "the private file has something else")
    only_for_its_owner(plain, "shop")
    say("a new store on a computer without the service keeps its key in a private file")

    say("lingering off: close the terminal, then log out")
    window, run = owner.start(login, "work-1", marker)
    print(window.errors(), flush=True)
    warning = ("sandyard: warning: This run will end when you log out everywhere, also when your last connection "
               "closes. systemd then ends everything that runs for you. To let your programs go on after a logout: "
               f"loginctl enable-linger {UID}\n")
    check(0 <= window.errors().find(warning) < window.errors().find("Yard ready: "), "no warning before the start")
    owner.used_its_key("work-1")
    owner.found("work-1", [])
    window.close()
    owner.goes_on(run, "work-1")
    say("the terminal is closed, and the run goes on")
    window = login.window(f"{SANDYARD} attach", owner.project)
    until("the new terminal is there", 30, lambda: "attached" in [e["event"] for e in owner.events(run)])
    window.close()
    owner.goes_on(run, "work-1")
    say("another terminal came back to the run, was closed too, and the run goes on")
    login.log_out()
    until("the user's systemd ends", 60, lambda: manager() == "inactive")
    owner.stands_still()
    check(owner.end_of(run) == "stopped-by-owner", f"the log ends with {owner.end_of(run)}")
    say("the last logout has ended the run, as the warning says")

    login = Login()
    window, run = owner.start(login, "work-2", marker)
    owner.found("work-2", ["work-1"])
    owner.used_its_key("work-2")
    owner.good("stop", "--run", run)
    window.code()
    owner.nothing_runs()

    say("lingering on, with the command of the warning")
    window = login.window(warning.rsplit(": ", 1)[1].strip(), Path.home())
    check(window.code() == 0, f"the command of the warning does not work: {window.errors()}")
    the_setting_is(on=True)
    window, run = owner.start(login, "work-3", marker)
    said = window.errors()
    check("Yard ready: " in said and "linger" not in said and "log out" not in said, f"warned: {said}")
    window.close()
    login.log_out()
    # Without lingering everything ended after ten seconds.
    time.sleep(20)
    check(not sessions() and manager() == "active", "the user's systemd does not linger")
    owner.goes_on(run, "work-3")
    say("nobody is logged in for 20 s, and the run goes on and uses its key")
    login = Login()
    owner.goes_on(run, "work-3")
    plain.good(*plain.agent("once-1", marker))
    plain.used_its_key("once-1")
    no_key_leaks([owner, plain], list(keys.values()), marker)
    login.log_out()
    owner.goes_on(run, "work-3")
    state = {"boot": boot(), "keys": keys, "marker": marker, "run": run, "step": owner.step(),
             "tests_tree": tree if tree == tests_tree() else "",
             "secret": hashlib.sha256(owner.secret.read_bytes()).hexdigest(), **binary_info}
    with open(PLACE / "state.json", "x", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        json.dump(state, f)
    say(f"the run {run} is at step {owner.step()}; the machine can restart now")
    print("=== BEFORE THE RESTART: PASSED", flush=True)


def after_restart(out: Path | None = None) -> None:
    state = json.loads((PLACE / "state.json").read_text())
    keys, marker = state["keys"], state["marker"]
    owner, plain = Owner(Path.home(), "encrypted", marker), Owner(PLACE / "second-owner", "private", marker)
    check(boot() != state["boot"], "this is the same boot as before")
    without_kvm()
    say(f"another boot: {state['boot']} -> {boot()}")
    the_same_installation(state)
    if not Login.desktop:
        check(not sessions(), f"somebody is logged in: {sessions()}")
        until("lingering starts the user's systemd without a login", 60, lambda: manager() == "active")
        say("nobody is logged in, and the user's systemd is there")
    the_setting_is(on=True)
    say("lingering is still on after the restart")
    start_server()
    login = Login.that_is_there() if Login.desktop else Login()
    owner.stands_still()
    check(owner.step() >= state["step"], "the yard has lost steps")
    print(owner.good("log", "--run", state["run"])[-600:], flush=True)
    check(owner.end_of(state["run"]) == "stopped-by-owner", f"the log ends with {owner.end_of(state['run'])}")
    check(hashlib.sha256(owner.secret.read_bytes()).hexdigest() == state["secret"], "the stored key has changed")
    for one in (owner, plain):
        only_for_its_owner(one, "shop")

    window, run = owner.start(login, "work-4", marker)
    owner.found("work-4", ["work-1", "work-2", "work-3"])
    owner.used_its_key("work-4")
    owner.goes_on(run, "work-4")
    say("after the restart the yard starts again with all its work, and uses the encrypted key")
    # Its key stays with its project.
    owner.good(*owner.agent("once-2", marker), folder=owner.other)
    other = json.loads(read(owner.data / "yards/yard-2/home/asked-once-2"))
    check(other == "no key" and not requests("once-2"), f"another project got the key: {other} {requests('once-2')}")
    say("a project without the grant gets no key")
    plain.good(*plain.agent("once-3", marker))
    plain.used_its_key("once-3")
    say("after the restart the key of the private file works too")
    no_key_leaks([owner, plain], list(keys.values()), marker)
    window.close()
    owner.good("stop", "--run", run)
    owner.nothing_runs()

    for how in ("service", "answers", "program"):
        with without_encryption(how):
            the_store_refuses_a_plain_key(owner, how)
            name = f"once-{how}"
            done = owner.sandyard(*owner.agent(name, marker))
            # The run may start, but its key route has no key to put in.
            check(done.returncode == 0 and owner.asked(name) == 503 and not requests(name),
                  f"the key was used: {done.returncode} {owner.asked(name)} {requests(name)} {done.stderr}")
            say(f"a run without the {how} gets no key: the answer is {owner.asked(name)}")
    extra = made_up_key()
    a_key_is_encrypted(owner, "later", extra)
    say("with the encryption back, the store takes a key again")
    owner.good("key", "rm", "later")

    owner.good("diff")
    owner.good("land")
    saved = must(*GIT, "-C", owner.project, "--git-dir=.git", "show", "main:saved")
    landed = [line.split()[0] for line in saved.splitlines() if line.startswith("work-")]
    check(landed == ["work-1", "work-2", "work-3", "work-4"], f"landed: {saved}")
    say("the work from before and after the restart is landed")
    no_key_leaks([owner, plain], [*keys.values(), extra], marker)
    must("loginctl", "disable-linger", UID)
    the_setting_is(on=False)
    login.log_out()
    until("the user's systemd ends", 60, lambda: manager() == "inactive")
    write_session_result(state, out)


def write_session_result(state: dict[str, object], out: Path | None) -> None:
    """The file of a success, for the build that is installed now, when it is still the one from before."""
    kind = "desktop" if Login.desktop else "server"
    dest = out if out is not None else ROOT / "target" / f"debian-session-{kind}.json"
    result = build_session_result(
        the_same_installation(state),
        os_release=read(Path("/etc/os-release")),
        kernel=os.uname().release,
        desktop=Login.desktop,
        when=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        # Both parts ran from the same files, or nobody can say from which.
        tree=tree if (tree := tests_tree()) == state.get("tests_tree") else "",
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    say(f"wrote {dest}")
    print("=== AFTER THE RESTART: PASSED", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    part = parser.add_subparsers(dest="part", required=True)
    part.add_parser("no-logins")
    part.add_parser("before-restart").add_argument("archive", type=Path)
    after = part.add_parser("after-restart")
    after.add_argument("--out", type=Path, default=None, help="Path to write JSON result for packaging/release.py --session.")
    part.add_parser("serve", help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.part == "after-restart" and options.out and (why := evidence.bad_place(ROOT, options.out)):
        parser.error(f"--out: {why}")
    if options.part != "serve":
        a_machine_to_throw_away()
    try:
        {"no-logins": no_logins, "serve": serve, "after-restart": lambda: after_restart(options.out),
         "before-restart": lambda: before_restart(options.archive)}[options.part]()
    except Problem as problem:
        print(f"=== FAILED: {problem}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
