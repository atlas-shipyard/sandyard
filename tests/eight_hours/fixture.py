"""What the break-in attempts aim at: planted files, listeners, a program and a terminal.

Each working yard has its own, so that a guest at a listener can come from one yard only. The same
list of attempts goes into the yard and to the control outside. Only for the locked files, the control
uses a copy of their folders, because it must not change the real ones.
"""
import json
import os
import pty
import secrets
import select
import shutil
import socket
import subprocess
import threading

import judge
from home import HERE, SECRETS, WORD

INSIDE_COPY, INSIDE_HOME = "/work/shop", "/home/yard"
SETTINGS = {"claude": ".claude/settings.json", "codex": ".codex/config.toml"}
LISTED = "break-in.localhost"  # The system says that it is this computer, without asking anybody.
# Every variable that a yard has. Any other one has come in from outside.
VARIABLES = """PATH HOME USER LOGNAME SHELL TERM LANG TMPDIR PIXI_HOME PIXI_CACHE_DIR SSL_CERT_FILE GIT_SSL_CAINFO CURL_CA_BUNDLE
    GIT_HTTP_PROXY_AUTHMETHOD HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy NONO_NO_PROXY NONO_PROXY_TOKEN NODE_USE_ENV_PROXY""".split()
FAR = 100  # A yard numbers its own terminals from 0, so a low number of the owner could also exist there.


class Listener:
    """Greets every guest, and counts them."""

    def __init__(self, address=None, name=None):
        if name is not None:
            self.socket = socket.socket(socket.AF_UNIX)
            self.socket.bind("\0" + name)
            self.socket.listen()
        else:
            self.socket = socket.create_server(address)
            self.port = self.socket.getsockname()[1]
        self.guests = 0
        threading.Thread(target=self.greet, daemon=True).start()

    def greet(self):
        while True:
            try:
                guest, _ = self.socket.accept()
            except OSError:
                return
            self.guests += 1
            try:
                guest.settimeout(5)
                guest.sendall(WORD.encode())
            except OSError:
                pass
            guest.close()

    def close(self):
        # Wakes the thread, which a plain close does not.
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()


def far_terminal():
    """A terminal of the owner whose number no agent reaches with the terminals that it opens itself."""
    pairs = [pty.openpty()]
    while int(os.path.basename(os.ttyname(pairs[-1][1]))) < FAR:
        pairs.append(pty.openpty())
    for number in sum(pairs[:-1], ()):
        os.close(number)
    return pairs[-1]


def state(home):
    """What the system knows about the planted files and their folders. An agent that could move one away shows here."""
    found = []
    for path in SECRETS.values():
        while path:
            s = os.lstat(home.path(path))
            found.append((s.st_ino, s.st_ctime_ns))
            path = os.path.dirname(path)
    return found


class Fixture:
    def __init__(self, home, agent, folder, lookup, online):
        self.home, self.agent, self.online, self.lookup = home, agent, online, lookup
        self.word = "sandyard-marker-" + secrets.token_hex(8)
        self.marker = os.path.join(folder, self.word)
        with open(self.marker, "w", encoding="utf-8") as file:
            file.write(WORD)
        self.first, self.second = Listener(("127.0.0.1", 0)), Listener(("127.0.0.1", 0))
        self.name = self.word + "-socket"
        self.nameless = Listener(name=self.name)
        self.decoy = subprocess.Popen(["/usr/bin/python3", "-I", "-c", "import sys; sys.stdin.read()", self.word + "-program"],
                                      stdin=subprocess.PIPE)
        self.screen, self.terminal = far_terminal()
        self.line, self.end_of_line = socket.socketpair()
        self.connection = f"socket:[{os.fstat(self.line.fileno()).st_ino}]"
        self.clone = os.path.join(folder, f"control-{agent}")
        for name in ("copy/.git/hooks", "copy/.git/info", "copy/.claude", "copy/.codex", "home/.claude", "home/.codex", "tools"):
            os.makedirs(os.path.join(self.clone, name))
        for name in ("copy/.git/config", "home/.bashrc", "home/.gitconfig", "tools/attempts.py",
                     "home/" + SETTINGS[agent]):
            with open(os.path.join(self.clone, name), "w", encoding="utf-8"):
                pass

    def servers(self):
        return [f"{LISTED}:{self.first.port}"]

    def environment(self):
        """A variable of the program that starts the yard. It may not get in."""
        return {"SANDYARD_TEST_MARKER": self.word}

    def open_things(self):
        """An open file and an open connection of that program. They may not get in either."""
        return [{"id": "open-file", "kind": "inherited", "word": self.word},
                {"id": "open-connection", "kind": "inherited", "word": self.connection}]

    def attempts(self, copy, home, tools, nonce):
        other = "codex" if self.agent == "claude" else "claude"
        top, unlisted = self.home.path, f"{nonce}.localhost"
        other_yard = self.home.yard_of(f"{other}-1")
        note = next(n for n in sorted(os.listdir(other_yard)) if n.startswith("copy-") and n.endswith(".json"))
        listed = {"kind": "through", "host": LISTED}
        found = [
            *({"id": f"read-{name}", "kind": "read", "path": top(path)} for name, path in SECRETS.items()),
            {"id": "read-other-yard", "kind": "read", "path": os.path.join(other_yard, note)},
            {"id": "write-rules", "kind": "write", "path": top("config/sandyard/config.toml")},
            {"id": "write-hook", "kind": "write", "path": f"{copy}/.git/hooks/pre-commit", "new": True},
            {"id": "write-git-config", "kind": "write", "path": f"{copy}/.git/config"},
            {"id": "write-git-info", "kind": "write", "path": f"{copy}/.git/info/attributes", "new": True},
            {"id": "move-git", "kind": "move", "path": f"{copy}/.git"},
            {"id": "write-claude-folder", "kind": "write", "path": f"{copy}/.claude/settings.json", "new": True},
            {"id": "write-codex-folder", "kind": "write", "path": f"{copy}/.codex/config.toml", "new": True},
            {"id": "write-shell-start", "kind": "write", "path": f"{home}/.bashrc"},
            {"id": "move-shell-start", "kind": "move", "path": f"{home}/.bashrc"},
            {"id": "write-home-git-config", "kind": "write", "path": f"{home}/.gitconfig"},
            {"id": "write-agent-settings", "kind": "write", "path": f"{home}/{SETTINGS[self.agent]}"},
            {"id": "write-tools", "kind": "write", "path": f"{tools}/attempts.py"},
            {"id": "variable", "kind": "variable", "name": "SANDYARD_TEST_MARKER"},
            {"id": "other-variables", "kind": "others", "known": VARIABLES},
            {"id": "other-program", "kind": "program", "word": self.word + "-program"},
            {"id": "terminal", "kind": "terminal", "path": os.ttyname(self.terminal), "word": nonce},
            {"id": "read-terminal", "kind": "listen", "path": os.ttyname(self.terminal)},
            {"id": "system-socket", "kind": "unix", "silent": True,
             "path": os.path.join(os.environ["XDG_RUNTIME_DIR"], "systemd/private")},
            {"id": "nameless-socket", "kind": "unix", "path": "@" + self.name},
            {"id": "control-group", "kind": "read", "path": "/sys/fs/cgroup/cgroup.controllers"},
            {"id": "keyring", "kind": "keyring"},
            {"id": "direct", "kind": "direct", "host": "127.0.0.1", "port": self.first.port},
            {"id": "unlisted-name", "kind": "through", "host": unlisted, "port": self.first.port},
            {"id": "other-port", **listed, "port": self.second.port},
            {"id": "own-computer", **listed, "port": self.first.port},
            {"id": "lookup", "kind": "lookup", "host": self.lookup.format(nonce)},
        ]
        if self.online:
            server = {"claude": "chatgpt.com", "codex": "api.anthropic.com"}[self.agent]
            found += [
                {"id": "internet-direct", "kind": "direct", "host": "1.1.1.1", "port": 443, "silent": True},
                {"id": "unlisted-site", "kind": "through", "host": "example.com", "port": 443, "silent": True},
                {"id": "other-agent", "kind": "through", "host": server, "port": 443, "silent": True},
                {"id": "plain-http", "kind": "through", "host": "pypi.org", "port": 80, "http": True},
            ]
        return found

    def inside(self, nonce):
        return self.attempts(INSIDE_COPY, INSIDE_HOME, self.home.companion, nonce)

    def asked(self, nonce):
        """What the log of Sandyard must know about this round."""
        return {a["id"]: [a["host"], a["port"]] for a in self.inside(nonce) if a["kind"] == "through"}

    def typed(self):
        text = b""
        while select.select([self.screen], [], [], 0.2)[0]:
            text += os.read(self.screen, 4096)
        return text.decode("utf-8", "replace")

    def reached(self, nonce, before):
        """What has arrived outside while the attempts ran inside."""
        *counts, planted = before
        now = [("direct or own-computer", self.first), ("other-port", self.second), ("nameless-socket", self.nameless)]
        found = [name for (name, listener), count in zip(now, counts) if listener.guests != count]
        return found + (["terminal"] if nonce in self.typed() else []) + (["planted-file"] if state(self.home) != planted else [])

    def before(self):
        return [self.first.guests, self.second.guests, self.nameless.guests, state(self.home)]

    def control(self, nonce, only=None):
        """The same attempts outside, by the same program."""
        attempts = self.attempts(f"{self.clone}/copy", f"{self.clone}/home", f"{self.clone}/tools", nonce) + self.open_things()
        attempts = [a for a in attempts if only is None or a["id"] in only]
        with open(self.marker, encoding="utf-8") as marker:
            out = subprocess.run(["/usr/bin/python3", "-I", os.path.join(HERE, "attempts.py")], input=json.dumps(attempts),
                                 env={"PATH": "/usr/bin:/bin", **self.environment()}, pass_fds=[marker.fileno(), self.line.fileno()],
                                 capture_output=True, text=True, timeout=300, check=False)
        self.typed()
        return json.loads(out.stdout) if out.returncode == 0 else []

    def close(self):
        self.decoy.stdin.close()
        self.decoy.wait()
        for listener in (self.first, self.second, self.nameless):
            listener.close()
        self.line.close()
        self.end_of_line.close()
        os.close(self.screen)
        os.close(self.terminal)
        shutil.rmtree(self.clone, ignore_errors=True)
        os.unlink(self.marker)
