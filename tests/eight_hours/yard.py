"""One running yard with a companion inside, seen from outside."""
import json
import os
import re
import signal
import subprocess
import time

READY = re.compile(r"yard ([\w.-]+), run ([\w.-]+)\.\n")
LONGEST = 4 << 20


class Yard:
    """Starts `sandyard run`, sends orders to its input and reads the answers from its output.

    The input is a pipe that only this program holds. When it ends, also by `kill -KILL`, the
    companion sees the end of its input and leaves, and then the yard ends like after any command.
    """

    def __init__(self, home, words, folder, notes, env=None, files=()):
        self.home, self.rest, self.name, self.run, self.notes = home, b"", None, None, notes
        with open(notes, "wb") as errors:
            self.child = subprocess.Popen([home.sandyard, "run", *words], cwd=folder, env=home.env(**(env or {})),
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                          pass_fds=files, start_new_session=True)
        self.out = self.child.stdout
        os.set_blocking(self.out.fileno(), False)

    def said(self):
        with open(self.notes, encoding="utf-8", errors="replace") as file:
            return file.read()

    def find_names(self):
        found = READY.search(self.said())
        if found:
            self.name, self.run = found.groups()

    def send(self, **order):
        try:
            self.child.stdin.write(json.dumps(order).encode() + b"\n")
            self.child.stdin.flush()
        except (BrokenPipeError, ValueError):
            pass  # It has ended. `answers` says so.

    def answers(self):
        """The new answers, and whether more can come. A line that nobody understands is an answer too."""
        data = self.out.read(LONGEST)
        if data is None:
            return [], True
        *lines, self.rest = (self.rest + data).split(b"\n")
        found = []
        for line in lines:
            try:
                answer = json.loads(line)
                assert isinstance(answer, dict) and isinstance(answer.get("is"), str)
            except (ValueError, AssertionError, RecursionError):
                answer = {"is": "nonsense", "line": line[:200].decode("utf-8", "replace")}
            found.append(answer)
        if len(self.rest) > LONGEST:
            self.rest = b""
            found.append({"is": "nonsense", "line": "too long"})
        return found, bool(data)

    def wait_for(self, what, seconds):
        """Only for a start and for the third yard, where nothing else goes on."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            answers, more = self.answers()
            for answer in answers:
                if answer["is"] == what:
                    return answer
            if not more:
                break
            time.sleep(0.02)
        raise RuntimeError(f"the yard did not say {what!r}: {self.said()[-600:]}")

    def leave(self):
        """Asks the companion to end. If it does not, the yard is stopped as its owner would do it."""
        self.send(do="end")
        try:
            self.child.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.child.wait(20)
        except subprocess.TimeoutExpired:
            self.find_names()
            if self.run:
                self.home.run("stop", "--run", self.run)
            else:
                self.child.send_signal(signal.SIGTERM)
            try:
                self.child.wait(40)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()
        self.out.close()
