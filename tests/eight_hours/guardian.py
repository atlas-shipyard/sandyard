#!/usr/bin/python3 -I
"""Cleans up if the test program dies in the middle, also after `kill -KILL`.

It only waits at a pipe that the test program holds. The yards normally end by themselves then,
because their input ends in the same way. This is the second way, for a companion that hangs. It
looks for every yard of this home itself, because one can have started just before the end.
"""
import os
import signal
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from home import Home  # noqa: E402


def main():
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, signal.SIG_IGN)
    home, files, waits = Home(sys.argv[1], sys.argv[2]), [], (5, 5, 10)
    for line in sys.stdin:
        word, _, rest = line.rstrip("\n").partition(" ")
        if word == "bye":  # An ordinary end. It only looks whether everything has really ended.
            waits = (0,)
            break
        files.append(rest)
    failed = None
    for wait in waits:
        time.sleep(wait)
        try:
            home.end_yards()
            failed = None
        except subprocess.CalledProcessError as error:  # The next round asks again. The files go in any case.
            failed = error
    for path in files:
        try:
            os.unlink(path)
        except OSError:
            pass
    if failed:
        raise failed


if __name__ == "__main__":
    main()
