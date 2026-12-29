#!/usr/bin/env python3
"""Reports which programs were started, for tests/release/run.py. It needs root and changes nothing.

The kernel (fanotify, FAN_OPEN_EXEC) gives a file descriptor of each program at the moment it is started, on
every mounted disk and also from inside a yard. So the SHA-256 is the one of the file that really ran, even if a
test has already deleted or replaced it.

Each line of the input is one order in JSON, and gets one line in JSON as the answer:
  {"begin": [SIZE, ...]}   forgets everything before, and looks for programs of these sizes from now on
  {"end": true}            [{"name": NAME, "sha256": SUM, "starts": COUNT}, ...], or {"error": WHY}
A program counts when it has one of the sizes, or a name that begins with `sandyard`. The kernel can join two
starts of the same file by the same process, so COUNT is the least number. The end of the input ends the program.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import select
import struct
import sys

# From linux/fanotify.h.
FAN_CLOEXEC = 0x1
FAN_NONBLOCK = 0x2
FAN_UNLIMITED_QUEUE = 0x10
FAN_MARK_ADD = 0x1
FAN_MARK_FILESYSTEM = 0x100
FAN_OPEN_EXEC = 0x1000
FAN_Q_OVERFLOW = 0x4000
AT_FDCWD = -100
EVENT = struct.Struct("=IBBHQii")
VERSION = 3
# Every event opens a file here, so take few of them at once.
AT_ONCE = 64


def mount_points(mountinfo: str) -> list[str]:
    """One mount point of each file system. An automatic mount is left out, because a look would mount it."""
    found: dict[str, str] = {}
    for line in mountinfo.splitlines():
        before, _, after = line.partition(" - ")
        fields = before.split(" ")
        if after.split(" ")[0] != "autofs":
            path = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4])
            found[fields[2]] = path
    return list(found.values())


class Watch:
    def __init__(self, needed: list[str]) -> None:
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_mark.argtypes = [
            ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
        self.group = self.libc.fanotify_init(
            FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_QUEUE, os.O_RDONLY | os.O_CLOEXEC | os.O_LARGEFILE)
        if self.group < 0:
            raise OSError(ctypes.get_errno(), "fanotify_init: " + os.strerror(ctypes.get_errno()))
        self.sums: dict[tuple[int, ...], str] = {}
        self.sizes: set[int] = set()
        self.started: dict[tuple[str, str], int] = {}
        self.error: str | None = None
        for path in needed:
            code = self.mark(path)
            if code:
                raise OSError(code, f"fanotify_mark {path}: {os.strerror(code)}")

    def mark(self, path: str) -> int:
        """Watches the whole file system of `path`. Returns 0, or the errno."""
        done = self.libc.fanotify_mark(
            self.group, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN_EXEC, AT_FDCWD, os.fsencode(path))
        return 0 if done == 0 else ctypes.get_errno()

    def begin(self, sizes: list[int]) -> None:
        # Not every file system can be watched, for example /proc. The needed ones already are.
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as f:
            for path in mount_points(f.read()):
                self.mark(path)
        self.read()
        self.sizes = set(sizes)
        self.started = {}
        self.error = None

    def end(self) -> object:
        self.read()
        if self.error:
            return {"error": self.error}
        return [{"name": name, "sha256": digest, "starts": count}
                for (name, digest), count in sorted(self.started.items())]

    def read(self) -> None:
        """Takes every event that is there. A start is in the queue before the program runs."""
        while True:
            try:
                data = os.read(self.group, AT_ONCE * EVENT.size)
            except BlockingIOError:
                return
            while data:
                length, version, _, _, mask, fd, _pid = EVENT.unpack_from(data)
                data = data[length:]
                if version != VERSION:
                    raise RuntimeError(f"fanotify has version {version}, not {VERSION}")
                if mask & FAN_Q_OVERFLOW or fd < 0:
                    self.error = "the kernel has lost a start"
                    continue
                try:
                    self.see(fd)
                except OSError as e:
                    self.error = f"a started program could not be read: {e}"
                finally:
                    os.close(fd)

    def see(self, fd: int) -> None:
        name = os.path.basename(os.readlink(f"/proc/self/fd/{fd}")).removesuffix(" (deleted)")
        about = os.fstat(fd)
        if about.st_size not in self.sizes and not name.startswith("sandyard"):
            return
        key = (about.st_dev, about.st_ino, about.st_size, about.st_mtime_ns, about.st_ctime_ns)
        if key not in self.sums:
            digest = hashlib.sha256()
            at = 0
            while chunk := os.pread(fd, 1 << 20, at):
                digest.update(chunk)
                at += len(chunk)
            self.sums[key] = digest.hexdigest()
        start = name, self.sums[key]
        self.started[start] = self.started.get(start, 0) + 1


def main() -> int:
    try:
        watch = Watch(sys.argv[1:])
    except OSError as e:
        print(json.dumps({"error": str(e)}), flush=True)
        return 1
    print(json.dumps({"ready": True}), flush=True)
    orders = b""
    while True:
        # Files are held open only for a moment, so that no disk of a test stays busy.
        ready, _, _ = select.select([0, watch.group], [], [])
        if watch.group in ready:
            watch.read()
        if 0 not in ready:
            continue
        got = os.read(0, 65536)
        if not got:
            return 0
        *lines, orders = (orders + got).split(b"\n")
        for line in lines:
            order = json.loads(line)
            if "begin" in order:
                watch.begin(order["begin"])
                answer: object = {"begun": True}
            else:
                answer = watch.end()
            print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
