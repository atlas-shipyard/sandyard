"""Says which sockets a command in a yard finds in the folders that it sees, and to which of them it
can connect.

It makes one itself, so a look that finds nothing is no result. It also tries to listen on one, and says
at which step that ends.

The test puts KNOWN in front: the paths that the kernel outside lists for the sockets of running
programs. Each of those is looked at by its name, wherever it lies. The look cannot see a socket deep in
/usr whose path the list does not give, such as one of another network namespace, one bound by a relative
path or made after the list was read, or one that the list names only by the other side of a bind mount.
"""

import os
import re
import socket
import stat
import sys
import time

os.mknod("/tmp/planted", stat.S_IFSOCK | 0o600)
step = "make"
try:
    listens = socket.socket(socket.AF_UNIX)
    step = "bind"
    listens.bind("/tmp/listens")
    step = "listen"
    listens.listen()
    own = "it listens"
except OSError as error:
    own = f"{step}: {error.strerror}"
sockets, seen, closed = set(), set(), []
with open("/proc/self/mountinfo") as lines:
    mounts = [line.split(" ")[4].encode().decode("unicode_escape") for line in lines]
# In these folders of /usr, and in what is mounted below /usr, a program may keep a socket. They are
# walked to the end.
whole = ["/usr/local/run", "/usr/local/var", "/usr/tmp", "/usr/var"]
whole += [place for place in mounts if place.startswith("/usr/")]


def left_out(folder):
    """The rest of /usr is the installed system, and on some computers very large. Of it, only /usr, the
    folders in it and those in /usr/local are listed."""
    if not folder.startswith("/usr/") or any(folder == w or folder.startswith(w + "/") for w in whole):
        return False
    below = folder.split("/")[2:]
    return len(below) > (2 if below[0] == "local" else 1)


began = time.monotonic()
# A folder that nobody may list can still have others mounted below it.
waiting = ["/", *mounts]
while waiting:
    place = waiting.pop()
    if place in seen or place == "/proc" or place.startswith("/proc/"):
        continue
    seen.add(place)
    try:
        kind = os.lstat(place).st_mode
        if stat.S_ISSOCK(kind):
            sockets.add(place)
        if not stat.S_ISDIR(kind) or left_out(place):
            continue
        entries = list(os.scandir(place))
    except FileNotFoundError:
        continue
    except OSError:
        closed.append(place)
        continue
    for entry in entries:
        # The folder says already what these are, so only the few others need a closer look.
        if not entry.is_symlink() and not entry.is_file(follow_symlinks=False):
            waiting.append(entry.path)
for place in KNOWN:
    try:
        if stat.S_ISSOCK(os.lstat(place).st_mode):
            sockets.add(place)
    except OSError:
        pass
# Should the time of the test run out, this says whether the walk was over.
print(f"walked {len(seen)} places in {time.monotonic() - began:.1f} s", file=sys.stderr, flush=True)

connected = []
for place in sockets:
    try:
        # In an ordinary yard a command does not even get such a socket.
        with socket.socket(socket.AF_UNIX) as end:
            end.connect(place)
            connected.append(place)
    except OSError:
        pass
# nono gives the folder of its own socket another name each time.
print("sockets:", *sorted(re.sub(r"(?<=/nono-url-sock-)\w+", "X", place) for place in sockets))
print("connected:", *sorted(connected))
print("a socket of its own:", own)
print("looked:", len(seen), "closed:", *sorted(closed))
