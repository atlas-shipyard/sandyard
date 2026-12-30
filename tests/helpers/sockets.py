"""Says which sockets a command in a yard finds in the folders that it sees, and to which of them it
can connect.

It makes one itself, so a look that finds nothing is no result. It also tries to listen on one, and says
at which step that ends.
"""

import os
import re
import socket
import stat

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
        if not stat.S_ISDIR(kind):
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
