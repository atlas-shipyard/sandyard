"""Run one test launch under its own Linux child subreaper."""
import ctypes
import fcntl
import socket
import struct
import os
from pathlib import Path
import resource
import selectors
import signal
import subprocess
import sys
import time


def limits():
    for kind, value in [(resource.RLIMIT_AS, memory), (resource.RLIMIT_CORE, 0)]:
        resource.setrlimit(kind, (value, value))


def drain(deadline):
    # Once the launcher exits, every remaining subtree has a direct child
    # here, even after setsid, double fork or an environment reset.
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True
        if pid:
            continue
        if interrupted or time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def cleanup():
    children = Path("/proc/thread-self/children")
    while not drain(0):
        # Single-threaded, no SIGCHLD handler. A child that exits between
        # enumeration and kill remains a zombie and cannot reuse its PID.
        for pid in children.read_text().split():
            os.kill(int(pid), signal.SIGKILL)
        time.sleep(0.01)


def receive_files(control, numbers):
    if not numbers:
        return
    _, files, flags, _ = socket.recv_fds(control, 1, len(numbers))
    if flags & socket.MSG_CTRUNC or len(files) != len(numbers):
        sys.exit("incomplete descriptor handoff")
    # Preserve original numbers even when recvmsg assigned overlapping slots.
    copies = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, max(numbers)+1)
              for fd in files]
    for fd in files:
        os.close(fd)
    for src, dst in zip(copies, numbers):
        os.dup2(src, dst, inheritable=False)
        os.close(src)


def signal_part(pid, sig):
    # Pin identity before checking ancestry. Never signal an unrelated PID.
    fd = os.pidfd_open(pid)
    try:
        cursor = pid
        while cursor > 1 and cursor != os.getpid():
            stat = Path(f"/proc/{cursor}/stat").read_bytes()
            cursor = int(stat.rsplit(b") ", 1)[1].split()[1])
        if cursor != os.getpid() or pid == cursor:
            sys.exit("not a test descendant")
        signal.pidfd_send_signal(fd, sig)
    finally:
        os.close(fd)


def supervise(child, control):
    deadline = time.monotonic() + timeout
    out, err = bytearray(), bytearray()
    streams = {child.stdout: out, child.stderr: err}
    with selectors.DefaultSelector() as poll:
        for stream in (*streams, control):
            poll.register(stream, selectors.EVENT_READ)
        while child.poll() is None:
            if interrupted:
                sys.exit("watcher interrupted")
            if time.monotonic() >= deadline:
                sys.exit(121)
            for key, _ in poll.select(0.01):
                if key.fileobj is control:
                    request = control.recv(5, socket.MSG_WAITALL)
                    if not request:
                        sys.exit("test disconnected")
                    sig, pid = struct.unpack("!BI", request)
                    if child.poll() is not None:
                        sys.exit("launcher already exited")
                    signal_part(pid or child.pid, sig)
                    control.sendall(b"+")
                    continue
                data = os.read(key.fd, 8192)
                if not data:
                    poll.unregister(key.fileobj)
                buf = streams[key.fileobj]
                buf.extend(data)
                if len(buf) > 65536:
                    sys.exit("excessive output")
    control.shutdown(socket.SHUT_WR)  # refuse signals while draining
    # Collect bytes queued at exit, then reject any delayed writer.
    for stream, buf in streams.items():
        os.set_blocking(stream.fileno(), False)
        buf.extend(stream.read(65537) or b"")
        if len(buf) > 65536:
            sys.exit("excessive output")
    if not drain(time.monotonic() + grace):
        sys.exit(122)
    if any(stream.read(1) != b"" for stream in streams):
        sys.exit("late output or inherited pipe")
    if interrupted:
        sys.exit("watcher interrupted")
    sys.stdout.buffer.write(struct.pack("!iI", child.returncode, len(out)) + out + err)


def interrupt(*_):
    global interrupted
    interrupted = True


memory = int(sys.argv[1])
timeout, grace = map(float, sys.argv[2:4])
numbers = [int(n) for n in sys.argv[4].split(",") if n]
control = socket.socket(fileno=0)
interrupted = False
for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
    signal.signal(sig, interrupt)
# SAFETY: Linux PR_SET_CHILD_SUBREAPER takes a boolean and no pointers.
if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:
    sys.exit("cannot become child subreaper")
receive_files(control, numbers)
try:
    try:
        child = subprocess.Popen(sys.argv[5:], preexec_fn=limits, pass_fds=numbers, start_new_session=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE)
    except FileNotFoundError:
        sys.exit(120)
    for fd in numbers:
        os.close(fd)
    control.sendall(struct.pack("!I", child.pid))
    supervise(child, control)
finally:
    cleanup()
