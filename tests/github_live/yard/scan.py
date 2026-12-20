# Runs inside a yard after work.sh: searches its files, environment, memory and traffic for the
# forms of GitHub's tokens. LIVE_MARKER, made up and of the same form, must be found in each.
# Nothing but the marker is ever printed: another match is shown by its place and length only.
import os, re, subprocess, sys, time

marker = os.environ["LIVE_MARKER"].encode()
form = re.compile(rb"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_.-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")
home = os.environ["HOME"]
found = {"files": 0, "environment": 0, "memory": 0, "traffic": 0}
other, read = [], dict(found)

def check(kind, place, data):
    read[kind] += len(data)
    for match in form.finditer(data):
        if match.group().startswith(marker):
            found[kind] += 1
        else:
            other.append((kind, place, len(match.group())))

# A child of this scan: its memory may be read also where ptrace is limited to descendants. It
# asks the Git route itself, and keeps the answers and the planted marker in its memory.
HOLDER = """
import os, sys, time, urllib.request
kept = [bytearray(sys.stdin.buffer.readline())]
for service in ("git-receive-pack", "git-upload-pack"):
    url = os.environ["ROUTE"] + "/info/refs?service=" + service
    for attempt in (1, 2, 3):
        try:
            kept.append(urllib.request.urlopen(url, timeout=20).read())
            break
        except OSError as error:
            print(f"holder: {service}, attempt {attempt}: {error}", flush=True)
print("holder: asked the route", len(kept) - 1, "times", flush=True)
time.sleep(300)
"""
holder = subprocess.Popen([sys.executable, "-I", "-c", HOLDER],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
holder.stdin.write(marker + b"\n")
holder.stdin.flush()
for line in iter(holder.stdout.readline, b""):
    print(line.decode().strip())
    if line.startswith(b"holder: asked"):
        break

# The folders of a yard that hold anything of its own. `/` itself cannot be listed.
for root in (home, "/work", "/tmp", "/run", "/etc", "/var"):
    for top, folders, files in os.walk(root):
        for name in files:
            path = os.path.join(top, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            kind = "traffic" if path.startswith(home + "/traffic") else "files"
            try:
                with open(path, "rb") as file:
                    check(kind, path, file.read(64 * 1024 * 1024))
            except OSError:
                pass

check("environment", "of this command", "\n".join(f"{k}={v}" for k, v in os.environ.items()).encode())
processes = closed = 0
for pid in filter(str.isdigit, os.listdir("/proc")):
    if int(pid) == os.getpid():
        continue
    try:
        for part in ("environ", "cmdline"):
            with open(f"/proc/{pid}/{part}", "rb") as file:
                check("environment", f"{pid}/{part}", file.read())
        with open(f"/proc/{pid}/mem", "rb", 0) as mem, open(f"/proc/{pid}/maps") as maps:
            processes += 1
            for line in maps:
                span, rights = line.split()[:2]
                start, end = (int(x, 16) for x in span.split("-"))
                if "r" not in rights or end - start > 256 * 1024 * 1024:
                    continue
                try:
                    mem.seek(start)
                    check("memory", f"{pid}/mem", mem.read(end - start))
                except (OSError, ValueError, OverflowError):
                    pass
    except OSError:
        closed += 1
holder.kill()
holder.wait()

print(f"memory read of {processes} processes; closed to this scan: {closed}")
for kind in found:
    print(f"{kind}: {read[kind]} bytes searched, marker found {found[kind]} times")
for kind, place, length in other:
    print(f"ANOTHER MATCH in {kind}: {place}, {length} characters")
ok = all(found.values()) and not other
print("SCAN OK" if ok else "SCAN FAILED")
sys.exit(0 if ok else 1)
