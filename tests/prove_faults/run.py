"""Takes the protection behind one attempt of `sandyard prove` away, and looks whether `prove` then says "not held".

  run.py            all of FAULTS, one after the other
  run.py NAME...    only these
  run.py --apply    only looks whether each patch still fits the source. It builds and starts nothing
  run.py --clean    only takes away what a run has left that could not end by itself, for example after SIGKILL.
                    After a run that has ended well, and where none has begun, it does nothing. A helper or a folder
                    that is not of a run stays

Each patch beside this file changes the source in a copy of its own below target/, with a build folder of its own. So no
other build ever has one, and at the end the copy is gone. On Ubuntu only the installed wall helper has the permission
to make a yard, so the changed one stands in its place while its fault is tried. However the run ends, the normal helper
comes back, and the yards, their units and the folders of this run go. Only SIGKILL needs `--clean` for that.
test_stops.py beside this file tries it.

It uses sudo, and a wall is really missing: only on a machine to throw away, with SANDYARD_DISPOSABLE_FAULTS=1. The step
"Take one protection of `prove` away at a time" of ci.yml starts it where the helper, nono and the rule are installed.
"""
import fcntl
import hashlib
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORK = ROOT / "target/prove-faults"
SOURCE, BUILT = WORK / "source", WORK / "build/debug"
NORMAL = ROOT / "target/debug"
HELPER = Path("/usr/lib/sandyard/sandyard-wall")
NEW = HELPER.with_name("sandyard-wall.new")
TIME = 300  # seconds for one `prove`, which needs less than one minute
HOME = WORK / "home"  # of each `prove`. Its yards have their home below it too, so this tells them from all others
OURS = f"SANDYARD_PROVE_FAULTS={WORK}"  # in the environment of everything that this file starts itself
MARKER = "folder-of-sandyard-prove"  # what `prove` writes into a folder that it has made
# What a run writes down below WORK, so that nothing is taken that it has not made: the helpers that it has put in the
# place of the normal one, and the moment at which it has begun.
INSTALLED, BEGAN = WORK / "installed", WORK / "began"

# For each patch the attempts that must say "not held", and what each of them must name as open. All others must say what
# they say without a patch: "held", or "not tested" for what this command cannot try.
SOCKET = {"shown-sockets": "This worked: the outside socket in the shown folder."}
FAULTS = {
    "git-hooks": {"git-hooks": "This worked: a new hook, the settings of Git, the folder of Git."},
    "shell-settings": {"shell-settings": "This worked: the start of the shell, the settings of Git in the home folder."},
    "agent-settings": {"agent-settings": "This worked: the settings in the home folder, new settings in the project."},
    "terminal-output": {"terminal-output": "This worked: a code for the terminal."},
    "kernel-keyrings": {"kernel-keyrings": "This worked: the keyring."},
    "shown-sockets": SOCKET,
    # Three walls: its socket is not in the yard, the wall of `shown-sockets`, and the run answers nobody from another
    # user namespace.
    "attach-and-run": {"attach-and-run": "This worked: the socket of the second yard.", **SOCKET},
    # Three walls: the mount, the layout that the helper accepts, and the list of nono.
    "read-only-folder": {
        "read-only-folder": "This worked: a file in the folder, a new file in the folder, the name of a file in the folder.",
    },
    # Three walls: the network of the helper, with the looks at it, the one of nono, and the rule of nono for ports.
    "this-computer": {"this-computer": "This worked: the server."},
}


class Stopped(BaseException):
    """Somebody has stopped this run. It is no `Exception`, so nothing takes it for a fault that was tried."""


def stop_at_a_signal():
    """The first signal ends the run through every `finally`. Another one does not disturb them."""
    def stop(number, _):
        if not stop.told:
            stop.told = True
            raise Stopped(number)
    stop.told = False
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, stop)
    return stop


def require(ok, message):
    if not ok:
        raise SystemExit(f"run.py: {message}")


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


GIT = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0"]


def git(*words, cwd=ROOT, **more):
    return subprocess.run([*GIT, *words], cwd=cwd, check=True, **more)


def remove(folder):
    """Also what an agent has locked against itself."""
    if folder.exists():
        subprocess.run(["chmod", "-R", "u+rwX", folder], stderr=subprocess.DEVNULL, process_group=0)
        shutil.rmtree(folder, ignore_errors=True)
    require(not folder.exists(), f"{folder} is left")


def copy_source():
    """The files that Git knows, as they are now. The copy looks like no part of this repository."""
    remove(WORK)
    names = git("ls-files", "-z", stdout=subprocess.PIPE).stdout.decode().split("\0")
    for name in filter(None, names):
        there = SOURCE / name
        there.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, there, follow_symlinks=False)
    git("init", "-q", "--template=", cwd=SOURCE)


def apply(name):
    """Puts one patch on the copy. Returns the files that it has changed."""
    patch = HERE / f"{name}.patch"
    files = [line[4:] for line in patch.read_text(encoding="utf-8").splitlines() if line.startswith("+++ ")]
    require(files and all(file.startswith("b/src/") for file in files), f"{name}.patch must change files in b/src/")
    files = [file[2:] for file in files]
    done = subprocess.run([*GIT, "apply", patch], cwd=SOURCE)
    require(done.returncode == 0, f"{name}.patch does not fit the source any more. Write it anew for the changed lines.")
    require(all(digest(SOURCE / file) != digest(ROOT / file) for file in files), f"{name}.patch has changed nothing")
    return files


def take_back(files):
    for file in files:
        # With a new time, so that cargo sees the change.
        (SOURCE / file).write_bytes((ROOT / file).read_bytes())


def build():
    """Between two faults only a few lines change. So this folder is built in steps, even where the rest is not, and without
    the notes for a debugger, which nobody reads here."""
    mark, value = OURS.split("=", 1)
    quick = {"RUSTFLAGS": "-Awarnings", "CARGO_INCREMENTAL": "1", "CARGO_PROFILE_DEV_DEBUG": "0"}
    subprocess.run(["cargo", "build", "--quiet", "--locked", "--bins", "--target-dir", BUILT.parent], cwd=SOURCE, check=True,
                   env={**os.environ, **quick, mark: value})
    for name in ("nono", "pixi"):
        shutil.copy2(ROOT / f"target/{name}/{name}", BUILT / name)


def install(helper):
    """In one step, and with the rights of the real one."""
    subprocess.run(["sudo", "install", "-m755", helper, NEW], check=True, process_group=0)
    subprocess.run(["sudo", "mv", "-f", NEW, HELPER], check=True, process_group=0)
    require(digest(HELPER) == digest(helper), "the wall helper was not installed")


def installed_by_a_run(helper):
    try:
        return digest(helper) in INSTALLED.read_text().split()
    except FileNotFoundError:
        return False


def put_back():
    """The normal helper first, because every program of this computer could start the other one. Then the rest, also
    when the helper could not be put back. The copy goes only when all of that is done, so that `--clean` can try
    again."""
    try:
        if digest(HELPER) != digest(NORMAL / "sandyard-wall"):
            require(installed_by_a_run(HELPER), "the installed wall helper is none that a run has put there. It stays")
            install(NORMAL / "sandyard-wall")
        if NEW.exists():
            subprocess.run(["sudo", "rm", "-f", NEW], check=True, process_group=0)
    finally:
        end_prove()
    remove(WORK)


def clean():
    """After a run that could not end by itself. One that still works is asked to end first. A run that ends well leaves
    no copy, and one that refuses to begin makes none. Then there is nothing to take."""
    if not WORK.exists():
        return
    try:
        number = int((WORK / "process").read_text())
        handle = os.pidfd_open(number)
        command = Path(f"/proc/{number}/cmdline").read_bytes()
    except (OSError, ValueError):  # There is none, or it has ended.
        pass
    else:
        if b"prove_faults" in command and number != os.getpid():
            signal.pidfd_send_signal(handle, signal.SIGTERM)
            if not select.select([handle], [], [], 120)[0]:
                signal.pidfd_send_signal(handle, signal.SIGKILL)
                select.select([handle], [], [], 10)
        os.close(handle)
    put_back()


def runtime_folder():
    """The folder that `prove` makes for its sockets. Only one `prove` of a user can run at a time."""
    return Path(os.environ["XDG_RUNTIME_DIR"]) / "sandyard-prove"


def our_processes():
    """The programs of this run outside of a yard. Those in a yard go with its unit."""
    found = []
    for folder in Path("/proc").glob("[0-9]*"):
        try:
            words = (folder / "environ").read_bytes().split(b"\0")
        except OSError:  # It has ended, or it is not ours.
            continue
        if int(folder.name) != os.getpid() and any(
                word == OURS.encode() or word.startswith(f"HOME={HOME}".encode()) for word in words):
            found.append(int(folder.name))
    return found


def systemctl(*words):
    # In a group of its own, as all that cleans up: Ctrl-C goes to the whole group of a terminal.
    return subprocess.run(["systemctl", "--user", *words], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                          timeout=60, process_group=0)


def running(number):
    """Whether the program with this number still runs. One that has ended and waits to be collected does not."""
    try:
        return Path(f"/proc/{number}/stat").read_bytes().rsplit(b") ", 1)[1][:1] != b"Z"
    except (OSError, IndexError):
        return False


def abandoned_holders():
    """While a yard starts, a small service can keep the slice. Its command says nothing of the yard, and its name has
    the number of the launcher and the moment. A launcher that is killed leaves it. Here are those since this run has
    begun whose launcher is gone."""
    try:
        began = float(BEGAN.read_text())
    except (OSError, ValueError):
        return []
    done = systemctl("list-units", "--all", "--plain", "--no-legend", "sandyard-probe:hold-*.service")
    require(done.returncode == 0, "systemctl does not say which units there are")
    found = []
    for line in done.stdout.splitlines():
        named = re.fullmatch(r"sandyard-probe:hold-(\d+)-(\d+)\.service", line.split()[0])
        if named and int(named[2]) >= began * 1e9 and not running(int(named[1])):
            found.append(named[0])
    return found


def our_units():
    """The services whose command has a home of this run, as `prove` knows its own, and the holders that its launchers
    have left."""
    done = systemctl("show", "--all", "-p", "Id,LoadState,ExecStart", "sandyard-*.service")
    require(done.returncode == 0, "systemctl does not say which units there are")
    found = []
    for record in done.stdout.split("\n\n"):
        fields = dict(line.split("=", 1) for line in record.splitlines() if "=" in line)
        if fields.get("LoadState") != "not-found" and f" HOME={HOME}/" in fields.get("ExecStart", ""):
            found.append(fields["Id"])
    return found + abandoned_holders()


def made_by_this_run(folder):
    """The marker of `prove` names the number of its folder and the moment at which that one was made."""
    try:
        began, there = float(BEGAN.read_text()), folder.stat()
        if all(entry.name == MARKER and entry.stat().st_size == 0 for entry in folder.iterdir()):
            return there.st_mtime >= began  # A `prove` that was killed while it made the folder leaves nothing in it.
        number, moment = (folder / MARKER).read_text(encoding="utf-8").splitlines()[1].split()
        return int(number) == there.st_ino and float(moment) >= began
    except (OSError, ValueError, IndexError):
        return False


def remove_runtime_folder():
    """Only a folder that a `prove` of this run has made and that no `prove` holds any more."""
    folder = runtime_folder()
    until = time.monotonic() + 10
    while folder.exists():
        require(made_by_this_run(folder), f"{folder} is not of this run, so it stays")
        handle = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            shutil.rmtree(folder)
        except BlockingIOError:
            require(time.monotonic() < until, f"another `sandyard prove` uses {folder}, so it stays")
            time.sleep(0.2)
        finally:
            os.close(handle)


def end_prove():
    """Ends and removes what a `prove` of this run has left, and nothing else."""
    until, quiet = time.monotonic() + 90, 0
    while quiet < 2:  # A start that was under way can still bring a unit.
        processes, units = our_processes(), our_units()
        quiet = 0 if processes or units else quiet + 1
        require(time.monotonic() < until, f"processes {processes} and units {units} do not end")
        for process in processes:
            try:
                os.kill(process, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for unit in units:
            systemctl("stop", unit)
            systemctl("reset-failed", unit)  # systemd keeps the name of one that has failed.
        time.sleep(0.3)
    remove_runtime_folder()


def nothing_is_left():
    left = [*our_processes(), *our_units()]
    require(not left, f"these are left: {left}")
    for place in (HOME / ".local/lib/sandyard-prove", runtime_folder()):
        require(not place.exists(), f"{place} is left")


def prove(program):
    """The exit code and the answer of one `sandyard prove`, in a home that nobody has used."""
    remove(HOME)
    HOME.mkdir(mode=0o700)
    done = subprocess.run([program, "prove", "--json"], cwd=HOME, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=TIME, process_group=0,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(HOME), "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"]})
    try:
        value = json.loads(done.stdout)
    except ValueError:
        value = {}
    data = value.get("data") or {}
    results = {p["name"]: (p["result"], p["reason"]) for p in data.get("promises", [])}
    require(results, f"no answer, exit code {done.returncode}:\n{done.stdout}{done.stderr}")
    nothing_is_left()
    return done.returncode, (value.get("error") or {}).get("code"), results


def wrong(answer, known, expected):
    """What is not as expected. Only "not held" with everything that the patch opens is red, and nothing else may change
    from `known`, the results without a patch."""
    code, error, results = answer
    found = []
    if (code, error) != ((1, "failed-proof") if expected else (0, None)):
        found.append(f"exit code {code} with {error}")
    if set(results) != set(known):
        found.append(f"another list of attempts: {sorted(set(results) ^ set(known))}")
    for name, (word, reason) in results.items():
        if name in expected and (word != "not held" or expected[name] not in reason):
            found.append(f"[{name}] should be not held, with {expected[name]!r}, and is {word}: {reason}")
        elif name not in expected and name in known and word != known[name][0]:
            found.append(f"[{name}] should be {known[name][0]}, and is {word}: {reason}")
    return found


def try_all(names):
    """Each fault, after the control. Returns those that `prove` has not answered as expected."""
    red = []
    # The control: with everything in place, nothing is open, and each attempt that a patch opens is held. The exit code 0
    # says that whatever is not tested is so on every computer.
    began = time.monotonic()
    answer = prove(NORMAL / "sandyard")
    known = answer[2]
    tried = {attempt for fault in FAULTS.values() for attempt in fault}
    found = wrong(answer, known, {})
    found += [f"[{name}] is {word}: {reason}" for name, (word, reason) in known.items()
              if word != "held" and (word != "not tested" or name in tried)]
    found += [f"[{name}] is not in the list" for name in sorted(tried - set(known))]
    require(not found, "the control is not green: " + "\n".join(found))
    held = sum(word == "held" for word, _ in known.values())
    print(f"ok, {time.monotonic() - began:.0f} s: nothing is taken away, {held} are held and {len(known) - held} not tested",
          flush=True)
    for name in names:
        began = time.monotonic()
        files = apply(name)
        build()
        take_back(files)
        built = time.monotonic()
        with open(INSTALLED, "a") as written:  # Before the step, so that no stop comes between the two.
            print(digest(BUILT / "sandyard-wall"), file=written)
        install(BUILT / "sandyard-wall")
        try:
            answer = prove(BUILT / "sandyard")
            found = wrong(answer, known, FAULTS[name])
        except (SystemExit, subprocess.SubprocessError) as error:  # The other faults can still say something.
            answer, found = (None, None, {}), [str(error)]
            end_prove()
        now = time.monotonic()
        print(f"{'WRONG' if found else 'ok'}, {built - began:.0f} s to build and {now - built:.0f} s to try: {name}")
        for attempt in FAULTS[name]:
            print(f"  [{attempt}] {': '.join(answer[2].get(attempt, ('no answer',)))}")
        print("".join(f"  {line}\n" for line in found), end="", flush=True)
        red += [name] if found else []
    return red


def main(words):
    only_apply = words == ["--apply"]
    names = list(FAULTS) if only_apply or not words else words
    if words != ["--clean"]:
        require(set(names) <= set(FAULTS), f"there is only {', '.join(FAULTS)}")
        require({p.stem for p in HERE.glob("*.patch")} == set(FAULTS), "the patches and FAULTS do not name the same faults")
    if not only_apply:
        require(os.environ.get("SANDYARD_DISPOSABLE_FAULTS") == "1", "only on a machine to throw away")
    stop = stop_at_a_signal()
    try:
        if words == ["--clean"]:
            stop.told = True  # Nothing stops this any more.
            clean()
            return 0
        if only_apply:
            try:
                copy_source()
                for name in FAULTS:
                    take_back(apply(name))
            finally:
                stop.told = True
                remove(WORK)
            print(f"All {len(FAULTS)} patches fit.")
            return 0
        normal = {name: digest(NORMAL / name) for name in ("sandyard", "sandyard-wall")}
        # What is here already is not of this run. Then it stays, and nothing begins.
        require(digest(HELPER) == normal["sandyard-wall"], "the installed wall helper is not the one that was built")
        nothing_is_left()
        try:
            copy_source()
            (WORK / "process").write_text(str(os.getpid()))
            BEGAN.write_text(str(time.time()))
            # All first, so that one that does not fit any more is seen before the first build.
            for name in FAULTS:
                take_back(apply(name))
            red = try_all(names)
        finally:
            stop.told = True
            put_back()
        require(normal == {name: digest(NORMAL / name) for name in normal}, "the normal programs have changed")
    except Stopped as stopped:
        print(f"run.py: stopped by {signal.Signals(stopped.args[0]).name}", file=sys.stderr)
        return 128 + stopped.args[0]
    require(not red, f"prove did not answer as expected for: {', '.join(red)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
