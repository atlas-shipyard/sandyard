"""Runs the job of .github/workflows/ci.yml in parts, side by side on GitHub (.github/workflows/parts.yml).

  parts.py list          the steps and test files of each part
  parts.py run PART      runs one part here. It uses sudo and changes the computer: only on a throwaway machine
  parts.py identity      prints the commit and the system of this run, in the form packaging/gate_ci.py reads
  parts.py inherit       says on GitHub whether a merge has the files of a commit that has passed all parts

ci.yml stays the only list of steps. A step belongs to the part of the last SECTIONS line at or before it, so a new
step needs no change here. Only the preparation runs in more than one part, and it has no tests. The one long step of
yard tests is divided by test file, and a file that no line of FILES names runs in the part REST.
"""
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github/workflows/ci.yml"
sys.path.append(str(ROOT / "packaging"))
import evidence  # noqa: E402

# The test files of the step YARDS in each part, so that every part takes about as long.
YARDS = "All tests of the supervisor"
FILES = {
    "prove": "prove prove_ten own_folders sockets test_closed test_record",
    "memory": "memory_reasons shortage offline_queue reserve budget live_sync model_route unattended complete run_preview",
    "tasks": "task orca orca_script siblings waiting compare",
}
REST = "yards"
TAIL = "tasks"  # the tests behind the test files: tests/update.rs, and the single tests with the real agents
PARTS = ("checks", "walls", *FILES, REST)
YARD_PARTS = (*FILES, REST)
# A push to main takes this system, so only a run on it can stand for one.
SYSTEM = "ubuntu-24.04"

# Where a section begins, by the first words of its first step, and who runs it.
SECTIONS = [
    ("Checkout repository", PARTS),
    ("Check formatting", ("checks",)),
    ("Install the packages", PARTS),
    ("Check that every release requirement", ("checks",)),
    ("Allow user namespaces for Bubblewrap alone", ("walls",)),
    ("Install the helper, nono, the empty root folder and the rule", ("walls", *YARD_PARTS)),
    ("The start without Bubblewrap", ("walls",)),
    ("A network outside for the supervisor", YARD_PARTS),
    ("A run after the last logout", ("prove",)),
    ("Nothing is left of the supervisor", YARD_PARTS),
    ("Install tools and libraries with pixi", ("walls",)),
    ("Take the rule and the installation away", ("walls", *YARD_PARTS)),
    ("Install the test-only wall helper", ("walls",)),
    ("Check dependencies with cargo-deny", ("checks",)),
    ("Keep only the dependencies for the cache", PARTS),
]
# This step also puts pixi beside the program, and the yards need it there.
SETUP = "Ubuntu setup and removal"
PIXI = "install -m755 target/pixi/pixi target/debug/pixi"

# After a red step the part goes on when the step only looked at something: a step with tests, or one of these. The
# part stays red, and its log says more. After any other red step nothing more of the part runs.
LOOKS = ("Check formatting", "Run clippy", "Check that every release requirement names existing tests",
         "Build the archive as on a fresh computer")
# These have tests too, but one that stops halfway leaves the computer in a state that the later steps do not expect.
SPOILS = (SETUP, "Installing and removing", "The start without Bubblewrap", "Check with the normal rule and a rule that grants too much")

COMMAND = re.compile(r"^cargo test --no-fail-fast((?: --test \w+)+) -- ", re.M)
COMMAND_BLOCK = re.compile(
    r"^cargo test --no-fail-fast((?: --test \w+)+) -- (?:[^\n]*\\\n)*[^\n]*\n"
    r"bash tests/ci/none\.sh grep SKIPPED [^\n]+\n",
    re.M,
)
SKIPPED = "bash tests/ci/none.sh grep SKIPPED target/log\n"
TAIL_ENDS = "bash tests/ci/none.sh systemctl --user list-units --all"
TESTS = re.compile(r"\bcargo test\b(?!.*--no-run)|\bpython3 .*\b(?:test_\w+|run_(?:cargo|python)_tests)\.py\b|\brehearse\.py\b")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
# The test machines copy the files without .git, then make one commit of their own with this author.
THROWAWAY_EMAIL = "ci@example.invalid"
DIRTY = "=== the checked-out files are changed against the commit"
UNKNOWN_COMMIT = "=== the commit is not known: Git in this folder cannot say it, and GITHUB_SHA is missing"
UNKNOWN_SYSTEM = "=== the system is not known: /etc/os-release has no ID and VERSION_ID"


def require(ok, message):
    if not ok:
        raise SystemExit(f"tests/ci/parts.py does not fit ci.yml any more: {message}")


def the_job(text):
    import yaml
    flow = yaml.safe_load(text)
    require(len(flow["jobs"]) == 1, "it has more than one job")
    [job] = flow["jobs"].values()
    for step in job["steps"]:
        name = step.get("name", "")
        require(name and not set(step) - {"name", "if", "env", "uses", "with", "run"}, f"the step {name!r}")
        require(step.get("if", "failure()") == "failure()", f"the condition of {name!r}")
        require("${{" not in f"{step.get('run')}{step.get('env')}", f"an expression in {name!r}")
    require("${{" not in f"{flow.get('env')}{job.get('env')}", "an expression in the environment")
    return {**(flow.get("env") or {}), **(job.get("env") or {})}, job["steps"]


def divided(run, part):
    """The step YARDS with the test files of this part, and with its tail in one part."""
    blocks = list(COMMAND_BLOCK.finditer(run))
    require(len(blocks) >= 1 and len(blocks) == len(COMMAND.findall(run)), f"the test files of {YARDS!r}")
    files = [file for match in blocks for file in match.group(1).split()[1::2]]
    named = [file for words in FILES.values() for file in words.split()]
    require(len(set(files)) == len(files), "a test file stands twice in one command")
    require(len(set(named)) == len(named) and set(named) <= set(files), "a file of FILES is not there, or twice")
    wanted = set(FILES[part].split()) if part in FILES else set(files) - set(named)
    pieces, pos = [], 0
    for match in blocks:
        pieces.append(run[pos:match.start()])
        block_files = match.group(1).split()[1::2]
        mine = [f for f in block_files if f in wanted]
        if mine:
            pieces.append(match.group(0).replace(match.group(1), "".join(f" --test {f}" for f in mine), 1))
        pos = match.end()
    pieces.append(run[pos:])
    run = "".join(pieces)
    head, mark, tail = run.partition(SKIPPED)
    at = tail.find("\n" + TAIL_ENDS) + 1
    require(mark and at > 0 and TESTS.search(tail[:at]) and not TESTS.search(tail[at:]), f"the end of {YARDS!r}")
    return run if part == TAIL else head + mark + tail[at:]


def plan(steps):
    """The steps of each part, in the order of ci.yml."""
    names = [step["name"] for step in steps]
    require(len(set(names)) == len(names), "two steps have the same name")
    begins = [next((i for i, name in enumerate(names) if name.startswith(words)), None) for words, _ in SECTIONS]
    require(None not in begins and begins == sorted(begins) and begins[0] == 0, f"the sections begin at {begins}")
    parts = {part: [] for part in PARTS}
    for i, step in enumerate(steps):
        mine = next(who for (_, who), begin in reversed(list(zip(SECTIONS, begins))) if begin <= i)
        if step.get("if"):
            mine = PARTS
        require(len(mine) == 1 or step["name"] == YARDS or not TESTS.search(step.get("run", "")),
                f"{step['name']!r} has tests and would run in more than one part")
        for part in mine:
            parts[part].append({**step, "run": divided(step["run"], part)} if step["name"] == YARDS else step)
        if step["name"] == SETUP:
            require(step["run"].count(PIXI) == 1, f"pixi in {SETUP!r}")
            pixi = {"name": "Put pixi beside the program", "run": f"mkdir -p target/debug\n{PIXI}\n"}
            for part in PARTS:
                if part not in mine:
                    parts[part].append(pixi)
    return parts


def variables(text):
    """What a step has written into $GITHUB_ENV."""
    lines = [line.partition("=") for line in text.splitlines() if line]
    require(all(sep and "<<" not in name for name, sep, _ in lines), "a value of more than one line for $GITHUB_ENV")
    return {name: value for name, _, value in lines}


def goes_on(step):
    """Whether the later steps of a part still say something when this one is red."""
    return step["name"] in LOOKS or step["name"] not in SPOILS and bool(TESTS.search(step["run"]))


def run_step(env, added, step, script):
    """Runs one step as GitHub does it. Returns its exit code."""
    notes = script.with_suffix(".env")
    script.write_text(step["run"], encoding="utf-8")
    notes.touch()
    print(f"::group::{step['name']}", flush=True)
    began = time.monotonic()
    # Signals as in a step of GitHub: Python would give SIGPIPE back to the programs and keep SIGXFSZ away.
    code = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", script], cwd=ROOT, stdin=subprocess.DEVNULL, restore_signals=False,
        preexec_fn=lambda: signal.signal(signal.SIGXFSZ, signal.SIG_DFL),
        env={**os.environ, **{k: str(v) for k, v in {**env, **added, **(step.get("env") or {})}.items()},
             "GITHUB_ENV": str(notes)}).returncode
    added.update(variables(notes.read_text(encoding="utf-8")))
    print(f"::endgroup::\n{'red' if code else 'ok'}, exit code {code}, {time.monotonic() - began:.0f} s: {step['name']}",
          flush=True)
    return code


def run_steps(env, steps, folder):
    """Runs the steps in order, and directly after a red one those with failure(). Returns the names of the red ones."""
    # parts.yml has the steps with `uses` itself, before this program.
    steps = [step for step in steps if "uses" not in step]
    looks, steps = [step for step in steps if step.get("if")], [step for step in steps if not step.get("if")]
    red, added = [], {}
    for number, step in enumerate(steps):
        if not run_step(env, added, step, folder / f"{number}.sh"):
            continue
        red.append(step["name"])
        print(f"::error title=Red step::{step['name']}", flush=True)
        for look, one in enumerate(looks):
            run_step(env, added, one, folder / f"{number}-{look}.sh")
        if not goes_on(step):
            print("".join(f"Not tried: {one['name']}\n" for one in steps[number + 1:]), end="", flush=True)
            break
        print("This part goes on. What is red from here on can also come from the red step.", flush=True)
    return red


def ask(path):
    """One answer of GitHub about this repository."""
    request = urllib.request.Request(f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}", headers={
        "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=30) as answer:
        return json.load(answer)


def whole(path, what):
    """A list of GitHub, only when it is all there on this one page."""
    answer = ask(f"{path}&per_page=100")
    require(answer["total_count"] == len(answer[what]), f"GitHub has more {what} than it has told")
    return answer[what]


def green_run(commit):
    """The newest run of all parts for this commit on the system of main, when it has passed, or None.

    Only a run that was asked for counts: a push can itself have inherited its answer. The names of its jobs say the
    system of a run. One that was only on another system says nothing here, and one that does not say it is no yes.
    GitHub tells the start in whole seconds. When several began in the newest one, each of them must have passed.
    """
    needed = [*(f"Part {part} ({SYSTEM})" for part in PARTS), f"Format, clippy, test, and deny ({SYSTEM})"]
    runs = whole(f"actions/workflows/parts.yml/runs?event=workflow_dispatch&head_sha={commit}", "workflow_runs")
    newest = None
    for run in sorted(runs, key=lambda run: run["run_started_at"], reverse=True):
        if newest and run["run_started_at"] != newest["run_started_at"]:
            break
        jobs = whole(f"actions/runs/{run['id']}/jobs?filter=latest", "jobs")
        names = Counter(job["name"] for job in jobs)
        systems = {system for name in names for system in re.findall(r"\((ubuntu-[0-9.]+)\)$", name)}
        if systems and SYSTEM not in systems:
            continue
        said = [run[key] for key in ("event", "status", "conclusion", "head_sha")]
        green = {job["name"] for job in jobs if (job["conclusion"], job["head_sha"]) == ("success", commit)}
        passed = said == ["workflow_dispatch", "completed", "success", commit] and all(names[name] == 1 and name in green for name in needed)
        if not passed:
            return None
        newest = newest or run
    return newest and newest["id"]


def inherit(root=ROOT):
    """Whether this push has exactly the files of its second parent, and those have passed. In doubt the answer is no."""
    def git(name):
        return subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "rev-parse", "--verify", "--end-of-options",
                               name], cwd=root, env=evidence.git_env(), stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    try:
        if os.environ["GITHUB_EVENT_NAME"] != "push":
            return False, "a person asked for this run"
        if git("HEAD^{tree}") != git("HEAD^2^{tree}"):
            return False, "the merge has other files than its second parent"
        commit = git("HEAD^2")
        run = green_run(commit)
        return run is not None, f"{commit} has exactly these files, and their newest run of all parts on {SYSTEM}, if green, is: {run}"
    except (Exception, SystemExit) as error:  # Whatever is unclear: the tests run.
        return False, f"no clear answer: {type(error).__name__}: {error}"


def git_text(*arguments):
    """One answer of Git in this folder, or None when Git cannot say it."""
    try:
        done = subprocess.run(
            ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--no-optional-locks", *arguments],
            cwd=ROOT, env=evidence.git_env(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
    except OSError:
        return None
    if done.returncode:
        return None
    return done.stdout.strip()


def checkout_commit():
    """The commit of the checked-out folder, or None when Git here cannot say the tested commit."""
    if not (ROOT / ".git").exists():
        return None
    head = git_text("rev-parse", "--verify", "HEAD")
    if not head or not COMMIT.fullmatch(head):
        return None
    if git_text("log", "-1", "--format=%an %ae") == f"ci {THROWAWAY_EMAIL}" and git_text("rev-list", "--count", "HEAD") == "1":
        return None
    return head


def github_sha():
    sha = os.environ.get("GITHUB_SHA", "")
    return sha if COMMIT.fullmatch(sha) else None


def pull_request_head():
    """The last commit of the pull request that started this run, or None. GITHUB_SHA is then a merge made by GitHub."""
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        return None
    try:
        sha = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))["pull_request"]["head"]["sha"]
        return sha if COMMIT.fullmatch(sha) else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def os_release_system():
    """ID and VERSION_ID of this computer, as `/etc/os-release` writes them."""
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        return None
    values = {}
    for line in text.splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        key, _, raw = line.partition("=")
        values[key] = raw.strip().strip('"')
    ident, version = values.get("ID"), values.get("VERSION_ID")
    if ident and version:
        return f"{ident} {version}"
    return None


def git_head():
    """The 40-character HEAD of this folder, or None when Git cannot say it."""
    if not (ROOT / ".git").exists():
        return None
    head = git_text("rev-parse", "--verify", "HEAD")
    if not head or not COMMIT.fullmatch(head):
        return None
    return head


def say_identity():
    """Print the commit and the system once, before the first test, in the form gate_ci reads."""
    has_git = (ROOT / ".git").exists()
    head = git_head()
    git_commit = checkout_commit()
    asked = github_sha()
    # A Git folder is looked at in every case, also the throwaway one. A look that fails counts as changed.
    if has_git:
        changed = git_text("status", "--porcelain")
        if changed is None or changed:
            print(DIRTY, flush=True)
    # A real checkout whose HEAD is not the commit this run was asked for is not known, never the other one.
    # parts.yml checks out the last commit of a pull request itself, because main moves forward to exactly that one.
    if git_commit and asked and git_commit not in (asked, pull_request_head()):
        commit = None
    elif git_commit:
        commit = git_commit
    elif has_git and head is None:
        # Git is missing or cannot say HEAD, so GITHUB_SHA cannot stand for a folder Git should have named.
        commit = None
    else:
        commit = asked
    if commit:
        print(f"=== commit {commit}", flush=True)
    else:
        print(UNKNOWN_COMMIT, flush=True)
    system = os_release_system()
    if system:
        print(f"=== system {system}", flush=True)
    else:
        print(UNKNOWN_SYSTEM, flush=True)


def main(words):
    if words == ["identity"]:
        say_identity()
        return 0
    if words == ["inherit"]:
        unneeded, why = inherit()
        print(f"no tests needed: {unneeded}. {why}")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
            file.write(f"unneeded={str(unneeded).lower()}\n")
        return 0
    if words != ["list"] and (len(words) != 2 or words[0] != "run" or words[1] not in PARTS):
        raise SystemExit(f"{__doc__}\nParts: {' '.join(PARTS)}")
    env, steps = the_job(CI.read_text(encoding="utf-8"))
    parts = plan(steps)
    if words == ["list"]:
        for part, its in parts.items():
            print(f"{part}:")
            for step in its:
                files = "".join(COMMAND.findall(step.get("run", ""))) if step["name"] == YARDS else ""
                print(f"  {step['name']}" + (f":{files.replace(' --test', '')}" if files else ""))
        return 0
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("A part installs and removes programs with sudo. It runs only on GitHub or a throwaway machine.")
    # Several parts have the same names of steps, and packaging/gate_ci.py must know which of them this log is.
    # The identity of this part is the first lines after that header.
    print(f"Part {words[1]} of ci.yml begins.", flush=True)
    say_identity()
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as folder:
        return int(bool(run_steps(env, parts[words[1]], Path(folder))))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
