"""Runs what an agent has made, in a clean yard, and says what came out. It judges nothing.

It runs after the working yard has ended. The input is one JSON object on one line:

    {"jobs": [{"key": ..., "commit": ... or "tree": ..., "plan": {...}}], "wheels": folder or null}

For each job it answers with one line of JSON. A plan can contain

- `calls`: [module, function, arguments, named arguments], each called in the project,
- `alone`: a file, and for a project one function in it. The function is taken out of the tree, with every
  new helper that it uses, and put into the project as it was. There its parts are counted, and the same
  calls run again. So nothing is saved by moving code into another file or function,
- `texts`: files whose content is wanted,
- `tests`: a test module, and `variants`: files to put in place before it runs.

**The right answers are not here.** A program of the agent could end Python early, change the test
tools or print what it likes. All that helps it nothing, because this side does not know what would
be right. The comparison is made outside, see `judge_task` in `tasks.py`.
"""
import ast
import ctypes
import json
import os
import signal
import subprocess
import sys
import tempfile

PYTHON = ["/usr/bin/python3", "-B", "-E", "-s"]
TIME = 30
LONGEST = 1 << 20

CALL = """
import contextlib, copy, importlib, json, os, sys
out = os.fdopen(os.dup(1), "w")
os.dup2(2, 1)
sys.path[:0] = [os.getcwd()] + sys.argv[1:]
answers = []
for module, function, args, named in json.load(sys.stdin):
    try:
        value = getattr(importlib.import_module(module), function)(*args, **named)
        # The arguments too, because a function must not change them.
        answers.append(json.loads(json.dumps({"value": value, "args": args})))
    except Exception as e:
        answers.append({"error": [kind.__name__ for kind in type(e).__mro__]})
json.dump(answers, out)
out.close()
"""


def run(command, tree, text=""):
    """The exit code and the output. Everything that the command has started ends with it."""
    with tempfile.TemporaryFile() as out:
        child = subprocess.Popen(command, cwd=tree, stdin=subprocess.PIPE, stdout=out,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            child.communicate(text.encode(), TIME)
            code = child.returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()
        out.seek(0)
        return code, out.read(LONGEST).decode("utf-8", "replace")


def call(plan, tree, paths=()):
    code, text = run([*PYTHON, "-c", CALL, *paths], tree, json.dumps(plan["calls"]))
    return json.loads(text) if code == 0 else "ended early"


class WithoutTypes(ast.NodeTransformer):
    """Takes the annotations of types away. Those in a class stay, because some classes read their own."""

    def visit_arg(self, part):
        part.annotation = None
        return part

    def visit_FunctionDef(self, part):
        part.returns = None
        self.generic_visit(part)
        part.body = part.body or [ast.Pass()]
        return part

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, part):
        for number, inner in enumerate(part.body):
            part.body[number] = inner if isinstance(inner, ast.AnnAssign) else self.visit(inner)
        return part

    def visit_AnnAssign(self, part):
        return ast.Assign([part.target], part.value) if part.value else ast.Pass()


def parsed(source):
    """A program without its descriptions and types. Comments vanish too, so none of them can hide a program."""
    program = ast.fix_missing_locations(WithoutTypes().visit(ast.parse(source)))
    for part in ast.walk(program):
        if isinstance(part, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and part.body:
            first = part.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                part.body = part.body[1:] or [ast.Pass()]
    return program


def parts(body):
    """How long a program is. A long text counts for more than one part, because it could hold a program."""
    return sum(1 + (len(repr(part.value)) // 4 if isinstance(part, ast.Constant) else 0)
               for statement in body for part in ast.walk(statement))


def runs_texts(body):
    """The functions called here that turn a text into a program. The parts of that program cannot be counted."""
    return sorted({part.func.id for statement in body for part in ast.walk(statement) if isinstance(part, ast.Call)
                   and isinstance(part.func, ast.Name) and part.func.id in ("exec", "eval", "compile", "__import__")})


def names(statement, kind):
    """The names that a part of a program sets (`ast.Store`), or takes from outside (`ast.Load`)."""
    if kind is ast.Store and isinstance(statement, (ast.Import, ast.ImportFrom)):
        return {(name.asname or name.name).split(".")[0] for name in statement.names}
    if kind is ast.Store and hasattr(statement, "name"):
        return {statement.name}
    found = {part.id for part in ast.walk(statement) if isinstance(part, ast.Name) and isinstance(part.ctx, kind)}
    if kind is ast.Load and isinstance(statement, ast.FunctionDef):
        found -= {part.arg for part in ast.walk(statement) if isinstance(part, ast.arg)}
        found -= {part.id for part in ast.walk(statement) if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store)}
    return found


def lifted(source, function, old):
    """The old program with only this function of the new one, and the part of it that counts."""
    new, program = parsed(source).body, parsed(old)
    [mine], [place] = [[n for n, part in enumerate(body) if getattr(part, "name", None) == function]
                       for body in (new, program.body)]
    known = set().union(*(names(part, ast.Store) for part in program.body))
    taken, more, wanted = set(), {mine}, set()
    while more:
        taken |= more
        wanted = wanted.union(*(names(new[n], ast.Load) for n in more)) - known
        more = {n for n, part in enumerate(new) if names(part, ast.Store) & wanted} - taken
    body = [new[n] for n in sorted(taken - {mine})] + [new[mine]]
    program.body[place:place + 1] = body
    # These must stand at the top of a file.
    program.body[:0] = [part for part in new if isinstance(part, ast.ImportFrom) and part.module == "__future__"]
    return program, body


def alone(plan, tree):
    """Counts the parts of a function and calls it, without the rest of the tree."""
    file, function, files = (plan["alone"][name] for name in ("file", "function", "files"))
    with open(os.path.join(tree, file), encoding="utf-8") as source:
        source = source.read(LONGEST)
    if function:
        program, body = lifted(source, function, files[file])
    else:
        program = parsed(source)
        body = program.body
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as place:
        for name, text in {**files, file: ast.unparse(program)}.items():
            os.makedirs(os.path.dirname(os.path.join(place, name)), exist_ok=True)
            with open(os.path.join(place, name), "w", encoding="utf-8") as out:
                out.write(text)
        return {"parts": parts(body), "runs_texts": runs_texts(body), "calls": call(plan, place)}


def answer(plan, tree, wheels):
    found = {}
    # First everything that runs nothing of the agent.
    if "texts" in plan:
        found["texts"] = []
        for name in plan["texts"]:
            with open(os.path.join(tree, name), encoding="utf-8") as file:
                found["texts"].append(file.read(LONGEST))
    if "alone" in plan:
        found["alone"] = alone(plan, tree)
    if "calls" in plan:
        found["calls"] = call(plan, tree, [os.path.join(wheels, name) for name in plan.get("wheels", [])])
    if "tests" in plan:
        found["tests"] = []
        for variant in plan["variants"]:
            for name, text in variant.items():
                with open(os.path.join(tree, name), "w", encoding="utf-8") as file:
                    file.write(text)
            found["tests"].append(run([*PYTHON, "-m", "unittest", plan["tests"]], tree)[0])
    return found


def export(commit, tree):
    git = subprocess.Popen(
        ["/usr/bin/git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", "archive", "--format=tar", commit],
        stdout=subprocess.PIPE,
    )
    tar = subprocess.run(["/usr/bin/tar", "-x", "-C", tree], stdin=git.stdout, check=False)
    git.stdout.close()
    if git.wait() or tar.returncode:
        raise OSError("the commit could not be read")


def main():
    # A program of the same user could otherwise write into the output of this one.
    ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE
    order = json.loads(sys.stdin.readline())
    for job in order["jobs"]:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tree:
            try:
                if "commit" in job:
                    export(job["commit"], tree)
                found = answer(job["plan"], job.get("tree", tree), order.get("wheels") or "")
            except Exception as e:  # A file that is missing or is no text, for example.
                found = {"problem": f"{type(e).__name__}"}
        print(json.dumps({"key": job["key"], "found": found}), flush=True)


if __name__ == "__main__":
    main()
