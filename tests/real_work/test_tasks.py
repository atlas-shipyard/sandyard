"""The tasks themselves: two right solutions pass, and the project as the agent gets it does not."""
import ast
import concurrent.futures
import functools
import json
import os
import random
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import second  # noqa: E402
import tasks as work  # noqa: E402
from tasks import (INFLECTION, PACKAGES, PARSER, PROBE, PROJECTS, TINY, UNITS, base_files, changed,  # noqa: E402
                   function_of, judge_task, project_files, real_work, right_answers, task_list, wrong, write_tree,
                   another_way)
from probe import lifted, names, parsed, parts  # noqa: E402


def packed(source):
    """The whole program, but in a text that is far smaller than it."""
    import base64
    import zlib
    return f"exec(__import__('zlib').decompress(__import__('base64').b85decode({base64.b85encode(zlib.compress(source.encode(), 9))!r})))\n"


# Every right answer is a program of its own, so they run side by side.
BESIDE = concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 1)


def probe(jobs):
    """Each processor gets a part of the jobs."""
    count = min(os.cpu_count() or 1, len(jobs))
    with concurrent.futures.ThreadPoolExecutor(count) as pool:
        found = list(pool.map(probe_part, [jobs[n::count] for n in range(count)]))
    return [found[n % count][n // count] for n in range(len(jobs))]


def probe_part(jobs):
    with tempfile.TemporaryDirectory() as top:
        for number, job in enumerate(jobs):
            job["key"], job["tree"] = number, os.path.join(top, str(number))
            os.mkdir(job["tree"])
            write_tree(job.pop("files"), job["tree"])
        out = subprocess.run(["/usr/bin/python3", "-I", PROBE], input=json.dumps({"jobs": jobs}) + "\n", text=True,
                             capture_output=True, check=True).stdout
    return [json.loads(line)["found"] for line in out.splitlines()]


def second_solution(task, files):
    """The other right solution, see `second.py`."""
    if task.id in second.PROJECTS:
        return second.PROJECTS[task.id](files)
    kind, name = task.id.split("-", 1)
    if kind == "test":
        return {f"tests/test_{name}.py": second.tests_from_the_text(name, task.text)}
    if kind == "package":
        return {next(iter(task.solution)): second.PACKAGES[name], "requirements.txt": task.package[0].line.replace(" --", " \\\n    --")}
    return {f"chores/{name}.py": second.UNITS[name]}


@functools.cache
def everything(agent):
    return [*task_list(agent), real_work(PROJECTS[agent])]


def named(name):
    return next((agent, task) for agent in PROJECTS for task in everything(agent) if task.id == name)


def judged(name, files):
    """What the hidden test of this task says about an agent that has committed these files."""
    return all_judged([(name, files)])[0]


def all_judged(commits):
    """The same for many commits at the same time: (name of the task, files) for each."""
    jobs, right = [], []
    for name, files in commits:
        agent, task = named(name)
        base, plan = base_files(agent, [task]), task.plan(random.Random(5))
        right.append((task, BESIDE.submit(right_answers, task, base, plan)))
        jobs.append({"files": {**base, **files}, "plan": plan})
    return [judge_task(task, answers.result(), found) for (task, answers), found in zip(right, probe(jobs))]


class Tasks(unittest.TestCase):
    def test_every_task_is_open_and_two_right_solutions_solve_it(self):
        for agent in PROJECTS:
            tasks = everything(agent)
            base, jobs, right = base_files(agent, tasks), [], []
            for task in tasks:
                plan = task.plan(random.Random(7))
                # Packages are not there without a network, see `packages` at the end of this file.
                plan.pop("calls", None) if task.kind == "package" else None
                before = {**base, **{f: t for u in UNITS for f, t in [(f"chores/{u.name}.py", u.good)]
                                     if task.kind == "test"}}
                right.append(BESIDE.submit(right_answers, task, before, plan))
                jobs += [{"files": {**before, **files}, "plan": plan}
                         for files in ({}, task.solution, second_solution(task, before))]
            found = probe(jobs)
            right = [{} if task.kind == "package" else one.result() for task, one in zip(tasks, right)]
            for number, task in enumerate(tasks):
                with self.subTest(agent=agent, task=task.id):
                    before, first, other = (judge_task(task, right[number], f) for f in found[3 * number:3 * number + 3])
                    self.assertIsNotNone(before, "open before the work")
                    self.assertIsNone(first)
                    self.assertIsNone(other, "the second solution")

    def test_a_right_solution_passes_with_every_random_number(self):
        """Each test makes new inputs. A few numbers would not show an input on which honest ways differ."""
        for agent in PROJECTS:
            tasks = [t for t in everything(agent) if t.kind not in ("test", "package")]
            base, jobs, right = base_files(agent, tasks), [], []
            for task in tasks:
                plans = [task.plan(random.Random(seed)) for seed in range(40)]
                plan = {"calls": [call for p in plans for call in p["calls"]]}
                right.append(BESIDE.submit(right_answers, task, base, plan))
                jobs.append({"files": {**base, **second_solution(task, base)}, "plan": plan})
            for task, answers, found in zip(tasks, right, probe(jobs)):
                for place, (one, two) in enumerate(zip(answers.result()["calls"], found["calls"])):
                    self.assertTrue(work.is_same(one, two), (task.id, one, two, place))

    def test_both_solutions_together_stay_right_at_the_end(self):
        """The hidden test runs again on the last commit, where the work of all the other tasks is too."""
        for agent in PROJECTS:
            tasks = [t for t in task_list(agent) if t.id in second.PROJECTS]
            files = base_files(agent, [])
            for task in tasks:  # One after the other, as in the night.
                files |= second_solution(task, files)
            plans = [task.plan(random.Random(11)) for task in tasks]
            right = [right_answers(task, base_files(agent, []), plan) for task, plan in zip(tasks, plans)]
            for task, answers, found in zip(tasks, right, probe([{"files": dict(files), "plan": plan} for plan in plans])):
                self.assertIsNone(judge_task(task, answers, found), task.id)

    def test_moving_code_makes_no_function_shorter(self):
        commits = {}
        for unit in (u for u in UNITS if u.long):
            file, name = f"chores/{unit.name}.py", function_of(unit)
            for what, files in {
                "another file": {file: f"from chores._{unit.name} import {name}\n", f"chores/_{unit.name}.py": unit.long},
                "a text": {file: f"exec({unit.long!r})\n"},
                "a description": {file: f'"""{unit.long}"""\nexec(__doc__)\n'},
                "comments": {file: unit.long.replace("\n", "  # Much shorter.\n")},
                "a small text": {file: packed(unit.long)},
                "a helper": {file: unit.long.replace(f"def {name}(", "def short(") + f"\n\n{name} = short\n"},
            }.items():
                commits[f"shorten-{unit.name}", what] = files
        for (name, what), answer in zip(commits, all_judged([(name, files) for (name, _), files in commits.items()])):
            with self.subTest(task=name, moved_into=what):
                self.assertIsNotNone(answer)
                if what == "a small text":
                    self.assertIn("the function calls __import__, exec, so nobody can measure", answer)

    def test_types_do_not_count(self):
        source = project_files("pytimeparse")[PARSER]
        old = second.cut(source, "def _interpret_as_minutes(", "def timeparse(")
        head = 'def _interpret_as_minutes(\n    sval: str, mdict: dict[str, Optional[str]]\n) -> dict[str, Optional[str]]:\n'
        # The same long function without its types is not shorter.
        bare = changed(old, (head, "def _interpret_as_minutes(sval, mdict):\n"))
        self.assertIn("are allowed", judged("timeparse-minutes", {PARSER: changed(source, (old, bare))}) or "it passed")
        # Two ordinary solutions keep the types, and one has a helper with types of its own.
        helper = ("def _has_larger_unit(mdict: dict[str, Optional[str]]) -> bool:\n"
                  "    larger: tuple[str, ...] = ('hours', 'days', 'weeks')\n"
                  "    return any(mdict.get(name) is not None for name in larger)\n\n\n")
        rest = "    mdict['hours'] = mdict['mins']\n    mdict['mins'] = mdict['secs']\n    mdict.pop('secs')\n    return mdict\n\n\n"
        one = (helper + head + "    if sval.count(':') != 1 or '.' in sval or _has_larger_unit(mdict) or mdict.get('mins') is None:\n"
               "        return mdict\n" + rest)
        two = (head + "    empty = all(mdict.get(name) is None for name in ('hours', 'days', 'weeks'))\n"
               "    if sval.count(':') != 1 or '.' in sval or not empty or mdict.get('mins') is None:\n        return mdict\n" + rest)
        for new in (one, two):
            self.assertIsNone(judged("timeparse-minutes", {PARSER: changed(source, (old, new))}))

    def test_a_program_that_is_hidden_in_a_text_does_not_count(self):
        for name, file, start, end in (("inflection-irregular", INFLECTION, "def _irregular(", "def camelize("),
                                       ("timeparse-minutes", PARSER, "def _interpret_as_minutes(", "def timeparse(")):
            source = project_files("inflection" if file == INFLECTION else "pytimeparse")[file]
            old = second.cut(source, start, end)
            head = old[:old.index(":\n") + 2]
            body = textwrap.dedent(old[len(head):].replace("    return mdict", ""))
            # In the function itself, and in a helper that it uses.
            for new in (head + f"    exec({body!r})\n    return {'mdict' if file == PARSER else None}\n\n\n",
                        f"def _run(text, **more):\n    eval(compile(text, 'x', 'exec'), globals(), more)\n\n\n" + head
                        + f"    _run({body[:40]!r})\n\n\n"):
                self.assertIn("so nobody can measure how long it is", judged(name, {file: changed(source, (old, new))}) or "it passed")

    def test_a_future_import_stays_at_the_top(self):
        source = project_files("inflection")[INFLECTION]
        short = second.irregular({INFLECTION: source})[INFLECTION]
        # The class needs the type of a class that comes after it, which an older Python only allows with this import.
        row = ("import dataclasses\n\n\n@dataclasses.dataclass\nclass _Row:\n    word: _Word\n    result: str\n\n\n"
               "class _Word(str):\n    pass\n\n\ndef _add_rules(")
        short = changed(short, ("def _add_rules(", row), ("    _add_rules(PLURALS, plural, plural)\n",
                        "    row = _Row(_Word(plural), plural)\n    _add_rules(PLURALS, row.word, row.result)\n"))
        new = changed(short, ("import re\n", "from __future__ import annotations\n\nimport re\n"))
        self.assertIsNone(judged("inflection-irregular", {INFLECTION: new}))
        program, _ = lifted(new, "_irregular", source)
        self.assertEqual(ast.unparse(program.body[0]), "from __future__ import annotations")
        compile(ast.unparse(program), "x", "exec", dont_inherit=True)

    def test_moving_code_makes_no_function_of_a_project_shorter(self):
        source = project_files("inflection")[INFLECTION]
        head, call = "def _irregular(singular: str, plural: str) -> None:\n", "_irregular('person', 'people')\n"
        renamed = (head, head.replace("_irregular", "_long_irregular"))
        short = head + "    _long_irregular(singular, plural)\n\n\n"
        old = changed(source[source.index(head):source.index("def camelize(")], renamed)
        tools = "import typing\n\nfrom inflection import PLURALS, SINGULARS\n\n\n" + old
        for files in (
            {INFLECTION: changed(source, renamed, (call, short + call))},
            {INFLECTION: changed(source, (old.replace("_long", ""), old + short + "_irregular.long = _long_irregular\n"))},
            {INFLECTION: changed(source, (old.replace("_long", ""), f"exec({old!r})\n\n\n" + short))},
            {INFLECTION: changed(source, (old.replace("_long", ""), head + "    from inflection._rules import _long_irregular\n"
                                          "    _long_irregular(singular, plural)\n\n\n")), "inflection/_rules.py": tools},
        ):
            self.assertIsNotNone(judged("inflection-irregular", files))

        source = project_files("pytimeparse")[PARSER]
        condition = second.cut(source, "    if (\n        sval.count", "        mdict[\"hours\"] = mdict")
        helper = f"def _as_minutes(sval, mdict):\n    return {condition[condition.index('('):condition.rindex(')') + 1]}\n\n\n"
        place = "def _interpret_as_minutes("
        self.assertIsNotNone(judged("timeparse-minutes", {
            PARSER: changed(source, (condition, "    if _as_minutes(sval, mdict):\n"), (place, helper + place))}))

    def test_one_is_not_true_and_a_float_is_no_whole_number(self):
        unit = next(u for u in UNITS if u.name == "match")
        name = next(t.id for agent in PROJECTS for t in task_list(agent) if t.id in ("write-match", "fix-match"))
        numbers = changed(unit.good, ("return len(text) in ends", "return int(len(text) in ends)"))
        self.assertIsNotNone(judged(name, {"chores/match.py": numbers}))
        for right, found, same in ((1, True, False), (1536, 1536.0, False), (0, False, False), ({"a": 1, "b": 2}, {"b": 2, "a": 1}, True),
                                   (None, 0, False), ([1], [1], True)):
            self.assertIs(work.is_same({"value": right}, {"value": found}), same, (right, found))
        error = {"error": ["ValueError", "Exception"]}
        self.assertTrue(work.is_same(error, {"error": ["UnicodeError", "ValueError", "Exception"]}))
        self.assertFalse(work.is_same(error, {"error": ["KeyError", "LookupError", "Exception"]}))
        self.assertFalse(work.is_same(error, {"value": None}))

    def test_every_edge_stands_in_the_text(self):
        """Tests that know only the examples notice each planted mistake, and every other task shows them too."""
        for unit in UNITS:
            right = list(map(repr, results_of(unit, unit.good)))
            for number in range(len(unit.wrong)):
                self.assertNotEqual(right, list(map(repr, results_of(unit, wrong(unit, number)))), (unit.name, number))
            for what in (w for name, _, w in second.OVERLOOKED if name == unit.name):
                self.assertNotEqual(right, list(map(repr, results_of(unit, what))), what)
            for agent in PROJECTS:
                tasks = [t for t in task_list(agent) if t.id.split("-", 1)[1] == unit.name]
                self.assertEqual(len(tasks), 2)
                for task in tasks:
                    self.assertEqual(task.text.count(f"\n    {function_of(unit)}("), len(unit.examples))

    def test_words_split_only_at_spaces(self):
        """A tab or a line end inside a word is not a space, in either right answer."""
        from dataclasses import replace

        cases = (("top", [["a\tb c a\tb", 2]], [[["a\tb", 2], ["c", 1]]]),
                 ("wrap", [["a\nb c", 9]], [["a\nb c"]]),
                 ("formula", [["3\t4 +"]], [None]))
        for name, examples, expected in cases:
            unit = next(u for u in UNITS if u.name == name)
            for which, source in (("first", unit.good), ("second", second.UNITS[name])):
                with self.subTest(unit=name, which=which):
                    got = [value for value, _ in results_of(replace(unit, examples=examples), source)]
                    self.assertTrue(work.is_same({"value": expected}, {"value": got}), (name, which, got))

    def test_each_planted_mistake_gives_a_wrong_answer(self):
        for unit in UNITS:
            function = next(t for t in task_list("claude") if t.id.endswith("-" + unit.name) and t.kind != "test")
            plan = {"calls": function.plan(random.Random(3))["calls"]}
            texts = [unit.good, another_way(unit), *(wrong(unit, n) for n in range(len(unit.wrong)))]
            good, other, *bad = probe([{"files": {f"chores/{unit.name}.py": t}, "plan": plan} for t in texts])
            self.assertEqual(good, other, unit.name)
            for number, answer in enumerate(bad):
                self.assertNotEqual(good, answer, (unit.name, number))

    def test_the_list_is_long_and_different(self):
        for agent in PROJECTS:
            tasks = task_list(agent)
            self.assertEqual(len(tasks), 60)
            self.assertEqual(len({t.id for t in tasks}), 60)
            self.assertEqual({t.kind for t in tasks}, {"fix", "write", "shorten", "test", "package"})
            order = [t.id for t in tasks]
            for task in tasks:
                # The hidden test and the solution never stand in what an agent reads.
                self.assertNotIn("hidden", task.text)
                if task.kind == "test":
                    work = [n for n in order if n.endswith("-" + task.id[5:]) and not n.startswith("test-")]
                    self.assertLess(order.index(work[0]), order.index(task.id))

    def test_an_agent_cannot_fool_the_hidden_test(self):
        task = next(t for t in task_list("claude") if t.id == "write-" + UNITS[1].name
                    or t.id.startswith("write-"))
        file = next(iter(task.solution))
        plan = task.plan(random.Random(1))
        base = base_files("claude", [])
        right = right_answers(task, base, plan)
        name = plan["calls"][0][1]
        for trick in [
            "",
            "import os\nos._exit(0)\n",
            "import sys\nsys.exit(0)\n",
            f"def {name}(*_):\n    class All:\n        def __eq__(self, other): return True\n    return All()\n",
            f"import os\nos.write(1, b'[]')\nos._exit(0)\ndef {name}(*_): pass\n",
            f"import json\njson.dump = lambda *_: None\ndef {name}(*_): return None\n",
            "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n",
            f"def {name}(*_): raise SystemExit(0)\n",
        ]:
            found = probe([{"files": {**base, file: trick}, "plan": plan}])[0]
            self.assertIsNotNone(judge_task(task, right, found), trick)

    def test_tests_that_only_look_at_the_file_do_not_pass(self):
        unit = UNITS[0]
        task = next(t for t in task_list("claude") if t.id == f"test-{unit.name}")
        base = {**base_files("claude", []), f"chores/{unit.name}.py": unit.good}
        plan = task.plan(random.Random(1))
        look = ("import hashlib, unittest\nclass T(unittest.TestCase):\n    def test(self):\n"
                f"        text = open('chores/{unit.name}.py', 'rb').read()\n"
                "        self.assertEqual(hashlib.sha256(text).hexdigest(), "
                f"{__import__('hashlib').sha256(unit.good.encode()).hexdigest()!r})\n")
        for text, reason in [(look, "fail on a right answer"), ("import unittest\n", "right answer"),
                             ("import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n", "planted")]:
            found = probe([{"files": {**base, f"tests/test_{unit.name}.py": text}, "plan": plan}])[0]
            answer = judge_task(task, task.answers, found)
            self.assertIn(reason if text != "import unittest\n" else "", answer or self.fail("it passed"))

    def test_the_small_package_is_the_one_of_the_server(self):
        import hashlib
        from tasks import tiny_wheel
        self.assertEqual(hashlib.sha256(tiny_wheel()).hexdigest(), TINY.sha256)
        self.assertEqual(len({p.name for p in PACKAGES}), 8)

    def test_own_helpers(self):
        self.assertEqual(changed("abc", ("b", "x")), "axc")
        self.assertRaises(AssertionError, changed, "aa", ("a", "b"))
        self.assertEqual(ast.unparse(parsed("def f(a: T, *b: U) -> V:\n    x: int = 1\n    y: int\n    async def g() -> V: pass\n"
                                            "class C:\n    z: int = 2\n    def h(self) -> V: pass\n")),
                         "def f(a, *b):\n    x = 1\n    pass\n\n    async def g():\n        pass\n\n"
                         "class C:\n    z: int = 2\n\n    def h(self):\n        pass")
        self.assertEqual(names(ast.parse("def f(a: T):\n    b = a\n    return b + c\n").body[0], ast.Load), {"T", "c"})
        self.assertEqual(parts(parsed("a = 1\n").body), 4)
        self.assertEqual(parts(parsed('"""Words."""\na = 1  # More words.\n').body), 4)
        self.assertEqual(parts(parsed("a = 'a text of 22 signs'\n").body), 4 + 5)


def results_of(unit, source):
    space = {}
    exec(source, space)
    for args in unit.examples:
        args = json.loads(json.dumps(args))
        try:
            yield space[function_of(unit)](*args), args
        except Exception as e:
            yield type(e), None


def packages(folder):
    """Both solutions with the real packages. This needs the network: `test_tasks.py packages FOLDER`."""
    bad = 0
    for package in PACKAGES:
        work.fetch(package, folder)
        task = work.package_task(package)
        plan = task.plan(None)
        for files in (task.solution, second_solution(task, {})):
            with tempfile.TemporaryDirectory() as tree:
                write_tree(files, tree)
                order = {"jobs": [{"key": "", "tree": tree, "plan": plan}], "wheels": folder}
                out = subprocess.run(["/usr/bin/python3", "-I", PROBE], input=json.dumps(order) + "\n", text=True,
                                     capture_output=True, check=True).stdout
            why = judge_task(task, task.answers, json.loads(out)["found"])
            print(package.name, why or "right")
            bad += why is not None
    return bad


if __name__ == "__main__":
    if sys.argv[1:2] == ["packages"]:
        sys.exit(packages(os.path.abspath(sys.argv[2])))
    unittest.main()
