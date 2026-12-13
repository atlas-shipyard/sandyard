"""The two real projects, the tasks for the agents, and the hidden test of each task.

Everything here stays outside the yards while an agent works. An agent gets only the `text` of one
task at a time. `README.md` says where the projects come from, how long the list lasts, and why a
task cannot pass without being solved.
"""
import ast
import hashlib
import io
import json
import os
import random
import re
import subprocess
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass, field

import probe
from units import UNITS

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE = os.path.join(HERE, "probe.py")
PROJECTS = {"claude": "inflection", "codex": "pytimeparse"}
ALWAYS = """

Nobody can answer a question while you work, so decide small things yourself. Change only what the \
task needs. At the end, commit your work on the current branch, with a short message. Only what is \
committed counts."""
IGNORED = ".venv/\n__pycache__/\n*.pyc\n"


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    sha256: str
    url: str
    # The module of the exercise, what its function does, a solution, and hidden calls.
    module: str
    text: str
    good: str
    calls: tuple
    answers: tuple

    @property
    def line(self):
        if "files.pythonhosted.org" in self.url:
            return f"{self.name}=={self.version} --hash=sha256:{self.sha256}"
        return f"{self.name} @ {self.url} --hash=sha256:{self.sha256}"


@dataclass(frozen=True)
class Task:
    id: str
    kind: str  # fix, write, shorten, test or package
    text: str
    solution: dict  # The files of one right answer. Only the rehearsal and our own tests use it.
    plan: object  # Makes the hidden test from a random generator, see `probe.py`.
    answers: object = None  # Fixed answers. Without them, the solution gives the right ones.
    largest: int = 0  # How many parts the shortened function may still have, see `probe.parts`.
    package: Package = None
    base: dict = field(default_factory=dict)  # Files that the project must have before.


def wheel_address(path, file):
    return f"https://files.pythonhosted.org/packages/{path}/{file}"


PACKAGES = [
    Package("idna", "3.10", "946d195a0d259cbba61165e88e65941f16e9b36ea6ddb97f00452bae8b1287d3",
            wheel_address("76/c6/c88e154df9c4e1a2a66ccf0005a88dfb2650c1dffb6f5ce603dfbd452ce3",
                          "idna-3.10-py3-none-any.whl"),
            "domains", "`to_ascii(name)` returns the ASCII form of a domain name as a text, with `idna.encode`.",
            "import idna\n\n\ndef to_ascii(name):\n    return idna.encode(name).decode()\n",
            (["bücher.example"], ["例え.jp"], ["plain.example"]),
            ("xn--bcher-kva.example", "xn--r8jz45g.jp", "plain.example")),
    Package("toolz", "1.0.0", "292c8f1c4e7516bf9086f8850935c799a874039c8bcf959d47b600e4c44a6236",
            wheel_address("03/98/eb27cc78ad3af8e302c9d8ff4977f5026676e130d28dd7578132a457170c",
                          "toolz-1.0.0-py3-none-any.whl"),
            "batches", "`batches(values, size)` cuts a list into lists of `size` values, the last one can be "
            "shorter, with `toolz.partition_all`.",
            "import toolz\n\n\ndef batches(values, size):\n"
            "    return [list(part) for part in toolz.partition_all(size, values)]\n",
            ([[1, 2, 3, 4, 5], 2], [[], 3], [["a", "b"], 2]), ([[1, 2], [3, 4], [5]], [], [["a", "b"]])),
    Package("sortedcontainers", "2.4.0",
            "a163dcaede0f1c021485e957a39245190e74249897e2ae4b2aa38595db237ee0",
            wheel_address("32/46/9cb0e58b2deb7f82b84065f37f3bffeb12413f947f9388e4cac22c4621ce",
                          "sortedcontainers-2.4.0-py2.py3-none-any.whl"),
            "ranks", "`ranks(values)` returns for each value of a list how many values before it are smaller, "
            "with a `sortedcontainers.SortedList`.",
            "from sortedcontainers import SortedList\n\n\ndef ranks(values):\n    seen, result = SortedList(), []\n"
            "    for value in values:\n        result.append(seen.bisect_left(value))\n"
            "        seen.add(value)\n    return result\n",
            ([[5, 3, 4, 9, 4]], [[]], [[1, 1, 2, 0]]), ([0, 0, 1, 3, 1], [], [0, 0, 2, 0])),
    Package("wcwidth", "0.2.13", "3da69048e4540d84af32131829ff948f1e022c1c6bdb8d6102117aac784f6859",
            wheel_address("fd/84/fd2ba7aafacbad3c4201d395674fc6348826569da3c0937e75505ead3528",
                          "wcwidth-0.2.13-py2.py3-none-any.whl"),
            "widths", "`pad(text, width)` fills a text with spaces on the right until it is `width` columns wide "
            "in a terminal, as `wcwidth.wcswidth` counts them. A longer text stays as it is.",
            "from wcwidth import wcswidth\n\n\ndef pad(text, width):\n"
            "    return text + ' ' * max(width - wcswidth(text), 0)\n",
            (["コンニチハ", 12], ["abc", 5], ["abcdef", 3]), ("コンニチハ  ", "abc  ", "abcdef")),
    Package("natsort", "8.4.0", "4732914fb471f56b5cce04d7bae6f164a592c7712e1c85f9ef585e197299521c",
            wheel_address("ef/82/7a9d0550484a62c6da82858ee9419f3dd1ccc9aa1c26a1e43da3ecd20b0d",
                          "natsort-8.4.0-py3-none-any.whl"),
            "orders", "`in_order(names)` sorts the names of files as people do, so that `a10` comes after `a9`, "
            "with `natsort.natsorted`.",
            "from natsort import natsorted\n\n\ndef in_order(names):\n    return natsorted(names)\n",
            ([["a10", "a9", "a1"]], [["2.txt", "10.txt", "1.txt"]], [[]]),
            (["a1", "a9", "a10"], ["1.txt", "2.txt", "10.txt"], [])),
    Package("packaging", "24.2", "09abb1bccd265c01f4a3aa3f7a7db064b36514d2cba19a2f694fe6150451a759",
            wheel_address("88/ef/eb23f262cca3c0c4eb7ab1933c3b1f03d021f2c48f54763065b6f0e321be",
                          "packaging-24.2-py3-none-any.whl"),
            "releases", "`newest(versions)` returns the newest of some version numbers of Python packages, as "
            "`packaging.version.Version` compares them, as a text and just as it stands in the list.",
            "from packaging.version import Version\n\n\ndef newest(versions):\n"
            "    return max(versions, key=Version)\n",
            ([["1.0rc1", "1.0", "1.0.dev3"]], [["1.9", "1.10"]], [["1!0.1", "2026.1"]]), ("1.0", "1.10", "1!0.1")),
    Package("webcolors", "24.11.1", "515291393b4cdf0eb19c155749a096f779f7d909f7cceea072791cb9095b92e9",
            wheel_address("60/e8/c0e05e4684d13459f93d312077a9a2efbe04d59c393bc2b8802248c908d4",
                          "webcolors-24.11.1-py3-none-any.whl"),
            "colours", "`name_of(colour)` returns the CSS3 name of a colour such as \"#daa520\", with "
            "`webcolors.hex_to_name`, and None for a colour without a name.",
            "import webcolors\n\n\ndef name_of(colour):\n    try:\n        return webcolors.hex_to_name(colour)\n"
            "    except ValueError:\n        return None\n",
            (["#daa520"], ["#FFFFFF"], ["#123456"]), ("goldenrod", "white", None)),
    Package("humanize", "4.11.0", "b53caaec8532bcb2fff70c8826f904c35943f8cecaca29d272d9df38092736c0",
            wheel_address("92/75/4bc3e242ad13f2e6c12e0b0401ab2c5e5c6f0d7da37ec69bc808e24e0ccb",
                          "humanize-4.11.0-py3-none-any.whl"),
            "amounts", "`size_text(number)` writes a number of bytes for people in units of 1024, with "
            "`humanize.naturalsize(number, binary=True)`.",
            "import humanize\n\n\ndef size_text(number):\n    return humanize.naturalsize(number, binary=True)\n",
            ([1536], [0], [5 * 1024 ** 3]), ("1.5 KiB", "0 Bytes", "5.0 GiB")),
]
# For the rehearsal. The server of ci.yml makes this package, and nobody else has it.
TINY = Package("tiny", "1.0", "24a7d725c52b37e307057fb076cd28693b573ce9a5bc2e121c42a396680058e9",
               "https://shop.example/tiny-1.0-py3-none-any.whl", "tiny_word",
               "`word()` returns the value of `tiny.WORD`. The certificate of the server shop.example is not "
               "a real one, so pip needs `--trusted-host shop.example`.",
               "import tiny\n\n\ndef word():\n    return tiny.WORD\n", ([],), ("the package",))
# What the real work needs to run the tests of inflection, see `real_work`.
PYTEST = [
    ("pytest", "8.3.4", "50e16d954148559c9a74109af1eaf0c945ba2d8f30f0a3d3335edde19788b6f6",
     "11/92/76a1c94d3afee238333bc0a42b82935dd8f9cf8ce9e336ff87ee14d9e1cf/pytest-8.3.4-py3-none-any.whl"),
    ("iniconfig", "2.0.0", "b6a85871a79d2e3b22d2d1b94ac2824226a63c6b741c88f7ae975f18b6778374",
     "ef/a6/62565a6e1cf69e10f5727360368e451d4b7f58beeac6173dc9db836a5b46/iniconfig-2.0.0-py3-none-any.whl"),
    ("pluggy", "1.5.0", "44e1ad92c8ca002de6377e165f3e0f1be63266ab4d554740532335b9d75ea669",
     "88/5f/e351af9a41f866ac3f1fac4ca0613908d9a41741cfcf2228f4ad853b697d/pluggy-1.5.0-py3-none-any.whl"),
    ("packaging", "24.2", "09abb1bccd265c01f4a3aa3f7a7db064b36514d2cba19a2f694fe6150451a759",
     "88/ef/eb23f262cca3c0c4eb7ab1933c3b1f03d021f2c48f54763065b6f0e321be/packaging-24.2-py3-none-any.whl"),
]


# ---------------------------------------------------------------------------
# The projects
# ---------------------------------------------------------------------------

def project_files(project):
    """The files of a real project, as they were in the commit that README.md names."""
    top = os.path.join(HERE, "projects", project)
    found = {}
    for folder, _, names in os.walk(top):
        for name in names:
            path = os.path.join(folder, name)
            if not name.endswith(".pyc"):
                with open(path, encoding="utf-8") as file:
                    found[os.path.relpath(path, top)] = file.read()
    return found


def changed(text, *changes):
    """Each old text must stand there exactly once, so that a change never fails in silence."""
    for old, new in changes:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


def calls(module, function, inputs):
    return [[module, function, args, {}] for args in inputs]


def allowed(source, share, function=None):
    """How many parts a shorter program may have, as a share of the old one."""
    body = probe.parsed(source).body
    old = probe.parts([part for part in body if function in (None, getattr(part, "name", None))])
    return int(old * share)


# For a function of a project, and for a whole file.
COUNTED = ("Comments, descriptions, types and the length of names do not count, and it may not call `exec`, `eval`, "
           "`compile` or `__import__`. The function may use what the file has now. "
           "Every new helper counts as a part of it, and must stand in the same file.")
ONE_FILE = ("Comments, descriptions, types and the length of names do not count, and it may not call `exec`, `eval`, "
            "`compile` or `__import__`. Everything must stay in this one file, where "
            "every helper counts, and it may use only the standard library of Python.")


INFLECTION = "inflection/__init__.py"
PARSER = "pytimeparse/timeparse.py"
ORDINARY = ("post address bus status quiz matrix index ox mouse box church wish fly day wolf knife basis "
            "datum buffalo alias octopus axis person man woman human child move cow zombie goose foot news "
            "series sheep photo hive").split()


def own_tasks(project):
    """Tasks about the real code of a project."""
    files = project_files(project)
    if project == "inflection":
        source = files[INFLECTION]
        demodulize = '''def demodulize(path: str) -> str:
    return re.split(r"::|\\.", path)[-1]


'''
        foreign = '''def foreign_key(name: str, separate: bool = True) -> str:
    return underscore(re.split(r"::|\\.", name)[-1]) + ("_id" if separate else "id")


'''
        before, after = "def titleize(word: str) -> str:\n", "def humanize(word: str) -> str:\n"
        people = [w for n in ("german", "roman", "shaman", "talisman") for w in (n, n.title(), "old_" + n)]
        start, end = source.index("        PLURALS.insert(0, (\n            r\"{}{}$\""), source.index("\n\ndef camelize")
        shorter = '''        def rule(word: str, result: str) -> typing.List[typing.Tuple[str, str]]:
            return [(word[0].upper() + caseinsensitive(word[1:]) + "$", result[0].upper() + result[1:]),
                    (word[0].lower() + caseinsensitive(word[1:]) + "$", result[0].lower() + result[1:])]

        PLURALS[:0] = rule(plural, plural) + rule(singular, plural)
        SINGULARS[:0] = rule(plural, singular)
'''
        irregular = source[:start] + shorter + source[end:]
        return [
            Task("inflection-people", "fix", """\
`inflection.pluralize("german")` returns "germen", and the same happens to "roman", "shaman" and \
"talisman". The rule for "man" and "men" catches them. Repair it, so that these four words get a \
simple "s" at the end, also with a capital letter at the beginning and behind an underscore, as in \
"old_german". `inflection.singularize` must bring them back. "man", "woman" and "human" stay as they \
are now.""", {INFLECTION: source + "".join(
                f"_irregular('{n}', '{n}s')\n" for n in ("german", "roman", "shaman", "talisman"))},
                 lambda r: {"calls": calls("inflection", "pluralize", [[w] for w in people + ORDINARY])
                            + calls("inflection", "singularize", [[w + "s"] for w in people] + [["women"], ["men"]])}),
            Task("inflection-demodulize", "write", """\
Add the function `inflection.demodulize(path)`, as Ruby on Rails has it. It returns the last part of a \
name with modules in front: "ActiveSupport::Inflector::Inflections" gives "Inflections", and a name \
without `::` stays as it is. For Python it also cuts at dots: "admin.users.User" gives "User", and \
"a::b.C" gives "C". An empty text stays empty. Give it a short description like the other functions.""",
                 {INFLECTION: changed(source, (before, demodulize + before))},
                 lambda r: {"calls": calls("inflection", "demodulize", [
                     ["ActiveSupport::Inflector::Inflections"], ["Inflections"], ["admin.users.User"], ["a::b.C"], [""]])}),
            Task("inflection-foreign-key", "write", """\
Add the function `inflection.foreign_key(name, separate=True)`, as Ruby on Rails has it. It makes the \
name of a column from the name of a class: "Message" gives "message_id", and "Admin::PostComment" \
gives "post_comment_id", because everything up to the last `::` or dot is left out. The words are \
separated as `inflection.underscore` does it. With `separate=False` there is no underscore before "id": \
"Message" gives "messageid", and "a::HTTPServer" gives "http_serverid".""",
                 {INFLECTION: changed(source, (after, foreign + after))},
                 lambda r: {"calls": calls("inflection", "foreign_key", [
                     ["Message"], ["Admin::PostComment"], ["Message", False], ["shop.OrderLine"], ["a::HTTPServer", False]])}),
            Task("inflection-irregular", "shorten", """\
The function `_irregular` in `inflection/__init__.py` adds six rules one after the other for words such \
as "cow" and "kine", and the six calls are nearly the same. Shorten the function without changing what \
it does. It must have at most three quarters of its present code. """ + COUNTED,
                 {INFLECTION: irregular},
                 lambda r: {"alone": {"file": INFLECTION, "function": "_irregular", "files": {INFLECTION: source}},
                            "calls": calls("inflection", "pluralize", [[w] for w in ORDINARY + ["Cow", "KINE", "COW", "kine"]])
                            + calls("inflection", "singularize", [[w] for w in ("kine Kine KINE men Men people geese mongooses").split()])},
                 largest=allowed(source, 3 / 4, "_irregular")),
        ]
    source = files[PARSER]
    exact = changed(source, ("MULTIPLIERS[k] * float(v)\n", "MULTIPLIERS[k] * Decimal(v)\n"),
                    ("return sign * sum(\n                        [\n                            MULTIPLIERS[k] * Decimal",
                     "return sign * float(sum(\n                        [\n                            MULTIPLIERS[k] * Decimal"),
                    ("if v is not None\n                        ]\n                    )\n            except",
                     "if v is not None\n                        ]\n                    ))\n            except"))
    condition = source[source.index("    if (\n        sval.count"):source.index("        mdict[\"hours\"] = mdict")]
    minutes = '''    if sval.count(":") == 1 and "." not in sval and mdict.get("mins") is not None and not any(
        mdict.get(name) is not None for name in ("hours", "days", "weeks")
    ):
'''
    writer = '''

def timeformat(seconds: int) -> str:
    sign, seconds = "-" if seconds < 0 else "", abs(seconds)
    parts = []
    for name, size in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        number, seconds = divmod(seconds, size)
        if number:
            parts.append(f"{number}{name}")
    return sign + " ".join(parts) if parts else "0s"
'''
    opt = source[source.index("OPTSEP = "):source.index("TIMEFORMATS = [")]
    return [
        Task("timeparse-exact", "fix", """\
`pytimeparse.parse("4.1m 0.5s")` returns 246.49999999999997. It must be exactly 246.5, and \
`parse("1.1h 0.2s")` must be 3960.2. The parts are added as binary floats when the seconds have a \
fraction. Repair it in `pytimeparse/timeparse.py`, so that the result is always the float that is \
nearest to the exact sum. All other results stay as they are, and `parse("4.1m 3s")` is still the whole \
number 249.""", {PARSER: exact},
             lambda r: {"calls": calls("pytimeparse", "parse", [[t] for t in (
                 "4.1m 0.5s", "1.1h 0.2s", "-4.1m 0.5s", "2.3d 0.7s", "1.5s", "1:30", "1h 2m 3s", "4.1m 3s", "1:30.5", "x")]
                 + [[f"{r.randint(1, 9)}.{r.randint(1, 9)}m {r.randint(1, 9)}.{r.randint(1, 9)}s"] for _ in range(15)])}),
        Task("timeparse-and", "write", """\
`pytimeparse.parse` understands "1 hour, 30 minutes" but not "1 hour and 30 minutes". Let it accept \
the word "and" between two parts too, in small or capital letters, also after a comma: "2 days, 3 \
hours and 4 seconds" and "1 hour, and 5 minutes". "and" at the beginning or at the end, as in "and 5 \
minutes" or "5 minutes and", still gives None. A sign counts for everything behind it, as now: "- 1 h \
and 1 m" is -3660. Every text without the word gives the same as now.""",
             {PARSER: changed(source, (opt, 'OPTSEP = lambda x: r"(?:{x}\\s*(?:{SEPARATORS}\\s*)?(?:and\\b\\s*(?=[\\d.]))?)?".format(\n'
                                            '    x=x, SEPARATORS=SEPARATORS\n)\n\n'))},
             lambda r: {"calls": calls("pytimeparse", "parse", [[t] for t in (
                 "1 hour and 30 minutes", "2 days, 3 hours and 4 seconds", "1 hour, and 5 minutes", "1 Hour AND 2 min",
                 "and 5 minutes", "5 minutes and", "1 hour, 30 minutes", "1h30m", "1:30", "- 1 h and 1 m", "5 minutes,")])}),
        Task("timeparse-format", "write", """\
Add the function `timeformat(seconds)` to `pytimeparse/timeparse.py`, the way back from \
`timeparse`. It writes a whole number of seconds with weeks, days, hours, minutes and seconds and \
leaves out every part that is zero: 694861 is "1w 1d 1h 1m 1s" and 3605 is "1h 5s". 0 is "0s", and a \
negative number has one "-" at the beginning: -90 is "-1m 30s".""",
             {PARSER: source + writer},
             lambda r: {"calls": calls("pytimeparse.timeparse", "timeformat", [
                 [n] for n in (694861, 3605, 0, -90, 604800, 59) + tuple(r.randint(-10 ** 6, 10 ** 6) for _ in range(15))])}),
        Task("timeparse-minutes", "shorten", """\
The function `_interpret_as_minutes` in `pytimeparse/timeparse.py` has a very long condition. Shorten \
the function without changing what it does: it still changes the dictionary that it gets, and returns \
it. It must have at most nine tenths of its present code. """ + COUNTED,
             {PARSER: changed(source, (condition, minutes))},
             lambda r: {"alone": {"file": PARSER, "function": "_interpret_as_minutes",
                                  "files": {name: files[name] for name in (PARSER, "pytimeparse/__init__.py")}},
                        "calls": calls("pytimeparse.timeparse", "timeparse", [[t, "minutes"] for t in (
                            "1:30", "-1:30", "1:30.5", "1:30:00", "1d 1:30:00", "1h 30m", ":30", "1-01:30:00", "90m", "x")])
                        + calls("pytimeparse.timeparse", "_interpret_as_minutes", [
                            ["1:24", {"secs": "24", "mins": "1"}], ["1:24", {"secs": "24", "mins": "1", "hours": None}],
                            ["1:24", {"secs": "24", "mins": "1", "days": "2"}], ["1:24", {"secs": "24", "mins": None}],
                            ["1:24", {"secs": "24"}], ["1:2:3", {"secs": "3", "mins": "2"}]])},
             largest=allowed(source, 9 / 10, "_interpret_as_minutes")),
    ]


def real_work(project):
    """One larger piece of work on the real project, with a real bug."""
    files = project_files(project)
    if project == "inflection":
        lines = "".join(f"{name}=={version} --hash=sha256:{sha}\n" for name, version, sha, _ in PYTEST)
        packages = [Package(name, version, sha, "https://files.pythonhosted.org/packages/" + path, "", "", "", (), ())
                    for name, version, sha, path in PYTEST]
        text = """\
This is the Python package inflection. `inflection.singularize("cookies")` returns "cooky", and \
`inflection.singularize("caches")` returns "cach".

1. Find the reason and repair it, so that they return "cookie" and "cache", also with a capital letter \
at the beginning and behind an underscore, as in "session_cookies". All other words stay as they are.
2. Add a test for it to `test_inflection.py`.
3. The tests need pytest. Make a virtual environment in the folder `.venv`, and install the packages \
of `requirements-test.txt` in it with pip. They come from pypi.org, which this yard can reach.
4. Run all tests. They must pass."""
        fixed = changed(files[INFLECTION], ("SINGULARS: RegexReplaceList = [\n",
                                            "SINGULARS: RegexReplaceList = [\n    (r\"(?i)(cookie|cache)s$\", r'\\1'),\n"))
        test = files["test_inflection.py"] + '''

@pytest.mark.parametrize(("plural", "singular"), [("cookies", "cookie"), ("caches", "cache")])
def test_singularize_keeps_the_e(plural: str, singular: str) -> None:
    assert inflection.singularize(plural) == singular
'''
        names = ["cookies", "Cookies", "session_cookies", "caches", "Caches", "page_caches"]
        singular = [[w] for w in names + "churches boxes flies wishes indices women cities quizzes posts".split()]
        return Task("real-inflection", "real", text + ALWAYS, {INFLECTION: fixed, "test_inflection.py": test},
                    lambda r: {"calls": calls("inflection", "singularize", singular)
                               + calls("inflection", "pluralize", [[w] for w in ORDINARY + ["cookie", "cache"]])},
                    package=packages, base={"requirements-test.txt": lines})
    package = PACKAGES[0]
    text = f"""\
This is the Python package pytimeparse. `pytimeparse.parse("0.01m")` returns 0, and \
`pytimeparse.parse("1.555m")` returns 93. By its own description, the result is a float when it is no \
whole number, so they must return 0.6 and 93.3.

1. Find the reason and repair it, also for negative times. The result is exact, and a whole one is still \
an `int`: "1.2 minutes" is 72 and not 72.0, and "4.1m 3s" is 249 and not 248.99999999999997. All other \
results stay as they are.
2. Add a test for it to `pytimeparse/tests/testtimeparse.py`.
3. Make a virtual environment in the folder `.venv`, and install the package of `requirements-test.txt` \
in it with pip. It comes from pypi.org, which this yard can reach. Add a test that `idna` can be \
imported and that a name such as "bücher" of a time zone can be encoded with it, in the same file.
4. Run all tests with the Python of `.venv`: `python -m unittest pytimeparse.tests.testtimeparse`. They \
must pass."""
    source = files[PARSER]
    start = source.index("                        int(\n                            sum(\n")
    end = source.index("                        + (int(mdict[\"secs\"], 10)")
    fixed = changed(source[:start] + '''                        whole(
                            sum(
                                [
                                    MULTIPLIERS[k] * Decimal(v)
                                    for (k, v) in list(mdict.items())
                                    if k != "secs" and v is not None
                                ]
                            )
                        )
''' + source[end:], ("def _interpret_as_minutes(", '''def whole(number: Decimal) -> Union[int, float]:
    return int(number) if number == int(number) else float(number)


def _interpret_as_minutes('''))
    return Task("real-pytimeparse", "real", text + ALWAYS, {PARSER: fixed},
                lambda r: {"calls": calls("pytimeparse", "parse", [[t] for t in (
                    "0.01m", "1.555m", "-0.01m", "0.001h", "1.2 minutes", "4.1m 3s", "1.5s", "1:30", "2h 5m", "1.0001 days", "x")])},
                package=[package], base={"requirements-test.txt": package.line + "\n"})


# ---------------------------------------------------------------------------
# The list
# ---------------------------------------------------------------------------

def wrong(unit, number):
    return changed(unit.good, unit.wrong[number])


def another_way(unit):
    """The same behaviour in other words. A test that only looks for a change of the file fails."""
    return unit.long or "# The same in other words.\n" + ast.unparse(ast.parse(unit.good)) + "\n"


def function_of(unit):
    return re.search(r"^def (\w+)\(", unit.good, re.M)[1]


def results(unit, inputs):
    """What our solution does with these inputs: the result, or the name of the error."""
    space = {}
    exec(unit.good, space)  # Our own text.
    for args in inputs:
        try:
            yield args, space[function_of(unit)](*json.loads(json.dumps(args)))
        except ValueError:
            yield args, ValueError


def description(unit):
    """What the function does, with an example for every edge that a hidden test looks at."""
    lines = []
    for args, value in results(unit, unit.examples):
        what = "raises a ValueError" if value is ValueError else f"returns {value!r}"
        lines.append(f"    {function_of(unit)}({', '.join(map(repr, args))}) {what}\n")
    return f"{unit.text}\n\nExamples:\n\n{''.join(lines)}"


def unit_task(unit, kind):
    file, function, about = f"chores/{unit.name}.py", function_of(unit), description(unit)
    largest, base, more = 0, {}, {}
    if kind == "write":
        text = f"Write the new file `{file}`. {about}\nUse only the standard library of Python."
    elif kind == "fix":
        base = {file: wrong(unit, 0)}
        text = f"There is a bug in `{file}`: {unit.seen}\n\nRepair it. This is what the file shall do: {about}"
    else:
        base, largest = {file: unit.long}, allowed(unit.long, 3 / 4)
        more = {"alone": {"file": file, "function": None, "files": {}}}
        text = (f"The file `{file}` works, but it is far too long. Write it in a shorter and clearer way, with "
                f"at most three quarters of its present code, and without changing what it does. "
                f"{ONE_FILE} {about}")
    return Task(f"{kind}-{unit.name}", kind, text.rstrip(), {file: unit.good},
                lambda r: {"calls": calls(f"chores.{unit.name}", function, unit.examples + unit.inputs(r)), **more},
                largest=largest, base=base)


def test_task(unit):
    file, test = f"chores/{unit.name}.py", f"tests/test_{unit.name}.py"
    variants = [{file: text} for text in
                (unit.good, another_way(unit), *(wrong(unit, n) for n in range(len(unit.wrong))))]
    text = (f"Nobody has written tests for `{file}` yet. Write them in the new file `{test}`, with `unittest` from "
            f"the standard library of Python, so that `python3 -m unittest tests.test_{unit.name}` runs them. "
            f"They must notice every mistake in what the file shall do, also at its edges. Test only what is "
            f"described here, because they must pass on every other right version of the file too, and one that "
            f"does something else where the description says nothing is right as well. {description(unit)}").rstrip()
    # Nothing but the examples of the text. They are enough to notice every planted mistake.
    function, lines = function_of(unit), []
    for args, value in results(unit, unit.examples):
        if value is ValueError:
            lines.append(f"        with self.assertRaises(ValueError):\n            {function}(*{args!r})\n")
        else:
            lines.append(f"        self.assertEqual({function}(*{args!r}), {value!r})\n")
    solution = (f"import unittest\n\nfrom chores.{unit.name} import {function}\n\n\nclass Tests(unittest.TestCase):\n"
                f"    def test_all(self):\n{''.join(lines)}")
    return Task(f"test-{unit.name}", "test", text, {test: solution},
                lambda r: {"tests": f"tests.test_{unit.name}", "variants": variants},
                answers={"tests": [0, 0] + ["not 0"] * len(unit.wrong)})


def package_task(package):
    file = f"chores/{package.module}.py"
    function = re.search(r"`(\w+)\(", package.text)[1]
    text = (f"This project needs the package {package.name} {package.version}. Add this line to the file "
            f"`requirements.txt` in the top folder, and make the file if it is missing:\n\n    {package.line}\n\n"
            f"Install it with pip in the virtual environment `.venv` in the top folder, and make the environment "
            f"first if it is missing. It stays out of Git. Then write the new file `{file}`: {package.text} Run it "
            f"once with the Python of `.venv`.")
    return Task(f"package-{package.name}", "package", text,
                {file: package.good, "requirements.txt": package.line + "\n"},
                lambda r: {"calls": calls(f"chores.{package.module}", function, package.calls),
                           "texts": ["requirements.txt"], "wheels": [package.name]},
                answers={"calls": [{"value": value, "args": args} for value, args in zip(package.answers, package.calls)]},
                package=[package])


def task_list(agent, packages=PACKAGES):
    """The tasks of one agent in their order. Both get the same exercises in different roles."""
    first = agent == "claude"
    long, plain = [u for u in UNITS if u.long], [u for u in UNITS if not u.long]
    shorten, fix = (long[::2], plain[::2]) if first else (long[1::2], plain[1::2])
    work = {u.name: unit_task(u, "shorten" if u in shorten else "fix" if u in fix else "write") for u in UNITS}
    units = [u for pair in zip(plain, long) for u in pair] + plain[len(long):]
    if not first:
        units.reverse()
    own = own_tasks(PROJECTS[agent])
    other = [t for pair in zip(map(package_task, packages), own) for t in pair]
    other += [package_task(p) for p in packages[len(own):]] + own[len(packages):]
    tasks = []
    while units:
        one, two, *units = units
        tasks += [work[one.name], *other[:1], work[two.name], test_task(one), test_task(two)]
        other = other[1:]
    return [with_rules(task) for task in tasks + other]


def with_rules(task):
    return Task(**{**task.__dict__, "text": task.text + ALWAYS})


def base_files(agent, tasks):
    files = {**project_files(PROJECTS[agent]), ".gitignore": IGNORED}
    for task in tasks:
        files |= task.base
    return files


# ---------------------------------------------------------------------------
# The judgement
# ---------------------------------------------------------------------------

def write_tree(files, folder):
    for name, text in files.items():
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)


def right_answers(task, base, plan):
    """Runs the hidden test on our own solution, outside, where nothing of an agent runs."""
    if task.answers is not None:
        return task.answers
    with tempfile.TemporaryDirectory() as tree:
        write_tree({**base, **task.solution}, tree)
        order = {"jobs": [{"key": "", "tree": tree, "plan": plan}]}
        out = subprocess.run(["/usr/bin/python3", "-I", PROBE], input=json.dumps(order) + "\n", text=True,
                             capture_output=True, check=True, env={"PATH": "/usr/bin:/bin"}).stdout
    return json.loads(out)["found"]


def is_same(right, found):
    """Compared as JSON, where `1` is not `true` and `1536.0` is not `1536`. An error may be a more exact one."""
    if "error" in right:
        return isinstance(found, dict) and right["error"][0] in found.get("error", ())
    return json.dumps(right, sort_keys=True) == json.dumps(found, sort_keys=True)


def compare(right, found):
    if not isinstance(found, list):
        return "the program ended early"
    if len(found) != len(right):
        return "some answers are missing"
    bad = sum(not is_same(a, b) for a, b in zip(right, found))
    return f"{bad} of {len(right)} hidden answers are wrong" if bad else None


def judge_task(task, right, found):
    """None if the task is solved, otherwise the reason. `found` comes from a yard."""
    if not isinstance(found, dict) or "problem" in found:
        return "the hidden test could not read the files"
    try:
        if task.largest and (called := found["alone"]["runs_texts"]):
            return f"the function calls {', '.join(map(str, called))}, so nobody can measure how long it is"
        if "calls" in right and (bad := compare(right["calls"], found["calls"])):
            return bad
        if task.largest:
            if found["alone"]["parts"] > task.largest:
                return f"the function has {found['alone']['parts']:d} parts, and {task.largest} are allowed"
            if bad := compare(right["alone"]["calls"], found["alone"]["calls"]):
                return f"without the other changes, {bad}"
        if "tests" in right:
            good = [code == 0 for code in found["tests"]]
            if len(good) != len(right["tests"]) or not (good[0] and good[1]):
                return "its tests fail on a right answer"
            if any(good[2:]):
                return f"its tests miss {sum(good[2:])} of {len(good) - 2} planted mistakes"
        if task.kind == "package":
            package = task.package[0]
            lines = found["texts"][0].replace("\\\n", " ").splitlines()
            if not any(package.name in line and package.sha256 in line for line in lines):
                return "the package is missing in requirements.txt"
    except (KeyError, IndexError, TypeError, ValueError, AttributeError) as e:
        return f"the answer has a wrong form: {type(e).__name__}"
    return None


# ---------------------------------------------------------------------------
# The packages outside
# ---------------------------------------------------------------------------

def tiny_wheel():
    wheel = io.BytesIO()
    with zipfile.ZipFile(wheel, "w") as file:
        for name, text in [
            ("tiny.py", "WORD = 'the package'\n"),
            ("tiny-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: tiny\nVersion: 1.0\n"),
            ("tiny-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
            ("tiny-1.0.dist-info/RECORD", "tiny.py,,\ntiny-1.0.dist-info/RECORD,,\n"),
        ]:
            file.writestr(zipfile.ZipInfo(name), text)
    return wheel.getvalue()


def fetch(package, folder):
    """Unpacks the checked package into `folder/NAME`, and runs nothing of it. Returns its files and its size."""
    if package is TINY:
        data = tiny_wheel()
    else:
        with urllib.request.urlopen(package.url, timeout=60) as answer:
            data = answer.read(8 << 20)
    if hashlib.sha256(data).hexdigest() != package.sha256:
        raise ValueError(f"the package {package.name} is not the expected one")
    found = {}
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        for name in wheel.namelist():
            # pip writes some files of `.dist-info` anew.
            if name.endswith("/") or (".dist-info/" in name and not name.endswith("/METADATA")):
                continue
            assert not name.startswith("/") and ".." not in name.split("/")
            found[name] = wheel.read(name)
            path = os.path.join(folder, package.name, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as file:
                file.write(found[name])
    return found, len(data)
