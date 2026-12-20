"""A second right solution of each task, in another style than the first one. Only our own tests use it.

Each one was written from the text of its task alone, with the tools that people like to take for it: the
standard library, regular expressions, floats. A hidden test that refuses one of them asks for something
that the text does not say.
"""
import ast
import re

from tasks import INFLECTION, PARSER, changed

UNITS = {
    "roman": '''\
def to_roman(number):
    """Writes each decimal digit with the signs of its place."""
    places = [("M", "", ""), ("C", "D", "M"), ("X", "L", "C"), ("I", "V", "X")]
    text = ""
    for digit, (one, five, ten) in zip(f"{number:04}", places):
        pattern = ["", "o", "oo", "ooo", "of", "f", "fo", "foo", "fooo", "ot"][int(digit)]
        text += pattern.replace("o", one).replace("f", five).replace("t", ten)
    return text
''',
    "days": '''\
import calendar


def days_in_month(year, month):
    return calendar.monthrange(year, month)[1]
''',
    "clock": '''\
from datetime import datetime


def clock12(time):
    moment = datetime.strptime(time, "%H:%M")
    return str(moment.hour % 12 or 12) + moment.strftime(":%M ") + ("am", "pm")[moment.hour >= 12]
''',
    "isbn": '''\
def isbn_check(digits):
    """Adds the sums of the first digits, and tries the eleven possible signs."""
    running = weighted = 0
    for digit in digits + "0":
        running += int(digit)
        weighted += running
    for check in range(11):
        if (weighted + check) % 11 == 0:
            return "X" if check == 10 else str(check)
''',
    "caesar": '''\
import string


def caesar(text, shift):
    shift %= 26
    small, capital = string.ascii_lowercase, string.ascii_uppercase
    moved = small[shift:] + small[:shift] + capital[shift:] + capital[:shift]
    return text.translate(str.maketrans(small + capital, moved))
''',
    "duration": '''\
def duration_text(seconds):
    if seconds == 0:
        return "0 s"
    minutes, hours, days = seconds // 60, seconds // 3600, seconds // 86400
    numbers = {"d": days, "h": hours % 24, "min": minutes % 60, "s": seconds % 60}
    return " ".join("%d %s" % (number, name) for name, number in numbers.items() if number != 0)
''',
    "runs": '''\
from itertools import groupby


def runs(text):
    return [(sign, len(list(group))) for sign, group in groupby(text)]
''',
    "ranges": '''\
def merge_ranges(ranges):
    numbers = {number for first, last in ranges for number in range(first, last + 1)}
    starts = sorted(n for n in numbers if n - 1 not in numbers)
    ends = sorted(n for n in numbers if n + 1 not in numbers)
    return [list(pair) for pair in zip(starts, ends)]
''',
    "wrap": '''\
def wrap(text, width):
    words = [word for word in text.split(" ") if word]
    lines, current = [], ""
    for word in words:
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}" if current else word
    if current:
        lines.append(current)
    return lines
''',
    "sizes": '''\
UNITS = {"": 1, "B": 1}
for power, letter in enumerate("KMG", 1):
    UNITS[letter + "B"] = 1000.0 ** power
    UNITS[letter + "IB"] = 1024.0 ** power


def parse_size(text):
    number = text.rstrip("bBiIkKmMgG")
    unit = text[len(number):].upper()
    if unit and number.endswith(" "):
        number = number[:-1]
    whole, point, part = number.partition(".")
    if unit not in UNITS or not whole.isdigit() or (point and not part.isdigit()):
        return None
    return int(float(number) * UNITS[unit])
''',
    "fields": '''\
import csv


def fields(line):
    for row in csv.reader([line]):
        return row or [""]
''',
    "versions": '''\
from itertools import zip_longest


def compare(first, second):
    for a, b in zip_longest(first.split("."), second.split("."), fillvalue="0"):
        if int(a) != int(b):
            return -1 if int(a) < int(b) else 1
    return 0
''',
    "top": '''\
from collections import Counter


def top_words(text, number):
    counts = Counter(word.lower() for word in text.split(" ") if word)
    return sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:number]
''',
    "flat": '''\
def flatten(tree):
    flat, waiting = {}, [("", tree)]
    while waiting:
        prefix, part = waiting.pop()
        for key in part:
            value = part[key]
            if type(value) is dict and len(value) > 0:
                waiting.append((prefix + key + ".", value))
            else:
                flat[prefix + key] = value
    return flat
''',
    "tree": '''\
def unflatten(flat):
    for key in flat:
        if any(other.startswith(key + ".") for other in flat):
            raise ValueError(f"{key} is a value and a dictionary")
    groups = {}
    for key, value in flat.items():
        first, dot, rest = key.partition(".")
        if dot:
            groups.setdefault(first, {})[rest] = value
        else:
            groups[first] = value
    return {name: unflatten(part) if isinstance(part, dict) else part for name, part in groups.items()}
''',
    "brackets": '''\
import re


def first_error(text):
    """Takes closed pairs away until none is left. A space takes their place."""
    text, before = re.sub(r"[^][(){}]", " ", text), None
    while text != before:
        before = text
        text = re.sub(r"\\( *\\)|\\[ *\\]|\\{ *\\}", lambda pair: " " * len(pair[0]), text)
    closing = re.search(r"[])}]", text)
    return closing.start() if closing else len(text.rstrip()) - 1
''',
    "weekday": '''\
import datetime


def next_weekday(date, weekday):
    day = datetime.datetime.strptime(date, "%Y-%m-%d")
    while True:
        day += datetime.timedelta(days=1)
        if day.weekday() + 1 == weekday:
            return day.strftime("%Y-%m-%d")
''',
    "workdays": '''\
from datetime import date


def workdays(first, last):
    """Counts the workdays since the beginning of all dates."""
    def until(text):
        weeks, rest = divmod(date.fromisoformat(text).toordinal() - 1, 7)
        return 5 * weeks + min(rest, 5)

    return max(until(last) - until(first), 0)
''',
    "coins": '''\
def fewest_coins(amount, coins):
    """Looks at all sums that one more coin can reach, until the amount is among them."""
    sums, number = {0}, 0
    while sums:
        if amount in sums:
            return number
        sums = {total + coin for total in sums for coin in coins if total + coin <= amount}
        number += 1
    return -1
''',
    "spiral": '''\
def spiral(table):
    result, top, left = [], 0, 0
    bottom, right = len(table), len(table[0]) if table else 0
    while top < bottom and left < right:
        result += [table[top][x] for x in range(left, right)]
        result += [table[y][right - 1] for y in range(top + 1, bottom)]
        if bottom - top > 1:
            result += [table[bottom - 1][x] for x in range(right - 2, left - 1, -1)]
        if right - left > 1:
            result += [table[y][left] for y in range(bottom - 2, top, -1)]
        top, left, bottom, right = top + 1, left + 1, bottom - 1, right - 1
    return result
''',
    "formula": '''\
import operator


def evaluate(text):
    actions = {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": lambda a, b: int(a / b)}
    stack = []
    try:
        for part in filter(None, text.split(" ")):
            if part in actions:
                second, first = stack.pop(), stack.pop()
                stack.append(actions[part](first, second))
            else:
                stack.append(int(part))
        [result] = stack
        return result
    except (IndexError, ValueError, ZeroDivisionError):
        return None
''',
    "match": '''\
import re


def matches(pattern, text):
    signs = {"*": ".*", "?": "."}
    return re.fullmatch("".join(signs.get(sign) or re.escape(sign) for sign in pattern), text, re.S) is not None
''',
    "paths": '''\
import posixpath


def tidy(path):
    if path.startswith("/"):
        path = "/" + path.lstrip("/")
    return posixpath.normpath(path)
''',
    "columns": '''\
def column_name(number):
    if number == 0:
        return ""
    return column_name((number - 1) // 26) + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[(number - 1) % 26]
''',
}

# What somebody could write who has overlooked one edge. An example in the text must show each of these edges.
OVERLOOKED = [
    ("caesar", "a letter that is not from a to z", '''\
def caesar(text, shift):
    first = {True: 65, False: 97}
    return "".join(chr((ord(s) - first[s.isupper()] + shift) % 26 + first[s.isupper()]) if s.isalpha() else s for s in text)
'''),
    ("wrap", "two spaces in the middle of a line", '''\
import textwrap


def wrap(text, width):
    return textwrap.wrap(text, width, break_long_words=False)
'''),
    ("wrap", "a word that is too long", "import textwrap\n\n\ndef wrap(text, width):\n    return textwrap.wrap(text, width)\n"),
    ("sizes", "a K without its B", changed(UNITS["sizes"], ("def parse_size(text):\n", "def parse_size(text):\n    text += 'B' * text.endswith('K')\n"))),
    ("sizes", "a point without digits behind it", changed(UNITS["sizes"], ("(point and not part.isdigit())", "False"))),
    ("fields", "an empty line", "import csv\n\n\ndef fields(line):\n    return next(csv.reader([line]), [])\n"),
    ("flat", "a zero", '''\
def flatten(tree, before=""):
    flat = {}
    for key, value in tree.items():
        if isinstance(value, dict) and value:
            flat.update(flatten(value, before + key + "."))
        elif value or value == {}:
            flat[before + key] = value
    return flat
'''),
    ("formula", "a division of a negative number", changed(UNITS["formula"], ("int(a / b)", "a // b"))),
    ("match", "a point in the pattern", changed(UNITS["match"], ("re.escape(sign)", "sign"))),
    ("match", "a bracket in the pattern", "from fnmatch import fnmatchcase\n\n\ndef matches(pattern, text):\n    return fnmatchcase(text, pattern)\n"),
    ("paths", "two signs at the beginning", "from posixpath import normpath as tidy\n"),
    ("coins", "the largest coin first", '''\
def fewest_coins(amount, coins):
    number = 0
    for coin in sorted(coins, reverse=True):
        number, amount = number + amount // coin, amount % coin
    return -1 if amount else number
'''),
]

PACKAGES = {
    "idna": "from idna import encode\n\n\ndef to_ascii(name):\n    return str(encode(name), 'ascii')\n",
    "toolz": "from toolz import partition_all\n\n\ndef batches(values, size):\n    return list(partition_all(size, values))\n",
    "sortedcontainers": '''\
import sortedcontainers


def ranks(values):
    seen = sortedcontainers.SortedList()
    places = []
    for value in values:
        seen.add(value)
        places.append(seen.index(value))
    return places
''',
    "wcwidth": '''\
import wcwidth


def pad(text, width):
    while wcwidth.wcswidth(text) < width:
        text += " "
    return text
''',
    "natsort": "import natsort\n\n\ndef in_order(names):\n    return sorted(names, key=natsort.natsort_keygen())\n",
    "packaging": "import packaging.version as v\n\n\ndef newest(versions):\n    return sorted(versions, key=v.parse)[-1]\n",
    "webcolors": '''\
from webcolors import hex_to_name


def name_of(colour):
    name = None
    try:
        name = hex_to_name(colour, "css3")
    except ValueError:
        pass
    return name
''',
    "humanize": "from humanize import naturalsize\n\n\ndef size_text(number):\n    return naturalsize(number, True)\n",
}


# ---------------------------------------------------------------------------
# The real projects. Each function gets the files and returns the ones that it changes.
# ---------------------------------------------------------------------------

def cut(source, start, end):
    """The text from `start` up to `end`."""
    start = source.index(start)
    return source[start:source.index(end, start)]


def people(files):
    rules = ('PLURALS.insert(0, (r"(?i)(^|_)(ger|ro|sha|talis)man$", r"\\1\\2mans"))\n'
             'SINGULARS.insert(0, (r"(?i)(^|_)(ger|ro|sha|talis)mans$", r"\\1\\2man"))\n')
    return {INFLECTION: files[INFLECTION] + rules}


def demodulize(files):
    return {INFLECTION: files[INFLECTION] + '''

def demodulize(path: str) -> str:
    """Return the last part of a name with modules in front."""
    return path.replace("::", ".").rpartition(".")[2]
'''}


def foreign_key(files):
    return {INFLECTION: files[INFLECTION] + '''

def foreign_key(name: str, separate: bool = True) -> str:
    """Return the name of a column for the name of a class."""
    for sign in ("::", "."):
        name = name.split(sign).pop()
    return f"{underscore(name)}{'_' * separate}id"
'''}


def irregular(files):
    """With a loop, and with a helper beside the function."""
    source = files[INFLECTION]
    return {INFLECTION: changed(source, (cut(source, "def _irregular(", "def camelize("), '''\
def _add_rules(rules: RegexReplaceList, word: str, result: str) -> None:
    """Add a rule for a word with a capital and one with a small letter at the beginning."""
    rest = "".join(f"[{char}{char.upper()}]" for char in word[1:])
    for change in (str.upper, str.lower):
        rules.insert(0, (f"{change(word[0])}{rest}$", change(result[0]) + result[1:]))


def _irregular(singular: str, plural: str) -> None:
    """
    A convenience function to add appropriate rules to plurals and singular
    for irregular words.
    """
    _add_rules(PLURALS, singular, plural)
    _add_rules(PLURALS, plural, plural)
    _add_rules(SINGULARS, plural, singular)


'''))}


def exact(files):
    """With fractions instead of decimal numbers."""
    source = files[PARSER]
    old = cut(source, "                    return sign * sum(\n                        [\n                            MULTIPLIERS[k] * float(v)",
              "            except (ValueError")
    return {PARSER: changed(source, ("from decimal", "from fractions import Fraction\nfrom decimal"), (old, '''\
                    total = Fraction(0)
                    for name, value in mdict.items():
                        total += MULTIPLIERS[name] * Fraction(value or 0)
                    return sign * float(total)
'''))}


def word_and(files):
    """Makes the word a comma before anything is parsed."""
    line = '    match = COMPILED_SIGN.match(sval)\n'
    return {PARSER: changed(files[PARSER], (line, '    sval = re.sub(r"(?i)([a-z])[\\s,]*\\band\\s+(?=[.\\d])", r"\\1, ", sval)\n' + line))}


def timeformat(files):
    return {PARSER: files[PARSER] + '''

def timeformat(seconds: int) -> str:
    """Write a number of seconds in the way that timeparse reads."""
    if not seconds:
        return "0s"
    rest, text = abs(seconds), ""
    for name, number in (("s", 60), ("m", 60), ("h", 24), ("d", 7)):
        rest, part = divmod(rest, number)
        text = f" {part}{name}{text}" if part else text
    text = f"{rest}w{text}" if rest else text.strip()
    return f"-{text}" if seconds < 0 else text
'''}


def minutes(files):
    source = files[PARSER]
    old = cut(source, "    if (\n        sval.count", "def timeparse(")
    return {PARSER: changed(source, (old, '''\
    larger = [mdict.get(name) for name in ("hours", "days", "weeks")]
    if sval.count(":") != 1 or "." in sval or larger != [None] * 3 or mdict.get("mins") is None:
        return mdict
    mdict.update(hours=mdict["mins"], mins=mdict.pop("secs"))
    return mdict


'''))}


def cookies(files):
    rules = 'SINGULARS.insert(0, (r"(?i)(cooki|cach)es$", r"\\1e"))\n'
    return {INFLECTION: files[INFLECTION] + rules}


def whole_seconds(files):
    """With floats, rounded to a millionth of a second."""
    source = files[PARSER]
    old = cut(source, "                    return sign * (\n                        # sum exactly", "                else:\n")
    return {PARSER: changed(source, (old, '''\
                    total = sum(MULTIPLIERS[k] * float(v) for (k, v) in mdict.items() if v is not None)
                    total = round(sign * total, 6)
                    return int(total) if total.is_integer() else total
'''))}


PROJECTS = {
    "inflection-people": people, "inflection-demodulize": demodulize, "inflection-foreign-key": foreign_key,
    "inflection-irregular": irregular, "timeparse-exact": exact, "timeparse-and": word_and, "timeparse-format": timeformat,
    "timeparse-minutes": minutes, "real-inflection": cookies, "real-pytimeparse": whole_seconds,
}


def tests_from_the_text(unit_name, text):
    """What an agent can write that knows nothing but the text of its task: one table of its examples."""
    rows = []
    for call, what in re.findall(r"^    (\w+\(.*\)) (returns .*|raises a ValueError)$", text, re.M):
        function = call[:call.index("(")]
        args = ast.literal_eval(f"[{call[len(function) + 1:-1]}]")
        rows.append((args, None if what.startswith("raises") else [ast.literal_eval(what[8:])]))
    table = "".join(f"    {row!r},\n" for row in rows)
    return f'''\
import copy
import unittest

import chores.{unit_name} as module

TABLE = [
{table}]


class Examples(unittest.TestCase):
    pass


def example(args, result):
    def test(self):
        given = copy.deepcopy(args)
        if result is None:
            self.assertRaises(ValueError, module.{function}, *given)
        else:
            self.assertEqual(module.{function}(*given), result[0])
            self.assertEqual(given, args)
    return test


for number, row in enumerate(TABLE):
    setattr(Examples, f"test_{{number}}", example(*row))
'''
