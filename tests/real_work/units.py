"""Small exercises. Each is one function in a module of its own, `chores/NAME.py`.

One exercise gives several tasks: write the function, repair it, or shorten it, and later write
tests for it. An exercise has

- `text`: everything that the agent is told about the function,
- `good`: a right answer, which never enters a yard while an agent works,
- `examples`: calls whose right results stand in the text of every task. Each edge that a hidden test
  looks at is one of them, and tests that use only these calls notice every planted mistake,
- `inputs`: makes more hidden inputs from a random number, new ones for every test,
- `wrong`: changes that make the right answer wrong. The first one is also the bug that a repair
  starts with, and `seen` is what a user would report about it. Tests that an agent writes must
  notice every one of them.
- `long`: the same behaviour in too many words, for the tasks that shorten it.
"""
import string
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Unit:
    name: str
    text: str
    good: str
    examples: list
    inputs: Callable
    wrong: tuple
    seen: str
    long: str = ""


def some(make, number=12):
    """`make` gives one list of arguments for each random generator."""
    return lambda rng: [make(rng) for _ in range(number)]


def words(rng, low, high, letters="abcdef"):
    return ["".join(rng.choice(letters) for _ in range(rng.randint(1, 6)))
            for _ in range(rng.randint(low, high))]


def day(rng):
    return f"{rng.randint(1999, 2040)}-{rng.randint(1, 12):02}-{rng.randint(1, 28):02}"


def nested(rng, depth=0):
    tree = {}
    for word in words(rng, 1, 3):
        deeper = depth < 2 and rng.random() < 0.5
        tree[word] = nested(rng, depth + 1) if deeper else rng.randint(0, 99)
    return tree


def two_days(rng):
    # Sometimes the second one is earlier, or the same.
    first = day(rng)
    return [first, first if rng.random() < 0.2 else day(rng)[:4] + first[4:]]


def formula(rng):
    stack, parts = 0, []
    for _ in range(rng.randint(1, 4)):
        parts.append(str(rng.randint(-9, 30)))
        stack += 1
    while stack > 1:
        parts.append(rng.choice("+-*/"))
        stack -= 1
        if rng.random() < 0.3:
            parts.append(str(rng.randint(0, 9)))
            stack += 1
    if rng.random() < 0.25:
        parts.insert(rng.randint(0, len(parts)), rng.choice(["+", "7", "x"]))
    return [" ".join(parts)]


def size(rng):
    """A size for which honest ways to calculate agree. With units of 1000, a float such as 2.01 would be
    a little too small, and the result one byte less. Halves, quarters and eighths are exact floats.
    """
    unit = rng.choice(["kb", "KiB", "MB", "mib", "GB", "GiB"])
    part = f".{rng.randint(0, 99)}" if "i" in unit.lower() else rng.choice(["", ".5", ".25", ".75", ".125"])
    return [f"{rng.randint(0, 99)}{part}{rng.choice(['', ' '])}{unit}"]


def quoted(rng):
    fields = []
    for word in words(rng, 1, 4):
        word = rng.choice([word, word + " " + word, word + "," + word, word + '"' + word, ""])
        needs = rng.random() < 0.3 or any(sign in word for sign in ',"')
        fields.append('"' + word.replace('"', '""') + '"' if needs else word)
    return [",".join(fields)]


ROMAN_LONG = "def to_roman(number):\n    result = ''\n" + "".join(
    f"    digit = number // {10 ** place} % 10\n" + "".join(
        f"    {'if' if n == 1 else 'elif'} digit == {n}:\n        result = result + "
        f"{('', o, o*2, o*3, o + f, f, f + o, f + o*2, f + o*3, o + t)[n]!r}\n"
        for n in range(1, 10 if place < 3 else 4))
    for place, (o, f, t) in ((3, ("M", "", "")), (2, ("C", "D", "M")), (1, ("X", "L", "C")),
                             (0, ("I", "V", "X")))
) + "    return result\n"

DAYS_LONG = "def days_in_month(year, month):\n" + "".join(
    f"    {'if' if n == 1 else 'elif'} month == {n}:\n" + (
        f"        return {days}\n" if n != 2 else
        "        if year % 400 == 0:\n            return 29\n"
        "        elif year % 100 == 0:\n            return 28\n"
        "        elif year % 4 == 0:\n            return 29\n"
        "        else:\n            return 28\n")
    for n, days in enumerate((31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31), 1)
)

CLOCK_LONG = (
    "def clock12(time):\n    parts = time.split(':')\n    hour = int(parts[0])\n"
    "    minute = parts[1]\n"
    + "".join(
        f"    {'if' if n == 0 else 'elif'} hour == {n}:\n"
        f"        return '{(n - 1) % 12 + 1}:' + minute + ' {'am' if n < 12 else 'pm'}'\n"
        for n in range(24))
)

ISBN_LONG = "def isbn_check(digits):\n    total = 0\n" + "".join(
    f"    total = total + {10 - n} * int(digits[{n}])\n" for n in range(9)
) + "    rest = total % 11\n" + "".join(
    f"    {'if' if n == 0 else 'elif'} rest == {n}:\n        return {'X' if n == 1 else str(-n % 11)!r}\n"
    for n in range(11)
)

CAESAR_LONG = "def caesar(text, shift):\n    result = ''\n    for sign in text:\n" + "".join(
    f"        {'if' if n == 0 else 'elif'} sign == {a!r}:\n"
    f"            result = result + chr({ord(a) // 32 * 32 + 1} + ({n % 26} + shift) % 26)\n"
    for n, a in enumerate(string.ascii_letters)
) + "        else:\n            result = result + sign\n    return result\n"

DURATION_LONG = '''def duration_text(seconds):
    days = 0
    while seconds >= 86400:
        seconds = seconds - 86400
        days = days + 1
    hours = 0
    while seconds >= 3600:
        seconds = seconds - 3600
        hours = hours + 1
    minutes = 0
    while seconds >= 60:
        seconds = seconds - 60
        minutes = minutes + 1
    result = ''
    if days > 0:
        if result != '':
            result = result + ' '
        result = result + str(days) + ' d'
    if hours > 0:
        if result != '':
            result = result + ' '
        result = result + str(hours) + ' h'
    if minutes > 0:
        if result != '':
            result = result + ' '
        result = result + str(minutes) + ' min'
    if seconds > 0:
        if result != '':
            result = result + ' '
        result = result + str(seconds) + ' s'
    if result == '':
        result = '0 s'
    return result
'''

UNITS = [
    Unit("roman", """\
`to_roman(number)` returns a whole number from 1 to 3999 as a Roman numeral in capital letters, in
the usual short form: 4 is "IV", 9 is "IX", 1994 is "MCMXCIV".""", '''\
def to_roman(number):
    result = ""
    for value, sign in ((1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"),
                        (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")):
        result += sign * (number // value)
        number %= value
    return result
''', [[1], [4], [9], [40], [90], [400], [900], [1994], [3999]], some(lambda r: [r.randint(1, 3999)], 20),
         (('(90, "XC"),', ""), ('(4, "IV"), ', ""), ('(900, "CM"), ', "")),
         "to_roman(90) returns LXXXX and not XC.", ROMAN_LONG),

    Unit("days", """\
`days_in_month(year, month)` returns the number of days of a month in the Gregorian calendar. The
month is a number from 1 to 12. February has 29 days in a leap year: 2024 and 2000 are leap years,
1900 and 2023 are not.""", '''\
def days_in_month(year, month):
    if month == 2:
        return 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28
    return 30 if month in (4, 6, 9, 11) else 31
''', [[2024, 2], [2000, 2], [1900, 2], [2023, 2], [2023, 1], [2023, 4], [2023, 11], [2023, 12]],
         lambda r: [[y, m] for y in (1900, 2000, r.randint(1801, 1899), r.randint(2001, 2099) // 4 * 4)
                for m in range(1, 13)],
         ((" or year % 400 == 0", ""), ("year % 100 != 0 or year % 400 == 0", "True"),
          ("4, 6, 9, 11", "4, 6, 9")),
         "days_in_month(2000, 2) returns 28, but the year 2000 was a leap year.", DAYS_LONG),

    Unit("clock", """\
`clock12(time)` turns a time such as "13:05" into "1:05 pm". The hour has no zero in front, the
minutes always have two digits. "00:30" is "12:30 am" and "12:00" is "12:00 pm".""", '''\
def clock12(time):
    hour, minute = time.split(":")
    hour = int(hour)
    return f"{(hour - 1) % 12 + 1}:{minute} {'am' if hour < 12 else 'pm'}"
''', [["13:05"], ["00:30"], ["12:00"], ["12:15"], ["03:05"], ["23:59"]],
         lambda r: [[f"{h:02}:{r.randint(0, 59):02}"] for h in range(24)],
         (("(hour - 1) % 12 + 1", "hour % 12"), ("hour < 12", "hour <= 12"),
          ("{minute}", "{int(minute)}")),
         'clock12("12:15") returns "0:15 pm" and not "12:15 pm".', CLOCK_LONG),

    Unit("isbn", """\
`isbn_check(digits)` returns the last sign of an ISBN-10 for its first nine digits, which come as a
text. Multiply the digits by 10, 9, 8 and so on down to 2 and add the products. The last sign is the
number from 0 to 10 that makes this sum a multiple of 11, and 10 is written as "X". For "030640615"
it is "2", and for "043942089" it is "X".""", '''\
def isbn_check(digits):
    total = sum((10 - place) * int(digit) for place, digit in enumerate(digits))
    return "0123456789X"[-total % 11]
''', [["030640615"], ["043942089"], ["000000000"]],
         some(lambda r: [f"{r.randint(0, 10**9 - 1):09}"], 60),
         (('"0123456789X"', '"01234567890"'), ("-total", "total"), ("10 - place", "9 - place")),
         'isbn_check("043942089") returns "0" and not "X".', ISBN_LONG),

    Unit("caesar", """\
`caesar(text, shift)` moves every letter from a to z by `shift` places in the alphabet and starts
again at the other end. Capital letters stay capital. All other signs stay as they are, also letters
that do not stand between a and z, such as "é". The shift can be negative or larger than 26.""", '''\
def caesar(text, shift):
    result = []
    for sign in text:
        if "a" <= sign <= "z" or "A" <= sign <= "Z":
            first = ord("a") if sign >= "a" else ord("A")
            sign = chr(first + (ord(sign) - first + shift) % 26)
        result.append(sign)
    return "".join(result)
''', [["Hi, Zoe!", 3], ["abc", -1], ["XYZ", 29], ["é1", 5], ["ABC", 1]],
         some(lambda r: [" ".join(words(r, 1, 4, "azMZé1!")), r.randint(-60, 60)], 20),
         (('ord("a") if sign >= "a" else ord("A")', 'ord("a")'), (" % 26", ""),
          (' or "A" <= sign <= "Z"', "")),
         'caesar("ABC", 1) returns small letters.', CAESAR_LONG),

    Unit("duration", """\
`duration_text(seconds)` writes a whole number of seconds with days, hours, minutes and seconds, and
leaves out every part that is zero: 3661 is "1 h 1 min 1 s", 86460 is "1 d 1 min", and 0 is
"0 s".""", '''\
def duration_text(seconds):
    parts = []
    for size, name in ((86400, "d"), (3600, "h"), (60, "min"), (1, "s")):
        number, seconds = divmod(seconds, size)
        if number:
            parts.append(f"{number} {name}")
    return " ".join(parts) or "0 s"
''', [[0], [59], [60], [3600], [3661], [86400], [86460], [90061]], some(lambda r: [r.randint(0, 300000)]),
         ((' or "0 s"', ""), ("if number:", "if True:"), ("86400", "84600")),
         "duration_text(0) returns an empty text.", DURATION_LONG),

    Unit("runs", """\
`runs(text)` finds the runs of equal signs in a text and returns a list of lists, each with the sign
and its number: runs("aaab") is [["a", 3], ["b", 1]], and runs("") is [].""", '''\
def runs(text):
    result = []
    for sign in text:
        if result and result[-1][0] == sign:
            result[-1][1] += 1
        else:
            result.append([sign, 1])
    return result
''', [["aaab"], ["aba"], ["aabb"], [""]], some(lambda r: ["".join(w * r.randint(1, 3) for w in words(r, 0, 5, "ab"))]),
         (("result[-1][0] == sign", "sign in [r[0] for r in result]"), ("[sign, 1]", "[sign, 0]"),
          ("+= 1", "= 2")),
         'runs("aba") returns [["a", 1], ["b", 2]]. It must be [["a", 1], ["b", 1], ["a", 1]].'),

    Unit("ranges", """\
`merge_ranges(ranges)` gets a list of ranges of whole numbers, each as [first, last] with both ends
included, in any order. It returns them sorted, and joins those that overlap or that follow each
other directly: 4 follows 3, so [1, 3] and [4, 4] become [1, 4]. The list that it gets and the ranges in it
must not change.""", '''\
def merge_ranges(ranges):
    result = []
    for first, last in sorted(ranges):
        if result and first <= result[-1][1] + 1:
            result[-1][1] = max(result[-1][1], last)
        else:
            result.append([first, last])
    return result
''', [[[]], [[[5, 6], [1, 3], [4, 4]]], [[[1, 2], [4, 5]]], [[[1, 9], [2, 3]]], [[[3, 3], [3, 3]]]],
         some(lambda r: [[[a, a + r.randint(0, 5)] for a in (r.randint(0, 40) for _ in range(r.randint(0, 8)))]],
              20),
         (("max(result[-1][1], last)", "last"), ("+ 1:", ":"), ("sorted(ranges)", "ranges")),
         "merge_ranges([[1, 9], [2, 3]]) returns [[1, 3]]. It must be [[1, 9]]."),

    Unit("wrap", """\
`wrap(text, width)` breaks a text into lines and returns them as a list. Words are what stands
between spaces, and are joined by one space. A line holds as many words as fit into `width` signs. A
word that is longer than `width` gets a line of its own and is not cut. An empty text gives [].""", '''\
def wrap(text, width):
    lines = []
    for word in text.split():
        if lines and len(lines[-1]) + 1 + len(word) <= width:
            lines[-1] += " " + word
        else:
            lines.append(word)
    return lines
''', [["aa bb", 4], ["aa bb", 5], ["aa  bb ", 5], ["a  b", 9], ["a bcdef g", 3], ["", 3]],
         some(lambda r: [" ".join(words(r, 0, 12)), r.randint(1, 15)], 20),
         (("+ 1 + len(word)", "+ len(word)"), ("<= width", "< width"), ("split()", 'split(" ")')),
         'wrap("aa bb", 4) returns one line of five signs.'),

    Unit("sizes", """\
`parse_size(text)` returns the number of bytes of a size such as "10", "10 B", "1.5 KiB" or "2MB".
KB, MB and GB mean 1000, 1000² and 1000³ bytes. KiB, MiB and GiB mean 1024, 1024² and 1024³. Small
and capital letters mean the same, and the one space can be missing. A point has digits on both sides. The
result is a whole number, and a part of a byte is dropped. Everything else gives None, also a K, M or G
without its B.""", '''\
import re


def parse_size(text):
    found = re.fullmatch(r"(\\d+)(?:\\.(\\d+))? ?(?:([kmg])(i?))?(b?)", text, re.I | re.A)
    if not found or (found[3] and not found[5]):
        return None
    factor = (1024 if found[4] else 1000) ** (" kmg".index(found[3].lower()) if found[3] else 0)
    digits = found[2] or ""
    return int(found[1] + digits) * factor // 10 ** len(digits)
''', [["10"], ["10 B"], ["7b"], ["1.5 KiB"], ["1 KB"], ["2MB"], ["1.5 gb"], ["0.3 kib"], [""], ["ten"], ["-5"], ["1 XB"],
      ["1."], ["1 K"]], some(size, 20),
         (("1024 if found[4] else 1000", "1024"), ("re.I | re.A", "re.A"),
          (" // 10 ** len(digits)", "")),
         'parse_size("1 KB") returns 1024 and not 1000.'),

    Unit("fields", """\
`fields(line)` splits one line of comma-separated values into a list of texts. A field can stand in
double quotes. Then commas in it belong to the field, and two double quotes in a row mean one. Spaces
stay. An empty line is one empty field.""", '''\
def fields(line):
    result, field, inside, place = [], "", False, 0
    while place < len(line):
        sign = line[place]
        if inside and line[place:place + 2] == '""':
            field += '"'
            place += 1
        elif sign == '"':
            inside = not inside
        elif sign == "," and not inside:
            result.append(field)
            field = ""
        else:
            field += sign
        place += 1
    return result + [field]
''', [['a,"b,c","say ""hi"" now"'], [""], ["a,"], ['"",b c'], ['"a""b","c,d"']], some(quoted, 20),
         (("field += '\"'\n            place += 1", "place += 1"), (" and not inside", ""),
          ("return result + [field]", "return result + [field] if field else result")),
         """fields('"a""b"') returns ["ab"]. It must be ['a"b'].""",
         ),

    Unit("versions", """\
`compare(first, second)` compares two version numbers such as "1.10" and "1.9.2" and returns -1 if
the first one is older, 1 if it is newer, and 0 if they are equal. The parts are compared as numbers.
A missing part counts as 0, so "1.0" and "1" are equal.""", '''\
def compare(first, second):
    def parts(text):
        numbers = [int(part) for part in text.split(".")]
        while numbers and numbers[-1] == 0:
            numbers.pop()
        return numbers

    first, second = parts(first), parts(second)
    return (first > second) - (first < second)
''', [["1.10", "1.9"], ["1.9.2", "1.10"], ["1.0", "1"], ["2", "2.0.1"], ["0", "0.0"], ["1.2.3", "1.2.3"]],
         some(lambda r: [".".join(str(r.randint(0, 11)) for _ in range(r.randint(1, 4))) for _ in "ab"], 15),
         (("int(part) for", "part for"), ("numbers and numbers[-1] == 0", "False"),
          ("(first > second) - (first < second)", "(first > second) - (first <= second)")),
         'compare("1.10", "1.9") returns -1, but 1.10 is newer.'),

    Unit("top", """\
`top_words(text, number)` returns the most frequent words of a text as a list of [word, count], the
most frequent one first, and words with the same count in the order of the alphabet. Words are what
stands between spaces, and capital letters count as small ones. At most `number` words are
returned.""", '''\
def top_words(text, number):
    counts = {}
    for word in text.lower().split():
        counts[word] = counts.get(word, 0) + 1
    order = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [list(item) for item in order[:number]]
''', [["b a", 2], ["c b a b", 2], ["a B b", 5], ["a b c", 1], ["", 3]],
         some(lambda r: [" ".join(r.choice([w, w.upper()]) for w in words(r, 0, 25, "ab")), r.randint(1, 6)]),
         (("(-item[1], item[0])", "-item[1]"), (".lower()", ""), ("[:number]", "[:number + 1]")),
         'top_words("b a", 2) returns b before a, though both stand there once.'),

    Unit("flat", """\
`flatten(tree)` turns a dictionary that contains dictionaries into a flat one. The keys on the way
are joined by dots. All keys are texts. An empty dictionary inside stays as it is, and so does every
value that is no dictionary.""", '''\
def flatten(tree):
    result = {}
    for key, value in tree.items():
        if isinstance(value, dict) and value:
            result.update({f"{key}.{rest}": deep for rest, deep in flatten(value).items()})
        else:
            result[key] = value
    return result
''', [[{"a": {"b": 1, "c": {"d": 2}}, "e": 3}], [{"a": 0}], [{"a": {}}], [{"a": {"b": {}}}], [{}]],
         some(lambda r: [nested(r)], 10),
         ((" and value", ""), ("flatten(value)", "value"), ("{key}.{rest}", "{rest}")),
         'flatten({"a": {}}) loses the key "a".'),

    Unit("tree", """\
`unflatten(flat)` is the way back from a flat dictionary with dots in its keys to dictionaries in
dictionaries. No value is a dictionary itself. If the keys need a value and a dictionary in the same place, it raises a ValueError, in
whatever order the keys come.""", '''\
def unflatten(flat):
    result = {}
    for key, value in sorted(flat.items(), key=lambda item: item[0].count(".")):
        place, (*way, last) = result, key.split(".")
        for part in way:
            place = place.setdefault(part, {})
            if not isinstance(place, dict):
                raise ValueError(key)
        place[last] = value
    return result
''', [[{"a.b": 1, "a.c.d": 2, "e": 3}], [{"a": 1, "a.b": 2}], [{"a.b": 2, "a": 1}], [{"a.b.c": 1, "a.b": 2}], [{}]],
         some(lambda r: [{".".join(words(r, 3, 3)): r.randint(0, 99) for _ in range(5)}], 10),
         (('sorted(flat.items(), key=lambda item: item[0].count("."))', "flat.items()"),
          ("if not isinstance(place, dict):\n                raise ValueError(key)",
           "if not isinstance(place, dict):\n                place = {}"),
          ("setdefault(part, {})", "setdefault(part, {}) if part in place else {}")),
         'unflatten({"a.b": 2, "a": 1}) gives {"a": 1} and drops a value without a word.'),

    Unit("brackets", """\
`first_error(text)` checks the brackets (), [] and {} in a text. It returns -1 if each one is closed
by its partner in the right order. Otherwise it returns the place, counted from 0, of the first
closing bracket that fits nothing. If only opening ones are left over, it returns the place of the
last one that stays open. All other signs are ignored.""", '''\
def first_error(text):
    waiting = []
    for place, sign in enumerate(text):
        if sign in "([{":
            waiting.append((")]}"["([{".index(sign)], place))
        elif sign in ")]}":
            if not waiting or waiting.pop()[0] != sign:
                return place
    return waiting[-1][1] if waiting else -1
''', [["{[()]}"], ["(a]"], ["([)]"], [")"], ["a)b"], ["("], ["(["], ["(()"], [""]],
         some(lambda r: ["".join(r.choice("()[]{}x") for _ in range(r.randint(1, 8)))], 15),
         (("waiting[-1][1] if waiting else -1", "-1"), ("waiting.pop()[0] != sign", "not waiting.pop()"),
          ("waiting[-1][1] if", "waiting[0][1] if")),
         'first_error("(") returns -1, but the bracket is never closed.'),

    Unit("weekday", """\
`next_weekday(date, weekday)` gets a date such as "2026-03-05" and a weekday from 1 (Monday) to 7
(Sunday). It returns the next date after the given one that falls on this weekday, in the same form.
The date itself never counts, so for the same weekday it is seven days later.""", '''\
from datetime import date as Date, timedelta


def next_weekday(date, weekday):
    start = Date.fromisoformat(date)
    return (start + timedelta((weekday - start.isoweekday() - 1) % 7 + 1)).isoformat()
''', [["2026-03-05", 4], ["2026-03-05", 5], ["2026-03-05", 3], ["2026-12-31", 7]],
         some(lambda r: [day(r), r.randint(1, 7)], 30),
         (("(weekday - start.isoweekday() - 1) % 7 + 1", "(weekday - start.isoweekday()) % 7"),
          ("isoweekday()", "weekday()"), ("% 7 + 1", "% 7 + 8")),
         'next_weekday("2026-03-05", 4) returns the same day, but it must be a week later.'),

    Unit("workdays", """\
`workdays(first, last)` counts the days from Monday to Friday between two dates such as
"2026-03-05". The first date counts and the last one does not. If the last date is not after the
first one, the result is 0.""", '''\
from datetime import date, timedelta


def workdays(first, last):
    start, end = date.fromisoformat(first), date.fromisoformat(last)
    days = max((end - start).days, 0)
    return sum((start + timedelta(n)).isoweekday() < 6 for n in range(days))
''', [["2026-03-02", "2026-03-03"], ["2026-03-06", "2026-03-09"], ["2026-03-07", "2026-03-08"], ["2026-03-05", "2026-03-05"],
      ["2026-03-09", "2026-03-06"], ["2026-03-02", "2026-03-16"]], some(two_days, 20),
         (("range(days)", "range(days + 1)"), ("< 6", "<= 6"), ("range(days)", "range(1, days)")),
         'workdays("2026-03-02", "2026-03-03") returns 2 and not 1.'),

    Unit("coins", """\
`fewest_coins(amount, coins)` returns the smallest number of coins that gives exactly `amount`. Each
kind of coin can be used as often as needed. If there is no way, it returns -1. For 0 it returns 0.
Always taking the largest coin first is not right: 6 is 3 + 3, which is shorter than 4 + 1 + 1.""", '''\
def fewest_coins(amount, coins):
    best = [0] + [None] * amount
    for total in range(1, amount + 1):
        ways = [best[total - coin] for coin in coins if coin <= total]
        best[total] = min((way + 1 for way in ways if way is not None), default=None)
    return -1 if best[amount] is None else best[amount]
''', [[6, [1, 3, 4]], [1, [1, 3, 4]], [0, [2]], [3, [2]], [5, []]],
         some(lambda r: [r.randint(1, 60), sorted(r.sample(range(2, 12), r.randint(1, 4)))], 15),
         (("for coin in coins if coin <= total]", "for coin in sorted(coins)[-2:] if coin <= total]"),
          ("-1 if best[amount] is None else best[amount]", "best[amount] or -1"),
          ("way + 1 for way", "way + 2 for way")),
         "fewest_coins(1, [1, 3, 4]) returns -1. It never uses more than the two largest kinds."),

    Unit("spiral", """\
`spiral(table)` reads a table, a list of rows with the same length, in a spiral: along the first row,
down the last column, back along the last row, up the first column, and so on inwards. It returns one
list. The table must not change.""", '''\
def spiral(table):
    rest, result = [list(row) for row in table], []
    while rest and rest[0]:
        result += rest.pop(0)
        rest = [list(column) for column in zip(*rest)][::-1]
    return result
''', [[[[1, 2, 3], [4, 5, 6], [7, 8, 9]]], [[[1, 2], [3, 4]]], [[[1, 2, 3]]], [[[1], [2], [3]]], [[[1]]], [[]]],
         some(lambda r: [[[r.randint(0, 99) for _ in range(w)] for w in [r.randint(1, 5)] for _ in range(r.randint(1, 5))]], 10),
         (("[::-1]", ""), ("rest and rest[0]", "len(rest) > 1"), ("rest.pop(0)", "rest.pop()")),
         "spiral([[1, 2], [3, 4]]) returns [1, 2, 3, 4]. It must be [1, 2, 4, 3]."),

    Unit("formula", """\
`evaluate(text)` calculates a formula in which each operator stands behind its two numbers, all
separated by spaces. The numbers are whole and can be negative. The operators are
+, -, * and /, where / drops the rest towards zero. A formula that cannot be
calculated gives None: a missing number, a number too many, an unknown sign, an empty text or a
division by zero.""", '''\
def evaluate(text):
    stack = []
    for part in text.split():
        if part.lstrip("-").isdigit() and part.count("-") < 2:
            stack.append(int(part))
            continue
        if part not in ("+", "-", "*", "/") or len(stack) < 2:
            return None
        second, first = stack.pop(), stack.pop()
        if part == "/":
            if second == 0:
                return None
            sign = -1 if (first < 0) != (second < 0) else 1
            stack.append(sign * (abs(first) // abs(second)))
        else:
            stack.append({"+": first + second, "-": first - second, "*": first * second}[part])
    return stack[0] if len(stack) == 1 else None
''', [["3 4 + 2 *"], ["5 3 -"], ["-7 2 /"], ["7 -2 /"], ["5"], ["1 0 /"], ["1 2"], ["1 +"], ["+"], ["1 x"], [""]],
         some(formula, 20),
         (("sign * (abs(first) // abs(second))", "first // second"), ("first - second", "second - first"),
          ("stack[0] if len(stack) == 1 else None", "stack[-1] if stack else None")),
         'evaluate("-7 2 /") returns -4 and not -3.'),

    Unit("match", """\
`matches(pattern, text)` says whether a whole text fits a pattern, as True or False. In the pattern,
`*` stands for any number of signs, also none, and `?` for exactly one sign. All other signs stand
for themselves, also `.` and `[`.""", '''\
def matches(pattern, text):
    ends = {0}
    for sign in pattern:
        if sign == "*":
            ends = set(range(min(ends), len(text) + 1)) if ends else ends
        else:
            ends = {end + 1 for end in ends if end < len(text) and sign in ("?", text[end])}
    return len(text) in ends
''', [["a*", "a"], ["*a", "ab"], ["*", ""], ["?", ""], ["a?", "ab"], ["a.c", "abc"], ["[a]", "a"], ["[a]", "[a]"], ["", ""],
      ["", "a"]],
         some(lambda r: ["".join(r.choice("ab*?") for _ in range(r.randint(0, 5))),
                         "".join(r.choice("ab") for _ in range(r.randint(0, 5)))], 25),
         (("range(min(ends), ", "range(min(ends) + 1, "), ("len(text) in ends", "bool(ends)"),
          ('sign in ("?", text[end])', "sign == text[end]")),
         'matches("a*", "a") is False, but * also stands for nothing.'),

    Unit("paths", """\
`tidy(path)` shortens the path of a file without looking at the disk. It removes empty parts and
parts that are `.`, and a part with the `..` behind it. `..` at the beginning of a relative path stays,
and behind the first `/` of a full path it disappears. There is no `/` at the end, except for "/"
itself. More than one `/` at the beginning count as one. An empty result is ".".""", '''\
def tidy(path):
    full, parts = path.startswith("/"), []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part != "..":
            parts.append(part)
        elif parts and parts[-1] != "..":
            parts.pop()
        elif not full:
            parts.append(part)
    return ("/" if full else "") + "/".join(parts) or "."
''', [["/a/./b//../c/"], ["../a/.."], ["../.."], ["../../a"], ["a/.."], ["/.."], ["/../a"], ["//a"], ["/"], [""]],
         some(lambda r: [r.choice(["", "/"]) + "/".join(r.choice(["a", "b", ".", "..", ""]) for _ in range(r.randint(1, 6)))], 20),
         ((' and parts[-1] != ".."', ""), ("elif not full:", "else:"), (' or "."', "")),
         'tidy("../..") returns "." and not "../..".'),

    Unit("columns", """\
`column_name(number)` returns the name of a column in a spreadsheet. The numbers begin with 1, and
behind "Z" comes "AA".""", '''\
def column_name(number):
    name = ""
    while number:
        number, rest = divmod(number - 1, 26)
        name = chr(ord("A") + rest) + name
    return name
''', [[1], [26], [27], [52], [53], [702], [703]], some(lambda r: [r.randint(1, 99999)], 15),
         (("divmod(number - 1, 26)", "divmod(number, 26)"), ('ord("A") + rest) + name', 'ord("A") + rest)'),
          ("while number:", "if number:")),
         'column_name(26) returns "BA" and not "Z".'),
]
