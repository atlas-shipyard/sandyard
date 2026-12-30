"""Makes requests to a model server, or takes recorded ones, and judges what our check makes of them.

    second_reader.py made-up SEED COUNT
    second_reader.py records FOLDER

reader.rs starts it and says how the two talk. What passed must mean the same to the reader of this
language as the request did, less the fields that are left out. Exact numbers, a field twice is an
error. Of recorded requests it prints only counts, and codes and places of our own.
"""
import collections
import decimal
import itertools
import json
import os
import random
import sys

CLAUDE, CODEX = 0, 1
SERVERS = 2
LINES = {CLAUDE: "POST /v1/messages?beta=true HTTP/1.1", CODEX: "POST /v1/responses HTTP/1.1"}
NOTICE = {"type": "text", "text": "[A PDF was here. This model server cannot read it.]"}
OWN_TOOLS = ("message_user", "goals", "mcp__codex_tui")
MOST = 32 * 1024 * 1024
# The recordings that belong to the tables of today: how many requests of each agent pass and how many
# do not, and those that pass of its longest session, in which it made its history shorter.
RECORDED = {CLAUDE: (196, 2), CODEX: (123, 31)}
LONG = {"claude-compact": 69, "codex-compact": 67}


def ask(agent, request, server=0):
    out, back = sys.stdout.buffer, sys.stdin.buffer
    out.write(bytes([SERVERS * agent + server]) + len(request).to_bytes(4, "big") + request)
    out.flush()
    start = back.read(5)
    text = back.read(int.from_bytes(start[1:], "big"))
    return start[0] == 1, text


def once(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a field twice")
    return found


def no_constant(word):
    raise ValueError(word)


def read(text):
    return json.loads(text.decode("utf-8"), object_pairs_hook=once, parse_constant=no_constant,
                      parse_int=decimal.Decimal, parse_float=decimal.Decimal)


def same(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(map(same, a, b))
    return a == b


def less_dropped(agent, body):
    """What the server should get. Written from the rules and not from our tables."""
    if agent == CODEX:
        for key in ("client_metadata", "prompt_cache_key", "include"):
            body.pop(key, None)
        if "reasoning" in body:
            body["reasoning"].pop("summary", None)
            if not body["reasoning"]:
                del body["reasoning"]
        for item in body["input"]:
            item.pop("id", None)
            item.pop("encrypted_content", None)
        if "tools" in body:
            body["tools"] = [t for t in body["tools"] if t["type"] != "namespace"]
            for tool in body["tools"]:
                tool["parameters"].pop("$schema", None)
        return body
    for key in ("metadata", "context_management"):
        body.pop(key, None)
    for tool in body.get("tools", []):
        tool["input_schema"].pop("$schema", None)

    def blocks(some):
        if not isinstance(some, list):
            return some
        new = []
        for block in some:
            block.pop("cache_control", None)
            if block["type"] == "tool_result":
                block["content"] = blocks(block["content"])
            new.append(dict(NOTICE) if block["type"] == "document" else block)
        return new

    if "system" in body:
        body["system"] = blocks(body["system"])
    for message in body["messages"]:
        message["content"] = blocks(message["content"])
    return body


class Maker:
    """Requests that our tables allow. An object is a list of pairs, so it can hold a field twice."""

    WORDS = ["pear", "", "a b", "\u00fc", "\U0001f350", "\"\\/", "\n\t\r", "\0\x1f\x7f", "\u2028", "$ref",
             "http://x", "{}", "path", "type"]
    NUMBERS = ["0", "1", "-7", "2.5", "1e3", "-0.0", "0.1", "1E-7", "123456789012", "0.30000000000000004"]
    BAD_NUMBERS = ["12345678901234567890123", "0.10000000000000000555", "1e400", "1e-400"]
    PICTURES = {"image/png": "iVBORw0KGgoAAAAN", "image/jpeg": "/9j/4AAQSkZJRgAB",
                "image/webp": "UklGRiQAAABXRUJQ", "image/gif": "R0lGODlhAQABAAAA"}

    def __init__(self, seed):
        self.r = random.Random(seed)

    def text(self):
        return "".join(self.r.choices(self.WORDS, k=self.r.randint(0, 3)))

    def some(self, make, most):
        return [make() for _ in range(self.r.randint(0, most))]

    def obj(self, first=(), must=(), may=()):
        """The fields come in any order, also those that tell the shape."""
        rest = list(first) + list(must) + [f for f in may if self.r.random() < 0.5]
        self.r.shuffle(rest)
        return ("obj", rest)

    def anything(self, deep=0):
        kind = self.r.randrange(7 if deep < 3 else 5)
        if kind == 5:
            return self.some(lambda: self.anything(deep + 1), 3)
        if kind == 6:
            return self.free(deep + 1)
        return [self.text(), ("num", self.r.choice(self.NUMBERS)), True, False, None][kind]

    def free(self, deep=0):
        names = {self.text() + self.r.choice("abc") for _ in range(self.r.randint(0, 3))}
        return ("obj", [(name, self.anything(deep)) for name in sorted(names)])

    def schema(self):
        text = ("obj", [("type", "string")])
        fields = [("path", text), ("$ref", text), ("more", ("obj", [("$ref", "#/properties/path")]))]
        fields = ("obj", self.r.sample(fields, self.r.randint(0, 3)))
        return self.obj(must=[("type", "object")], may=[
            ("properties", fields), ("required", ["path"]), ("additionalProperties", False),
            ("$schema", "http://json-schema.org/draft-07/schema#"), ("$defs", self.free())])

    def title(self, codex):
        only = [("type", "string")] + [("minLength", ("num", "1")), ("maxLength", ("num", "36"))] * codex
        schema = self.obj(must=[("type", "object"), ("properties", ("obj", [("title", self.obj(must=only))])),
                                ("required", ["title"]), ("additionalProperties", False)])
        own = [("name", "codex_output_schema"), ("strict", True)] * codex
        return self.obj(must=[("type", "json_schema"), ("schema", schema)] + own)

    def cached(self, kind, *must):
        return self.obj([("type", kind)], must, [("cache_control", ("obj", [("type", "ephemeral")]))])

    def block(self, kinds):
        kind = self.r.choice(kinds)
        if kind == "text":
            return self.cached(kind, ("text", self.text()))
        if kind == "image":
            of, data = self.r.choice(list(self.PICTURES.items()))
            return self.cached(kind, ("source", self.obj(must=[
                ("type", "base64"), ("media_type", of), ("data", data)])))
        if kind == "document":
            return self.cached(kind, ("source", self.obj(must=[
                ("type", "base64"), ("media_type", "application/pdf"), ("data", "JVBERi0xLjQ=")])))
        if kind == "tool_reference":
            return self.obj([("type", kind)], [("tool_name", "Read")])
        if kind == "thinking":
            return self.obj([("type", kind)], [("thinking", self.text()), ("signature", self.text())])
        if kind == "tool_use":
            return self.cached(kind, ("id", self.text()), ("name", self.text()), ("input", self.free()))
        inside = ["text", "image", "document", "tool_reference"]
        content = self.text() if self.r.random() < 0.5 else self.some(lambda: self.block(inside), 3)
        made = self.cached(kind, ("tool_use_id", self.text()), ("content", content))
        if self.r.random() < 0.5:
            made[1].append(("is_error", self.r.random() < 0.5))
        return made

    def message(self):
        role = self.r.choice(["user", "assistant", "system"])
        kinds = ["text", "thinking", "tool_use", "tool_result"] + ["image", "document"] * (role == "user")
        content = self.text() if self.r.random() < 0.3 else self.some(lambda: self.block(kinds), 3)
        return self.obj(must=[("role", role), ("content", content)])

    def claude(self):
        tool = lambda name: self.obj(must=[("name", name), ("description", self.text()),
                                           ("input_schema", self.schema())], may=[("defer_loading", True)])
        thinking = [("obj", [("type", "disabled")]),
                    self.obj([("type", "adaptive")], may=[("display", self.r.choice(["updates", "omitted"]))])]
        edit = self.obj(must=[("type", "clear_thinking_20251015"), ("keep", "all")])
        return self.obj(must=[
            ("model", "small"), ("messages", self.some(self.message, 4)), ("stream", True),
            ("max_tokens", ("num", str(self.r.randint(1, 4096)))),
            ("tools", [tool("Read")] + [tool("Write")] * self.r.randint(0, 1))], may=[
            ("system", self.some(lambda: self.block(["text"]), 2)), ("temperature", ("num", "1")),
            ("thinking", self.r.choice(thinking)), ("metadata", ("obj", [("user_id", self.text())])),
            ("output_config", self.obj(may=[("effort", "high"), ("format", self.title(False))])),
            ("context_management", ("obj", [("edits", [edit])]))])

    def part(self, kinds):
        kind = self.r.choice(kinds)
        if kind == "input_image":
            of, data = self.r.choice(list(self.PICTURES.items())[:3])
            must = [("image_url", f"data:{of};base64,{data}"), ("detail", "high")]
            return self.obj([("type", kind)], must)
        may = [("annotations", []), ("logprobs", [])] * (kind == "output_text")
        return self.obj([("type", kind)], [("text", self.text())], may)

    def item(self):
        kind = self.r.choice(["message", "function_call", "function_call_output", "reasoning"])
        call, own, done = ("call_id", self.text()), ("id", self.text()), ("status", "completed")
        if kind == "message":
            role = self.r.choice(["developer", "user", "assistant"])
            content = self.some(lambda: self.part(["input_text", "output_text", "input_image"]), 3)
            done = ("status", self.r.choice(["completed", "incomplete"]))
            must, may = [("role", role), ("content", content)], [own, done]
        elif kind == "function_call":
            must, may = [("name", self.text()), ("arguments", self.text()), call], [own, done]
        elif kind == "function_call_output":
            output = self.text() if self.r.random() < 0.5 else self.some(
                lambda: self.part(["input_text", "input_image"]), 2)
            must, may = [call, ("output", output)], [own]
        else:
            content = [("obj", [("type", "reasoning_text"), ("text", self.text())])]
            must, may = [("summary", []), ("content", content)], [own, ("encrypted_content", self.r.choice([None, ""]))]
        return self.obj([("type", kind)], must, may)

    def codex(self):
        tool = lambda: self.obj([("type", "function")], [
            ("name", self.text()), ("description", self.text()), ("parameters", self.schema()), ("strict", False)])
        own = lambda: self.obj([("type", "namespace")], [
            ("name", self.r.choice(OWN_TOOLS)), ("description", self.text()), ("tools", self.some(tool, 1))])
        return self.obj(must=[
            ("model", "small"), ("input", self.some(self.item, 5)), ("stream", True), ("store", False)], may=[
            ("tools", self.some(lambda: self.r.choice([tool, own])(), 3)), ("tool_choice", "auto"),
            ("parallel_tool_calls", True), ("text", ("obj", [("format", self.title(True))])),
            ("reasoning", self.obj(may=[("effort", "low"), ("summary", "auto")])), ("prompt_cache_key", "k"),
            ("include", ["reasoning.encrypted_content"]),
            ("client_metadata", self.obj(may=[("session_id", "s"), ("turn_id", "t")]))])

    def places(self, value, found):
        """All objects and lists in it, and whether it is an object: an empty one does not show it."""
        if isinstance(value, tuple) and value[0] == "obj":
            found.append((value[1], True))
            for _, inner in value[1]:
                self.places(inner, found)
        elif isinstance(value, list):
            found.append((value, False))
            for inner in value:
                self.places(inner, found)
        return found

    def fault(self, body):
        """One change anywhere that may make it wrong, or may not."""
        place, is_object = self.r.choice(self.places(body, []))
        if is_object and not place:
            place.append((self.text(), self.anything()))
            return
        if not is_object:
            place.append(self.r.choice([self.anything(), ("num", self.r.choice(self.BAD_NUMBERS))]))
            return
        at = self.r.randrange(len(place))
        name, value = place[at]
        new = [lambda: (name, value), lambda: (name, self.anything()), lambda: (self.text(), self.anything()),
               lambda: (name.capitalize(), value), lambda: ("more", ("num", self.r.choice(self.BAD_NUMBERS))),
               lambda: (name, value[:-1] if isinstance(value, (str, list)) else None)]
        new = self.r.choice(new)()
        if self.r.random() < 0.5:
            place.insert(self.r.randint(0, len(place)), new)
        else:
            place[at] = new

    def string(self, text):
        out = []
        for sign in text:
            if self.r.random() < 0.1:
                units = sign.encode("utf-16-be")
                out += ["\\u" + units[i:i + 2].hex() for i in range(0, len(units), 2)]
            else:
                out.append(json.dumps(sign, ensure_ascii=False)[1:-1])
        return '"' + "".join(out) + '"'

    def write(self, value):
        gap = lambda: self.r.choice([" ", "\n", "\t ", "\r\n"]) if self.r.random() < 0.05 else ""
        if isinstance(value, tuple) and value[0] == "num":
            return value[1]
        if isinstance(value, tuple):
            return "{" + ",".join(f"{gap()}{self.string(k)}{gap()}:{gap()}{self.write(v)}" for k, v in value[1]) + "}"
        if isinstance(value, list):
            return "[" + ",".join(gap() + self.write(v) + gap() for v in value) + "]"
        return self.string(value) if isinstance(value, str) else json.dumps(value)


def made_up(seed, count):
    maker, counts = Maker(seed), collections.Counter()
    for number in range(count):
        agent = maker.r.choice([CLAUDE, CODEX])
        body = maker.claude() if agent == CLAUDE else maker.codex()
        faulty = number % 2 == 1
        if faulty and number % 4 == 1:
            maker.fault(body)
        text = maker.write(body).encode()
        if faulty and number % 4 == 3:
            at = maker.r.randrange(len(text))
            text = text[:at] + maker.r.choice([b"", bytes([maker.r.randrange(256)])]) + text[at + 1:]
        head = f"{LINES[agent]}\r\nContent-Length: {len(text)}\r\n\r\n"
        passed, new = ask(agent, head.encode() + text)
        if not faulty and not passed:
            sys.exit(f"seed {seed}, request {number} is refused with {new!r}: {text!r}")
        if passed and not same(read(new), less_dropped(agent, read(text))):
            sys.exit(f"seed {seed}, request {number} means something else: {text!r} became {new!r}")
        counts["with a fault" if faulty else "good", "passed" if passed else new.decode().split(" |")[0]] += 1
    for what in [("good", "passed"), ("with a fault", "passed"), ("with a fault", "field-twice"),
                 ("with a fault", "unknown-field"), ("with a fault", "number-would-change")]:
        if not counts[what]:
            sys.exit(f"none is {what}")
    print(sorted(counts.items()), file=sys.stderr)


def allowed(agent, line, size, body):
    """Whether the rules let a recorded request pass. Written from the rules and not from our tables."""
    if line != LINES[agent] or size > MOST:
        return False
    tools = [t for t in body.get("tools", []) if "messages" not in body]
    return not (any(t["type"] != "function" and t.get("name") not in OWN_TOOLS for t in tools)
                or any("namespace" in item for item in body.get("input", [])))


def records(folder):
    counts, of_pair, long, wrong = collections.Counter(), collections.Counter(), collections.Counter(), 0
    for where, _, files in sorted(os.walk(folder)):
        case = os.path.relpath(where, folder)
        for name in sorted(files):
            body_file = os.path.join(where, name[:-5] + ".body")
            if not name.endswith(".json") or "control" in case or not os.path.exists(body_file):
                continue
            with open(os.path.join(where, name), encoding="utf-8") as file:
                record = json.load(file)
            with open(body_file, "rb") as file:
                text = file.read()
            agent = CLAUDE if "/claude" in "/" + case else CODEX
            head = [record["line"]] + [f"{name}: {value}" for name, value in record["headers"]]
            request = "\r\n".join(head + ["", ""]).encode() + text
            body = read(text)
            may_pass = allowed(agent, record["line"], len(text), body)
            want = less_dropped(agent, body) if may_pass else None
            for server in range(SERVERS):
                passed, new = ask(agent, request, server)
                good = passed == may_pass and (not passed or same(read(new), want))
                new = b"passed" if passed else new
                wrong += not good
                of_pair[agent, server, passed] += 1
                counts[case, new.decode(), "as expected" if good else "WRONG"] += 1
                long[os.path.basename(case), server] += passed
    for (case, what, judged), count in sorted(counts.items()):
        print(f"RECORDS {case}: {count} {what}, {judged}", file=sys.stderr)
    for agent, server in itertools.product((CLAUDE, CODEX), range(SERVERS)):
        found = of_pair[agent, server, True], of_pair[agent, server, False]
        print(f"PAIR {LINES[agent].split()[1]} {server}: {found}", file=sys.stderr)
        if found != RECORDED[agent]:
            sys.exit(f"these are not all recordings: {RECORDED[agent]} should pass and not pass")
        for case, count in LONG.items():
            if long[case, server] != count:
                sys.exit(f"the long session {case} has {long[case, server]} requests and not {count}")
    if wrong:
        sys.exit(f"{wrong} are not as expected")


if __name__ == "__main__":
    if sys.argv[1] == "made-up":
        made_up(int(sys.argv[2]), int(sys.argv[3]))
    else:
        records(sys.argv[2])
