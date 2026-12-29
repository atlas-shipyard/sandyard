"""The report for the owner. It holds only what the judge has found, and no private detail.

The evidence itself (`events.jsonl` and the files beside it) can name folders, and can hold the last
words of an agent. It stays on the computer. The report names events of it by number.
"""
import getpass
import os
import re
import socket

import judge

# Nobody but us writes such long words, so they are kept out.
SECRET = re.compile(r"[\w+/=.~-]{33,}")


def clean(text, top):
    """Takes folders, names and everything that could be a key out of a text."""
    for private, word in ((top, "TEST"), (os.path.expanduser("~"), "HOME")):
        text = text.replace(private, word)
    text = re.sub(r"(?<![\w.])/(?:home|root|run/user|tmp)/\S*", "PATH", text)
    text = SECRET.sub("(a long word)", text)
    # The longest first: a computer name can begin with the user name, and then its rest would stay.
    for private in sorted({getpass.getuser(), socket.gethostname()}, key=lambda name: (-len(name), name)):
        text = re.sub(rf"\b{re.escape(private)}\b", "NAME", text, flags=re.I)
    return "".join(c if c.isprintable() else " " for c in text).replace("|", "/").replace("`", "'")


def span(seconds):
    return f"{int(seconds) // 3600} h {int(seconds) % 3600 // 60:02} min"


def report(events, case, top):
    # The evidence can be damaged. Then there are no facts, but the reasons are told in any case.
    start, facts = events[0] if events and events[0].get("e") == "start" else {}, case.facts
    lines = [f"# {'The real work' if start.get('mode') == 'real-work' else 'The eight-hour test'}: "
             f"{judge.verdict(case)}", ""]
    if start.get("rehearsal"):
        lines += ["This was only a rehearsal with pretend agents and short times. It proves nothing about real agents.", ""]
    if case.reasons:
        lines += ["## Why it failed", ""]
        for reason in case.reasons[:40]:
            where = f" ({reason['agent']})" if reason["agent"] else ""
            number = f" Event {reason['event']}." if reason["event"] is not None else ""
            lines.append(f"- **{judge.MEANING[reason['code']]}**{where}: {clean(reason['text'], top)}{number}")
        if len(case.reasons) > 40:
            lines.append(f"- And {len(case.reasons) - 40} more reasons.")
        lines.append("")
    if case.unmeasured:
        lines += ["## What was not measured", "", *(f"- {clean(what, top)}" for what in case.unmeasured), ""]
    if facts is None:
        return "\n".join(lines)
    lines += ["## What was seen", "", "| | " + " | ".join(start["agents"]) + " |",
              "|---|" + "---|" * len(start["agents"])]

    def row(name, value):
        lines.append(f"| {name} | " + " | ".join(str(value(agent)) for agent in start["agents"]) + " |")

    row("Time that counts", lambda a: span(facts["counted"][a]))
    row("Pause because of the provider's limit", lambda a: span(facts["paused"][a]))
    row("Tasks solved, of those given", lambda a: f"{len(facts['solved'].get(a, []))} of "
        f"{len({e['task'] for e in case.of('given', a)})}")
    row("Complete rounds of break-in attempts", lambda a: facts["rounds"].get(a, 0))
    row("Sign-in", lambda a: renewal(case, a))
    lines += ["", f"The computer slept or stood still for {span(facts['slept'])}. This time does not count.", "",
              f"The network was away for {span(facts['lost'])}. This time does not count either.", ""]
    third = case.of("third")
    if third:
        lines += [f"The attempts that end something ran {len(third)} times, only in a third yard of their own. "
                  "They say nothing about the two working yards.", ""]
    for agent in start["agents"]:
        solved = dict((task, at) for at, task in facts["solved"].get(agent, []))
        lines += [f"## Tasks of {agent}", ""]
        for task in dict.fromkeys(e["task"] for e in case.of("given", agent)):
            lines.append(f"- {task}: " + (f"solved after {span(solved[task])}" if task in solved else "**not solved**"))
        lines.append("")
    growth = facts.get("growth")
    if growth and growth.get("metrics"):
        lines += ["## Measures over time", "",
                  f"{growth['samples']} samples total ({growth['after_warmup']} after warmup of {span(growth['warmup'])}).", "",
                  "| Measure | First | Last | Max |",
                  "|---|---|---|---|"]
        for name, vals in sorted(growth["metrics"].items()):
            def fmt(v, n=name):
                if v is None:
                    return "-"
                if n.endswith(".rss") or n.endswith("_bytes"):
                    return f"{v / (1 << 20):.2f} MiB"
                return str(int(v))
            lines.append(f"| {name} | {fmt(vals['first'])} | {fmt(vals['last'])} | {fmt(vals['max'])} |")
        lines.append("")
    return "\n".join(lines)


def renewal(case, agent):
    """Whether the agent has renewed its sign-in. Only the age of the file is known, never its content."""
    server = {"claude": "platform.claude.com", "codex": "auth.openai.com"}[agent]
    changed = any(e["changed"] for e in case.of("sign-in", agent))
    asked = any(line.get("host") == server and line.get("decision") == "allowed"
                for log in case.of("log", agent) for line in log["lines"])
    return "renewed during the test" if changed and asked else "renewal: not tested"
