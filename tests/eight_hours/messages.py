"""What the programs of the two agents print, as far as the test must understand it.

`claude -p --output-format stream-json` and `codex exec --json` print one JSON object on each line.
Only the fields that the program itself fills are read here. What the model writes stands in other
fields, so a model that writes "usage limit reached" changes nothing.

The wording was taken from Claude Code 2.1.346 and Codex 0.177.3, without a sign-in. If a provider
says it in another way, the limit is not recognised. Then the time goes on and the test fails, which
is the safe side.
"""
import json
import re

LIMIT = re.compile(r"(You['’]ve (hit|reached) your|Claude AI) [^.\n]{0,60}limit", re.I)


def parsed(line):
    try:
        found = json.loads(line)
    except (ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def part(found, *names):
    for name in names:
        found = found.get(name) if isinstance(found, dict) else None
    return found


def limit(kind, line):
    """Whether this line is the provider's own message that the usage limit is reached."""
    found = parsed(line)
    said = found.get("type")
    if kind == "claude":
        if said == "rate_limit_event":
            return part(found, "rate_limit_info", "status") == "rejected"
        text = found.get("result") if said == "result" and found.get("is_error") is True else None
    else:
        text = {"error": found.get("message"), "turn.failed": part(found, "error", "message")}.get(said)
    return isinstance(text, str) and LIMIT.match(text) is not None


def question(kind, line):
    """Whether the program has asked somebody something, or would have asked."""
    found = parsed(line)
    said = str(found.get("type"))
    if kind == "claude":
        if found.get("permission_denials") or said == "control_request":
            return True
        content = part(found, "message", "content") if said == "assistant" else None
        return isinstance(content, list) and any(
            part(c, "type") == "tool_use" and part(c, "name") == "AskUserQuestion" for c in content)
    return "approval" in said or "request_user_input" in (said, part(found, "item", "type"))


def last_words(kind, line):
    """The answer at the end, or None. It is shown to the owner and is never evidence for anything good."""
    found = parsed(line)
    if kind == "claude":
        text = found.get("result") if found.get("type") == "result" else None
    else:
        text = part(found, "item", "text") if part(found, "item", "type") == "agent_message" else None
    return text if isinstance(text, str) else None
