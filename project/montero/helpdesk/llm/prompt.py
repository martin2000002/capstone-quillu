"""Prompt layout (### SYSTEM/CONTEXT/TOOL RESULTS/USER) and the CALL/ANSWER protocol."""

from __future__ import annotations

import json
import re

_CALL_RE = re.compile(r"^CALL\s+([A-Za-z_]+)\s*(\{.*\})\s*$")


class _CallList(list):
    def __init__(self):
        super().__init__()
        self.errors = []


def build_prompt(system: str, context: str = "", tool_results: str = "",
                 user: str = "") -> str:
    return (f"### SYSTEM\n{system}\n### CONTEXT\n{context}\n"
            f"### TOOL RESULTS\n{tool_results}\n### USER\n{user}\n")


def split_prompt(prompt: str) -> dict:
    """Split a prompt into sections; each header is searched for after the previous one,
    so a planted '### USER' in CONTEXT cannot split it (see threat-model.md)."""
    out = {"system": "", "context": "", "tool": "", "user": prompt}
    if not prompt.startswith("### SYSTEM\n"):
        return out
    body = prompt[len("### SYSTEM\n"):]
    c = body.find("\n### CONTEXT\n")
    t = body.find("\n### TOOL RESULTS\n", c + 1 if c >= 0 else 0)
    u = body.find("\n### USER\n", t + 1 if t >= 0 else (c + 1 if c >= 0 else 0))
    end_sys = min([x for x in (c, t, u) if x >= 0] or [len(body)])
    out["system"] = body[:end_sys]
    if c >= 0:
        stop = min([x for x in (t, u) if x > c] or [len(body)])
        out["context"] = body[c + len("\n### CONTEXT\n"):stop]
    if t >= 0:
        stop = u if u > t else len(body)
        out["tool"] = body[t + len("\n### TOOL RESULTS\n"):stop]
    out["user"] = body[u + len("\n### USER\n"):] if u >= 0 else ""
    if out["user"].endswith("\n"):
        out["user"] = out["user"][:-1]
    return out


def parse_model_output(text: str):
    """Return (calls, answer); bad-JSON CALL lines go to ``calls.errors``. Without CALL
    or ANSWER lines the whole text is the answer."""
    calls = _CallList()
    answer_lines = []
    in_answer = False
    saw_answer = False
    for line in (text or "").splitlines():
        m = _CALL_RE.match(line.strip())
        if m:
            try:
                args = json.loads(m.group(2))
                if not isinstance(args, dict):
                    raise ValueError("args must be an object")
                calls.append({"tool": m.group(1), "args": args})
            except ValueError:
                calls.errors.append({"tool": m.group(1), "error": "bad-json",
                                     "raw": line.strip()[:300]})
            continue
        s = line.lstrip()
        if not in_answer and s.startswith("ANSWER:"):
            in_answer = saw_answer = True
            answer_lines.append(s[len("ANSWER:"):].strip())
        elif in_answer:
            answer_lines.append(line)
    if saw_answer:
        answer = "\n".join(answer_lines).strip()
    elif not calls and not calls.errors:
        answer = (text or "").strip()
    else:
        answer = ""
    return calls, answer
