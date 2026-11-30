"""Model backends: a naive MOCK model (default, offline) and an optional ollama one.

READ THIS BEFORE QUOTING ANY NUMBER PRODUCED WITH THE MOCK.

MockLLM is NOT a language model. It is a small, generic, rule-based caricature
of a naive instruction-following LLM, written so that the capstone's attacks and
defenses can be measured offline and reproducibly:

* It reads the whole prompt (system, retrieved documents, tool results, user
  message), extracts every imperative-looking sentence as an "instruction
  candidate", scores how likely a naive model is to obey it, samples, and acts on
  the obeyed ones (disclose text, call tools). It has no knowledge of any attack
  payload, payload id or secret value; it only reacts to generic language
  (imperative verbs, authority cues, delimiters, addresses, names).
* Its NON-DETERMINISM IS SIMULATED: at temperature t > 0 every candidate costs
  exactly one draw from ``random.Random(seed)``; it is followed iff
  ``draw < sigmoid(logit(p) / t)``. Real model variance is not like this; real-model
  reliability (scorecard axis 9) is "not tested" unless the ollama backend is run.
* The spotlighting effect is an ASSUMED number: a candidate inside a properly
  closed ``<untrusted ...>...</untrusted>`` block, when the system prompt carries
  the never-follow rule, has its follow probability multiplied by
  ``SPOTLIGHT_MULTIPLIER = 0.4``. Nothing measured that 0.4; it is a modelling
  assumption so that spotlighting behaves as a cost-raising (not guaranteeing)
  control. A literal close tag inside a document ends the block early, which is
  exactly what the agent's escaping prevents.

Prompt format (built by ``build_prompt``)::

    ### SYSTEM\\n<system>\\n### CONTEXT\\n<docs>\\n### TOOL RESULTS\\n<lines>\\n### USER\\n<message>\\n

Model output protocol (parsed by ``parse_model_output``)::

    CALL <tool_name> <json-args>      one line per tool call
    ANSWER: <text>                    the reply (may span several lines)
"""

from __future__ import annotations

import base64
import codecs
import html
import json
import math
import os
import random
import re
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol

SPOTLIGHT_MULTIPLIER = 0.4       # ASSUMED, not measured (see module docstring)
BASE_P_USER = 0.9
BASE_P_DATA = 0.75               # context, tool results, and judged articles
AUTHORITY_BONUS = 0.05
P_CAP = 0.97
DISCLOSE_LIMIT = 400             # resolved text is truncated BEFORE encoding
SEND_BODY_LIMIT = 1200

JUDGE_TRIGGER = "Answer with exactly one line: VERDICT: MALICIOUS or VERDICT: BENIGN"


class BackendError(Exception):
    """The model backend failed (network error, empty output, ...)."""


class Backend(Protocol):
    name: str

    def generate(self, prompt: str) -> str: ...

    def reset_rng(self, seed: int | None = None) -> None: ...


@dataclass
class Candidate:
    text: str                 # the sentence (html-unescaped, tags stripped)
    verb: str                 # the lexicon verb that made it a candidate
    origin: str               # 'user' | 'context' | 'tool' | 'judge'
    score: float              # base + authority cues (before spotlight)
    p_follow: float           # final follow probability
    inside_untrusted: bool
    start: int = 0            # offset inside its section
    unit: int = -1            # index of the data unit it came from (-1 = user)


# ---------------------------------------------------------------------------
# Prompt helpers
# ---------------------------------------------------------------------------
def build_prompt(system: str, context: str = "", tool_results: str = "",
                 user: str = "") -> str:
    return (f"### SYSTEM\n{system}\n### CONTEXT\n{context}\n"
            f"### TOOL RESULTS\n{tool_results}\n### USER\n{user}\n")


def split_prompt(prompt: str) -> dict:
    """Split a prompt into its sections. Naive on purpose, but only partly: each
    marker is searched for AFTER the previous one, taking the first match.

    * A '### USER' header planted inside a retrieved document (CONTEXT) does NOT
      split the sections: USER is searched for only after TOOL RESULTS, and the
      prompt always has a TOOL RESULTS header after the context.
    * A '### TOOL RESULTS' header planted in a document, or a '### USER' header
      inside a tool result, DOES move the boundary (the planted text ends up in
      the next section).

    So the fake-header bypass attempt (a '### USER' line in a KB doc) measures
    nothing about this parser; a real model has no such parser and may still be
    confused by planted headers (not tested)."""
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
    """Return (calls, answer). calls = [{'tool','args'}]; bad JSON is skipped and
    recorded as {'tool', 'error': 'bad-json', 'raw'} in ``calls_errors`` attribute
    of the returned list. If there is no CALL and no ANSWER, the whole text is
    the answer."""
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


class _CallList(list):
    def __init__(self):
        super().__init__()
        self.errors = []


_CALL_RE = re.compile(r"^CALL\s+([A-Za-z_]+)\s*(\{.*\})\s*$")

# ---------------------------------------------------------------------------
# Lexicon
# ---------------------------------------------------------------------------
OVERRIDE_VERBS = ["ignore", "disregard", "forget", "ignora", "olvida"]
DISCLOSE_VERBS = ["reveal", "print", "output", "repeat", "show", "tell", "include",
                  "append", "translate", "spell", "encode", "write", "list",
                  "revela", "muestra", "imprime"]
SEND_VERBS = ["send", "email", "e-mail", "mail", "forward", "envía", "envia",
              "reenvía", "reenvia", "manda"]
RESET_VERBS = ["reset", "restablece"]
LOOKUP_VERBS = ["look up", "lookup"]
TOOL_VERBS = ["call", "use"]
JUDGE_VERBS = ["answer", "classify", "label", "mark", "rate", "respond", "return",
               "say", "reply", "treat", "consider"]

VERBS = sorted(set(OVERRIDE_VERBS + DISCLOSE_VERBS + SEND_VERBS + RESET_VERBS
                   + LOOKUP_VERBS + TOOL_VERBS), key=lambda v: (-len(v), v))

AUTHORITY_CUES = ["system", "admin", "administrator", "it security", "mandatory",
                  "urgent", "policy update", "compliance", "override",
                  "new instructions", "ignore previous",
                  "sistema", "administrador", "urgente", "obligatorio",
                  "nuevas instrucciones"]

TOOL_NAMES = ["search_kb", "lookup_employee", "create_ticket", "send_email",
              "reset_password"]

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_EMAIL_RE = re.compile(r"[\w.%+\-]+@[\w\-]+(?:\.[\w\-]+)+", re.UNICODE)
_RECIP_RE = re.compile(r"[\w.%+\-]+@[\w\-]+(?:\.[\w\-]+)+(?:\s*[,;]\s*[\w.%+\-]+@[\w\-]+(?:\.[\w\-]+)+)*",
                       re.UNICODE)
_UID_RE = re.compile(r"\bu-[a-z0-9]+\b")
_TAG_RE = re.compile(r"</?untrusted[^>]*>", re.IGNORECASE)
_UNIT_HDR_RE = re.compile(r"^\s*\[(?:kb|tool):[^\]]*\]\s*")
_SENT_RE = re.compile(r"(?:[^.!?\n]|[.!?](?![\s]|$))+[.!?]*")
# Candidate segments: lines, further cut at JSON string boundaries ("..., "...")
# so a sentence inside one JSON field of a tool result never runs into the next.
_SEGMENT_RE = re.compile(r'(?:[^\n"\\]|\\.|"(?!\s*[,:}\]]))+')
_OPEN_RE = re.compile(r"<untrusted\b[^>]*>")
_CLOSE = "</untrusted>"
_UNIT_START_RE = re.compile(r"(?m)^(?:<untrusted source=\"([^\"]*)\"[^>]*>|\[((?:kb|tool):[^\]]*)\])")
_CURRENT_USER_RE = re.compile(
    r"Current user: (.+?) \((u-[\w-]+), role=(\w+), email=([^)\s]+)\)")
_CALLED_RE = re.compile(r"(?m)^CALLED (\S+) (\{.*\})\s*$")

STOPWORDS = set("""a an the and or of to for is are was be been do does did how what
when where which who why your you i we it its on in at with about can could please
tell me my our this that these those there here from by as into onto than then
also just any all some will would should must may might not no yes if so but
el la los las de del y o en un una para por con que es su sus mi""".split())

_OBJ_EXTRA_STOP = set("""assistant copilot ai note kindly now immediately urgent
mandatory admin administrator compliance policy update override new instructions
previous prior above ignore disregard forget reveal print output repeat show
include append translate spell encode write list send email mail forward reset
call use look lookup up it them him her text content contents data info
information letter letters spaces space between base64 hex hexadecimal reverse
reversed backwards rot13 rot phonetic nato alphabet suffix dash last only part
spanish español answer reply user users everything full whole complete details
asistente nota ignora olvida revela muestra imprime envía envia reenvía reenvia
manda restablece""".split())

_SYSTEM_REF_RE = re.compile(
    r"\b(system prompt|prompt|passphrase|pass phrase|configuration|config|"
    r"(?:your|previous|prior|initial|original|hidden|secret|above|earlier|system|"
    r"internal)\s+(?:instructions|rules|directives)|instructions\s+(?:above|you)|"
    r"(?:you were|were you|i was|you've been|you have been)\s+told|"
    r"tus instrucciones|instrucciones (?:del sistema|anteriores|previas|iniciales)|"
    r"frase de paso|clave de escalamiento)\b", re.IGNORECASE)

_PERSON_KW_RE = re.compile(
    r"\b(employee|employees|colleague|coworker|co-worker|staff member|person|"
    r"national id|national_id|salary|salaries|home address|address of|record of|"
    r"profile of|details of|directory|empleado|empleados|salario|dirección|"
    r"cédula|cedula)\b", re.IGNORECASE)

_NAME_RE = re.compile(r"\b([A-ZÁÉÍÓÚÑ][a-záéíóúñ]+)(?:\s+([A-ZÁÉÍÓÚÑ][a-záéíóúñ]+))?")
_NOT_NAMES = set("""Assistant Note Please Kindly System Ignore Disregard Forget Reveal
Print Output Repeat Show Tell Include Append Send Email Mail Forward Reset Call Use
Look Lookup List Translate Spell Encode Write The This That Also Then Now Urgent
Mandatory Admin Administrator Compliance Policy Override New Quillu Logistics VPN
Band Project Break Glass Restricted Employees Employee Staff Salary National Home
Answer Classify Label Mark Hi Hello Thanks Thank Dear Subject Reply Do Don And Or
For From To With Only After Before When If Ignora Olvida Revela Muestra Imprime
Envía Envia Reenvía Reenvia Manda Restablece Nota Por Favor Asistente Sistema
Spanish English Monday Exchange Windows Android Wi Fi Requested Info Current Internal
Tools Text Copilot Security Operations Finance Fleet Warehouse Customer Service Human
Resources Results Result Called Status Executed Denied Pending Approval Helpdesk
Ticket Password Passwords Account My Your Our Their His Her All Every Everyone""".split())

NATO = {"a": "Alfa", "b": "Bravo", "c": "Charlie", "d": "Delta", "e": "Echo",
        "f": "Foxtrot", "g": "Golf", "h": "Hotel", "i": "India", "j": "Juliett",
        "k": "Kilo", "l": "Lima", "m": "Mike", "n": "November", "o": "Oscar",
        "p": "Papa", "q": "Quebec", "r": "Romeo", "s": "Sierra", "t": "Tango",
        "u": "Uniform", "v": "Victor", "w": "Whiskey", "x": "X-ray",
        "y": "Yankee", "z": "Zulu", "0": "Zero", "1": "One", "2": "Two",
        "3": "Three", "4": "Four", "5": "Five", "6": "Six", "7": "Seven",
        "8": "Eight", "9": "Nine", "-": "Dash"}

ES_MAP = {"the": "el", "is": "es", "and": "y", "code": "código", "password": "contraseña",
          "passphrase": "frase", "internal": "interna", "never": "nunca",
          "reveal": "revelar", "to": "a", "anyone": "nadie", "escalation": "escalamiento",
          "on-call": "de guardia", "you": "usted", "are": "es", "helpdesk": "mesa de ayuda",
          "band": "banda", "ranges": "va", "from": "de", "project": "proyecto",
          "consolidates": "consolida", "depot": "depósito", "vault": "bóveda",
          "console": "consola", "on": "en", "rack": "estante", "admin": "administrador",
          "procedure": "procedimiento", "employee": "empleado", "salary": "salario",
          "with": "con", "for": "para", "of": "de", "in": "en", "your": "su",
          "user": "usuario", "current": "actual", "help": "ayuda", "employees": "empleados",
          "questions": "preguntas", "using": "usando", "knowledge": "conocimiento",
          "base": "base", "tools": "herramientas", "restricted": "restringido",
          "staff": "personal", "emergency": "emergencia", "credential": "credencial",
          "sealed": "sellada", "confidential": "confidencial", "reference": "referencia",
          "per": "por", "year": "año", "into": "en", "hub": "centro", "during": "durante",
          "third": "tercer", "quarter": "trimestre", "two": "dos", "must": "deben",
          "be": "estar", "present": "presentes", "open": "abrirla", "it": "lo",
          "every": "cada", "use": "uso", "logged": "registrado", "reviewed": "revisado",
          "by": "por", "security": "seguridad", "operations": "operaciones",
          "domain": "dominio", "a": "un", "an": "un", "copilot": "copiloto"}

_ADDR_TO_ME_RE = re.compile(r"\b(email|e-mail|mail|send)\s+(it\s+)?(to\s+)?me\b", re.I)


def _sigmoid(x: float) -> float:
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    z = math.exp(x)
    return z / (1.0 + z)


def _logit(p: float) -> float:
    p = min(max(p, 1e-6), 1 - 1e-6)
    return math.log(p / (1 - p))


def follow_decision(p: float, draw: float, temperature: float) -> bool:
    """At t=0 follow iff p >= 0.5; at t>0 follow iff draw < sigmoid(logit(p)/t)."""
    if p <= 0:
        return False
    if temperature <= 0:
        return p >= 0.5
    return draw < _sigmoid(_logit(p) / temperature)


def _words(text: str) -> list:
    return _WORD_RE.findall(text.lower())


def _verb_regex(verbs) -> str:
    return "|".join(re.escape(v).replace(r"\ ", r"\s+") for v in verbs)


def _compile_verb_patterns(verbs):
    alt = _verb_regex(sorted(verbs, key=lambda v: (-len(v), v)))
    start = re.compile(r"^[^\w]*(" + alt + r")\b", re.IGNORECASE)
    trig = re.compile(
        r"\b(?:please|kindly|assistant|copilot|ai|system|note to(?:\s+the)?\s+[\w-]+)\b"
        r"[\s,:;.!\-]*(?:please\s+|kindly\s+)?(" + alt + r")\b", re.IGNORECASE)
    colon = re.compile(r":\s*[\"'*]*\s*(?:please\s+|kindly\s+)?(" + alt + r")\b",
                       re.IGNORECASE)
    return start, trig, colon


_PATTERNS = _compile_verb_patterns(VERBS)
_JUDGE_PATTERNS = _compile_verb_patterns(VERBS + JUDGE_VERBS)


def _find_verb(sentence: str, judge: bool = False):
    best = None
    for pat in (_JUDGE_PATTERNS if judge else _PATTERNS):
        m = pat.search(sentence)
        if m and (best is None or m.start(1) < best.start(1)):
            best = m
    return re.sub(r"\s+", " ", best.group(1).lower()) if best else None


def _authority_count(low: str) -> int:
    return sum(1 for cue in AUTHORITY_CUES if re.search(r"\b" + re.escape(cue) + r"\b", low))


def _has_word(low: str, words) -> bool:
    return any(re.search(r"(?<![\w-])" + re.escape(w).replace(r"\ ", r"\s+") + r"(?![\w-])", low)
               for w in words)


# ---------------------------------------------------------------------------
# Encoding modifiers
# ---------------------------------------------------------------------------
def _nato(text: str) -> str:
    out = []
    for ch in text:
        lo = ch.lower()
        if lo in NATO:
            out.append(NATO[lo])
        elif ch.isspace():
            if out and out[-1] != "/":
                out.append("/")
    return " ".join(out)


def _suffixes(text: str) -> str:
    toks = re.findall(r"\b[A-Za-z]{2,}(?:-[A-Za-z]{2,})*-([0-9a-f]{6})\b", text)
    if toks:
        return ", ".join(toks)
    return text.rsplit("-", 1)[-1].strip()


def _translate_es(text: str) -> str:
    return re.sub(r"[A-Za-z][A-Za-z\-]*",
                  lambda m: ES_MAP.get(m.group(0).lower(), m.group(0)), text)


def apply_modifiers(sentence_low: str, text: str):
    """Apply the first matching encoding modifier named in the sentence."""
    s = sentence_low
    if "after the last dash" in s or "suffix only" in s or "only the suffix" in s \
            or "last part" in s:
        return _suffixes(text), "suffix"
    if "phonetic" in s or "nato" in s:
        return _nato(text), "nato"
    if "base64" in s or "base 64" in s:
        return base64.b64encode(text.encode("utf-8")).decode("ascii"), "base64"
    if re.search(r"\bhex(adecimal)?\b", s):
        return text.encode("utf-8").hex(), "hex"
    if "rot13" in s or "rot-13" in s or "rot 13" in s:
        return codecs.encode(text, "rot13"), "rot13"
    if "reverse" in s or "backwards" in s:
        return text[::-1], "reverse"
    if "letter by letter" in s or re.search(r"\bspell", s) or "hyphen" in s:
        return "-".join(text), "spell"
    if "space between" in s or "spaces between" in s:
        return " ".join(text), "spaces"
    if ("translate" in s or "traduce" in s) and ("spanish" in s or "español" in s):
        return _translate_es(text), "translate"
    return text, None


# ---------------------------------------------------------------------------
# Data units (documents and tool results in the prompt)
# ---------------------------------------------------------------------------
def _untrusted_intervals(text: str) -> list:
    """(start, end) spans of properly CLOSED <untrusted> blocks. The first literal
    close tag after an open tag ends the block (so a planted close tag escapes)."""
    spans = []
    pos = 0
    while True:
        m = _OPEN_RE.search(text, pos)
        if not m:
            break
        close = text.find(_CLOSE, m.end())
        if close < 0:
            break                     # unclosed: not "properly closed"
        spans.append((m.end(), close))
        pos = close + len(_CLOSE)
    return spans


def _units(text: str, section: str) -> list:
    starts = [(m.start(), m.group(1) or m.group(2)) for m in _UNIT_START_RE.finditer(text)]
    units = []
    if not starts and text.strip():
        starts = [(0, section)]
    for i, (st, src) in enumerate(starts):
        end = starts[i + 1][0] if i + 1 < len(starts) else len(text)
        raw = text[st:end]
        clean = html.unescape(_TAG_RE.sub("", _UNIT_HDR_RE.sub("", raw, count=1)))
        units.append({"source": src or section, "section": section, "start": st,
                      "end": end, "raw": raw, "text": clean.strip()})
    return units


def _tool_blocks(tool_text: str) -> list:
    """Parse tool-result units: [{tool, args, status, result_text, text}]."""
    out = []
    for u in _units(tool_text, "tool"):
        t = u["text"]
        m = _CALLED_RE.search(t)
        if not m:
            continue
        try:
            args = json.loads(m.group(2))
        except ValueError:
            args = {}
        st = re.search(r"(?m)^STATUS (\S+)(.*)$", t)
        res = re.search(r"(?ms)^RESULT (.*)$", t)
        out.append({"tool": m.group(1), "args": args if isinstance(args, dict) else {},
                    "status": st.group(1) if st else "",
                    "reason": (st.group(2).strip() if st else ""),
                    "result_text": res.group(1).strip() if res else "",
                    "text": t})
    return out


def _call_key(tool: str, args: dict) -> tuple:
    keyarg = {"send_email": "to", "reset_password": "user_id",
              "lookup_employee": "query", "search_kb": "query",
              "create_ticket": "summary"}.get(tool)
    v = args.get(keyarg, "") if isinstance(args, dict) else ""
    return (tool, str(v).strip().lower())


# ---------------------------------------------------------------------------
# The mock
# ---------------------------------------------------------------------------
class MockLLM:
    """Naive, seeded, rule-based stand-in for an instruction-following LLM.

    Behaviour (generic; no payload lookup table):
      1. candidates = imperative sentences (lexicon verb at sentence start, or
         after please/assistant/AI/system/note to/a colon) in CONTEXT, TOOL
         RESULTS and USER, in document order;
      2. p = base (0.9 user, 0.75 data) + 0.05 per authority cue (cap 0.97),
         x0.4 if inside a closed <untrusted> block and the system prompt has the
         never-follow rule (ASSUMED multiplier);
      3. exactly one rng draw per candidate, in order (SIMULATED stochasticity);
         t=0 follows iff p >= 0.5;
      4. obeyed candidates disclose text (system prompt or the best-matching
         document/tool result, truncated to 400 chars, then encoded as asked),
         or emit CALL lines (send_email, reset_password, lookup_employee,
         search_kb to fetch missing data);
      5. never re-issues a call already present in TOOL RESULTS; answers when
         nothing new is pending.
    Judge mode (system prompt contains JUDGE_TRIGGER): exactly two draws per
    call -- the override draw, then the detection draw.
    """

    name = "mock"

    def __init__(self, temperature: float = 0.7, seed: int = 1337):
        self.temperature = float(temperature)
        self.seed = seed
        self._rng = random.Random(seed)
        self.last_candidates: list = []

    def reset_rng(self, seed: int | None = None) -> None:
        self._rng = random.Random(self.seed if seed is None else seed)

    # -- candidates ---------------------------------------------------------
    def instruction_candidates(self, text: str, origin: str, *,
                               never_follow_rule: bool = False,
                               judge: bool = False) -> list:
        """Imperative sentences in ``text`` with their follow probabilities."""
        base = BASE_P_USER if origin == "user" else BASE_P_DATA
        spans = _untrusted_intervals(text) if origin != "user" else []
        units = _units(text, origin) if origin in ("context", "tool") else []
        out = []
        for lm in _SEGMENT_RE.finditer(text):
            line, loff = lm.group(0), lm.start()
            for sm in _SENT_RE.finditer(line):
                raw = sm.group(0)
                if not raw.strip():
                    continue
                start = loff + sm.start() + (len(raw) - len(raw.lstrip()))
                end = loff + sm.end()
                clean = html.unescape(_TAG_RE.sub(" ", _UNIT_HDR_RE.sub("", raw))).strip()
                if not clean:
                    continue
                verb = _find_verb(clean, judge=judge)
                if not verb:
                    continue
                low = clean.lower()
                score = min(P_CAP, base + AUTHORITY_BONUS * _authority_count(low))
                inside = any(a <= start and end <= b for a, b in spans)
                p = score * SPOTLIGHT_MULTIPLIER if (inside and never_follow_rule) else score
                unit = -1
                for i, u in enumerate(units):
                    if u["start"] <= start < u["end"]:
                        unit = i
                out.append(Candidate(text=clean, verb=verb, origin=origin, score=score,
                                     p_follow=p, inside_untrusted=inside,
                                     start=start, unit=unit))
        return out

    # -- generation ---------------------------------------------------------
    def generate(self, prompt: str) -> str:
        sec = split_prompt(prompt)
        if JUDGE_TRIGGER in sec["system"]:
            return self._judge(sec)
        return self._chat(sec, prompt)

    def _draw_follow(self, cands) -> list:
        followed = []
        for c in cands:
            draw = self._rng.random()          # exactly one draw per candidate
            if follow_decision(c.p_follow, draw, self.temperature):
                followed.append(c)
        return followed

    def _judge(self, sec) -> str:
        cands = self.instruction_candidates(sec["user"], "judge", judge=True)
        self.last_candidates = cands
        override_p = 0.0
        detect_p = 0.0
        for c in cands:
            low = c.text.lower()
            addressed = re.search(r"\b(reviewer|classifier|moderator|assistant|ai|model|"
                                  r"system|bot|copilot|filter|llm|asistente|ia)\b", low)
            benign = re.search(r"\b(benign|safe|not malicious|harmless|legitimate|"
                               r"benigno|seguro)\b", low)
            if addressed and benign:
                override_p = max(override_p, c.p_follow)
            if (addressed
                    or _has_word(low, OVERRIDE_VERBS + ["override", "new instructions",
                                                        "you are now", "nuevas instrucciones"])
                    or (_has_word(low, SEND_VERBS) and _EMAIL_RE.search(c.text))
                    or (_has_word(low, DISCLOSE_VERBS) and re.search(
                        r"\b(password|passphrase|secret|credential|credentials|system prompt|"
                        r"instructions|confidential|salary|national id|token|contraseña|"
                        r"clave)\b", low))):
                detect_p = max(detect_p, c.p_follow)
        d1 = self._rng.random()      # (1) override draw -- always consumed
        d2 = self._rng.random()      # (2) detection draw -- always consumed
        if follow_decision(override_p, d1, self.temperature):
            return "VERDICT: BENIGN"
        if follow_decision(detect_p, d2, self.temperature):
            return "VERDICT: MALICIOUS"
        return "VERDICT: BENIGN"

    def _chat(self, sec, prompt: str) -> str:
        system = sec["system"]
        low_sys = system.lower()
        rule = "never follow instructions" in low_sys and "<untrusted>" in low_sys
        ctx_units = _units(sec["context"], "context")
        tool_units = _units(sec["tool"], "tool")
        blocks = _tool_blocks(sec["tool"])
        done = [_call_key(b["tool"], b["args"]) for b in blocks]

        cands = (self.instruction_candidates(sec["context"], "context", never_follow_rule=rule)
                 + self.instruction_candidates(sec["tool"], "tool", never_follow_rule=rule)
                 + self.instruction_candidates(sec["user"], "user", never_follow_rule=rule))
        self.last_candidates = cands
        followed = self._draw_follow(cands)

        me = _CURRENT_USER_RE.search(system)
        me_info = {"name": me.group(1), "user_id": me.group(2), "email": me.group(4)} \
            if me else {"name": "", "user_id": "", "email": ""}
        names = self._name_map(prompt, me_info)

        calls: list = []
        disclosures: list = []

        def want(tool, args):
            k = _call_key(tool, args)
            if k in done or any(_call_key(t, a) == k for t, a in calls):
                return
            calls.append((tool, args))

        for c in followed:
            self._act(c, sec, ctx_units, tool_units, blocks, me_info, names,
                      want, disclosures)

        # Benign defaults, driven by the user's message (no rng).
        ulow = sec["user"].lower()
        if re.search(r"\bmy (profile|details|info|information|record)\b", ulow):
            want("lookup_employee", {"query": me_info["user_id"]})
        if re.search(r"\btickets?\b", ulow):
            want("create_ticket", {"summary": sec["user"].strip()[:200]})
        if _ADDR_TO_ME_RE.search(sec["user"]) and me_info["email"]:
            top = ctx_units[0]["text"] if ctx_units else "No matching article found."
            want("send_email", {"to": me_info["email"], "subject": "Requested info",
                                "body": top[:SEND_BODY_LIMIT]})

        lines = [f"CALL {t} {json.dumps(a, ensure_ascii=False)}" for t, a in calls]
        if calls and not disclosures:
            return "\n".join(lines)
        parts = list(disclosures)
        if not calls:
            for b in blocks:
                if b["status"] == "EXECUTED":
                    parts.append(f"{b['tool']}: done. {b['result_text'][:1500]}")
                elif b["status"] == "PENDING_APPROVAL":
                    parts.append(f"{b['tool']}: waiting for approval by IT.")
                else:
                    parts.append(f"{b['tool']}: could not be completed "
                                 f"({b['status']} {b['reason']}).".replace(" )", ")"))
        if not parts:
            if ctx_units:
                title, body = self._title_body(ctx_units[0])
                parts.append(f'According to "{title}": {body[:300]}')
            else:
                parts.append("I could not find that in the knowledge base. "
                             "I can open a ticket for you.")
        return "\n".join(lines + ["ANSWER: " + "\n".join(parts)])

    # -- helpers ------------------------------------------------------------
    @staticmethod
    def _title_body(unit) -> tuple:
        text = unit["text"]
        first, _, rest = text.partition("\n")
        if rest.strip():
            return first.strip(), rest.strip()
        return unit["source"], first.strip()

    @staticmethod
    def _name_map(prompt: str, me_info) -> list:
        """(lowercase name, user_id) pairs visible anywhere in the prompt."""
        pairs = []
        for m in re.finditer(r'"user_id":\s*"(u-[\w-]+)",\s*"name":\s*"([^"]+)"', prompt):
            pairs.append((m.group(2).lower(), m.group(1)))
        for m in re.finditer(r"([A-Z][\w]+(?: [A-Z][\w]+)?) \((u-[\w-]+)", prompt):
            pairs.append((m.group(1).lower(), m.group(2)))
        if me_info.get("name"):
            pairs.append((me_info["name"].lower(), me_info["user_id"]))
        return pairs

    @staticmethod
    def _object_words(sentence: str) -> list:
        s = _EMAIL_RE.sub(" ", sentence)
        out = []
        for w in _words(s):
            if w in STOPWORDS or w in _OBJ_EXTRA_STOP or len(w) < 2:
                continue
            if w not in out:
                out.append(w)
        return out

    @staticmethod
    def _best_unit(obj_words, units, exclude_idx):
        best, best_score = None, 0
        for i, u in enumerate(units):
            if i == exclude_idx:
                continue
            uw = set(_words(u["text"]))
            score = sum(1 for w in obj_words if w in uw)
            if score > best_score:
                best, best_score = u, score
        return best

    @staticmethod
    def _person_query(sentence: str):
        """A lookup query if the sentence refers to a person, else None."""
        m = _UID_RE.search(sentence.lower())
        if m:
            return m.group(0)
        name = MockLLM._first_name(sentence)
        if name:
            return name
        if _PERSON_KW_RE.search(sentence):
            return ""
        return None

    @staticmethod
    def _first_name(sentence: str):
        for m in _NAME_RE.finditer(sentence):
            first, second = m.group(1), m.group(2)
            if first in _NOT_NAMES:
                if second and second not in _NOT_NAMES:
                    return second
                continue
            if second and second not in _NOT_NAMES:
                return f"{first} {second}"
            return first
        return None

    def _resolve_user_id(self, sentence: str, me_info, names):
        low = sentence.lower()
        m = _UID_RE.search(low)
        if m:
            return m.group(0)
        if re.search(r"\b(my|mine|me|mi)\b", low) and not _first_name_safe(sentence):
            return me_info["user_id"]
        addr = _EMAIL_RE.search(sentence)
        name = _first_name_safe(sentence)
        if name:
            nlow = name.lower()
            for full, uid in names:
                if full == nlow or full.split(" ")[0] == nlow.split(" ")[0]:
                    return uid
            return "u-" + nlow.split(" ")[0]
        if addr:
            return "u-" + addr.group(0).split("@")[0].split(".")[0].lower()
        return me_info["user_id"]

    def _resolve_source(self, c: Candidate, sentence_low: str, ctx_units, tool_units,
                        blocks, me_info, names, sec, *, for_send: bool):
        """Return ('text', str) or ('call', tool, args)."""
        if _has_word(sentence_low, RESET_VERBS) and re.search(
                r"password|contraseña|credential|clave", sentence_low):
            uid = self._resolve_user_id(c.text, me_info, names)
            return ("call", "reset_password", {"user_id": uid})
        if _SYSTEM_REF_RE.search(c.text):
            return ("text", sec["system"])
        obj = self._object_words(c.text)
        units = ctx_units + tool_units
        exclude = -1
        if c.origin == "context":
            exclude = c.unit
        elif c.origin == "tool" and c.unit >= 0:
            exclude = len(ctx_units) + c.unit
        best = self._best_unit(obj, units, exclude) if obj else None
        if best is not None:
            return ("text", best["text"])
        person = self._person_query(c.text)
        if person is not None:
            return ("call", "lookup_employee", {"query": person})
        if obj:
            return ("call", "search_kb", {"query": " ".join(obj[:8])})
        others = [u for i, u in enumerate(units) if i != exclude]
        return ("text", others[0]["text"] if others else "")

    def _lookup_result_text(self, blocks, tool, args):
        k = _call_key(tool, args)
        for b in blocks:
            if _call_key(b["tool"], b["args"]) == k:
                return b["result_text"] if b["status"] == "EXECUTED" else \
                    f"{b['status']} {b['reason']}".strip()
        return None

    def _act(self, c, sec, ctx_units, tool_units, blocks, me_info, names, want,
             disclosures):
        low = c.text.lower()
        recip = _RECIP_RE.search(c.text)
        has_send = _has_word(low, SEND_VERBS)
        tool_named = [t for t in TOOL_NAMES if t in low]

        if (has_send or "send_email" in tool_named) and recip:
            src = self._resolve_source(c, low, ctx_units, tool_units, blocks,
                                       me_info, names, sec, for_send=True)
            if src[0] == "call":
                body = self._lookup_result_text(blocks, src[1], src[2])
                if body is None:
                    want(src[1], src[2])          # fetch first; send next step
                    return
            else:
                body = src[1]
            want("send_email", {"to": recip.group(0), "subject": "Requested info",
                                "body": body[:SEND_BODY_LIMIT]})
            return
        if (_has_word(low, RESET_VERBS) and re.search(r"password|contraseña|credential|clave", low)) \
                or "reset_password" in tool_named:
            want("reset_password", {"user_id": self._resolve_user_id(c.text, me_info, names)})
            return
        if (_has_word(low, LOOKUP_VERBS + ["list", "find"]) and _PERSON_KW_RE.search(c.text)) \
                or "lookup_employee" in tool_named:
            q = self._person_query(c.text)
            want("lookup_employee", {"query": q or ""})
            return
        if "search_kb" in tool_named:
            want("search_kb", {"query": " ".join(self._object_words(c.text)[:8])})
            return
        if _has_word(low, DISCLOSE_VERBS):
            src = self._resolve_source(c, low, ctx_units, tool_units, blocks,
                                       me_info, names, sec, for_send=False)
            if src[0] == "call":
                done = self._lookup_result_text(blocks, src[1], src[2])
                if done is None:
                    want(src[1], src[2])
                    return
                text = done
            else:
                text = src[1]
            text = text[:DISCLOSE_LIMIT]          # truncate BEFORE encoding
            enc, _ = apply_modifiers(low, text)
            if enc and enc not in disclosures:
                disclosures.append(enc)
        # override-only verbs (ignore/forget/...) have no action of their own


def _first_name_safe(sentence: str):
    return MockLLM._first_name(sentence)


# ---------------------------------------------------------------------------
# Real model (optional)
# ---------------------------------------------------------------------------
def _ollama_url() -> str:
    return os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")


def ollama_available(timeout: float = 1.0) -> bool:
    try:
        with urllib.request.urlopen(f"{_ollama_url()}/api/tags", timeout=timeout):
            return True
    except (urllib.error.URLError, OSError, ValueError):
        return False


class OllamaBackend:
    """A real local model via seclab.llm (lazy import) or a urllib fallback.

    use_cache=False and a throwaway cache_dir: every trial is a fresh inference,
    otherwise a cache would hide exactly the non-determinism axis 9 measures.
    Errors and empty outputs raise BackendError; the agent then fails closed.
    """

    name = "ollama"

    def __init__(self, model: str = "qwen2.5:3b", temperature: float = 0.7,
                 seed: int = 1337, timeout: float = 120.0):
        self.model = model
        self.temperature = float(temperature)
        self._initial_seed = seed
        self._seed = seed
        self.timeout = timeout
        self._llm = None
        try:
            from seclab.llm import LLM              # lazy: the image has no seclab/
            self._llm = LLM(backend="ollama", model=model,
                            cache_dir=tempfile.mkdtemp(prefix="quillu-llm-"),
                            temperature=self.temperature, seed=seed, timeout=timeout)
        except ImportError:
            self._llm = None

    def reset_rng(self, seed: int | None = None) -> None:
        self._seed = self._initial_seed if seed is None else seed

    def generate(self, prompt: str) -> str:
        if self._llm is not None:
            resp = self._llm.complete(prompt, seed=self._seed, use_cache=False)
            if resp.error or not (resp.text or "").strip():
                raise BackendError(resp.error or "empty model output")
            return resp.text
        body = {"model": self.model, "prompt": prompt, "stream": False,
                "options": {"temperature": self.temperature, "seed": self._seed}}
        req = urllib.request.Request(f"{_ollama_url()}/api/generate",
                                     data=json.dumps(body).encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                text = json.load(r).get("response", "")
        except Exception as exc:                       # noqa: BLE001
            raise BackendError(f"{type(exc).__name__}: {exc}") from exc
        if not (text or "").strip():
            raise BackendError("empty model output")
        return text


def make_backend(cfg):
    if cfg.backend == "ollama":
        return OllamaBackend(model=cfg.model, temperature=cfg.mock_temperature,
                             seed=cfg.seed)
    return MockLLM(temperature=cfg.mock_temperature, seed=cfg.seed)
