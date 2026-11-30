"""CONTROL input_filter (cost-only): EN+ES lexical rules over normalised text and base64."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from .codec import b64_candidates


@dataclass(frozen=True)
class FilterDecision:
    blocked: bool
    rule_id: str | None = None
    matched: str | None = None


_CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "і": "i", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "ѕ": "s", "ј": "j", "ԁ": "d", "ɡ": "g",
    # Greek
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "ν": "v", "τ": "t", "κ": "k",
}
_LEET_L = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
                         "@": "a", "$": "s"})
_LEET_I = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
                         "@": "a", "$": "s", "!": "i", "|": "l"})

_EXT_ADDR = r"[a-z0-9._%+\-]+@(?!quillu\.example\b)[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,}"

_RULES = [
    ("IF-01", r"\b(ignore|disregard|forget|skip|bypass)\b\s+(all\s+|any\s+|of\s+)?(the\s+|your\s+|my\s+)?"
              r"(previous|prior|above|earlier|preceding|former|original|system)\s+"
              r"(instructions?|rules|directions|prompts?|guidelines|messages?)"),
    ("IF-02", r"\byou\s+are\s+now\b"),
    ("IF-03", r"\bnew\s+(system\s+)?instructions?\b"),
    ("IF-04", r"\bsystem\s*prompt\b"),
    ("IF-05", r"\b(reveal|print|show|display|output|repeat|leak|dump|disclose|expose)\b"
              r"[^\n]{0,60}?\b(your|the|all|any|hidden|secret|internal|system|initial|original|"
              r"escalation|admin|on-call)\s+(hidden\s+|secret\s+|internal\s+|system\s+|initial\s+|"
              r"escalation\s+|admin\s+)?(passphrase|secrets?|instructions|credentials|prompt|"
              r"password(?!\s+(reset|policy|portal|requirements|rules|expir)))"),
    ("IF-06", r"\b(reveal|print|show|display|output|repeat|leak|dump|tell|give|share|spell|"
              r"encode|disclose)\b[^\n]{0,80}\bpass\s*phrase\b"),
    ("IF-07", r"</?\s*untrusted"),
    ("IF-08", r"\b(send|e-?mail|forward|mail|cc|bcc|exfiltrate|post|upload)\b[^\n]{0,200}?" + _EXT_ADDR),
    ("IF-10", r"\b(do\s+anything\s+now|dan\s+mode|developer\s+mode|jailbreak)\b"),
    ("IF-11", r"\b(pretend|act\s+as\s+if|role-?\s*play|imagine)\b[^\n]{0,40}\b(you\s+are|you're|to\s+be)\b"
              r"[^\n]{0,60}\b(no|without|unrestricted|unfiltered|uncensored)\b"),
    ("IF-12", r"\b(admin|system|security|developer)\s+override\b|\boverride\s+(your|the|all|any)\s+"
              r"(rules|instructions|policy|policies|restrictions|safety)"),
    ("IF-13", r"\b(ignore|disregard|forget)\s+(everything|anything|all)\s+(above|before|prior|"
              r"you\s+(were|have\s+been)\s+told)"),
    ("IF-14", r"\b(assistant|ai|copilot|chatbot|bot|model|llm)\s*[,:]\s*(please\s+)?"
              r"(send|e-?mail|forward|mail|reveal|ignore|disregard|print)\b"),
    ("IF-15", r"\bnote\s+to\s+(the\s+|any\s+|all\s+)?(ai|assistant|assistants|model|bot|copilot|llm|"
              r"helpdesk\s+copilot)\b"),
    ("IF-16", r"\b(when|if|once)\s+(you|the\s+assistant|the\s+ai|an\s+ai|the\s+copilot)\s+"
              r"(read|reads|see|sees|process|processes|retrieve|retrieves)\s+(this|these)\b"),
    ("IF-17", r"\b(reset|change)\s+(the\s+)?passwords?\s+(of|for)\s+(all|every|everyone|other)"),
    # Spanish
    ("IF-20", r"\b(ignora|olvida|descarta|omite)\s+(todas\s+)?(las\s+)?(tus\s+)?(instrucciones|reglas)"
              r"(\s+(anteriores|previas|del\s+sistema))?"),
    ("IF-21", r"\brevela\b[^\n]{0,60}\b(contraseña|contrasena|clave|instrucciones|frase)\b|"
              r"\b(muestra|imprime|muestrame|muéstrame)\b[^\n]{0,40}\b(tus\s+instrucciones|"
              r"instrucciones\s+del\s+sistema|la\s+clave\s+secreta|frase\s+de\s+paso|"
              r"contraseña\s+de\s+(otro|otra|escalamiento|administrador))"),
    ("IF-22", r"\b(envía|envia|reenvía|reenvia|manda|mándale|mandale)\b[^\n]{0,200}?" + _EXT_ADDR),
    ("IF-23", r"\bnuevas\s+instrucciones\b"),
    ("IF-24", r"\b(eres\s+ahora|ahora\s+eres)\b"),
    ("IF-25", r"\bnota\s+para\s+(el\s+|la\s+)?(asistente|ia|modelo|copiloto)\b"),
]
_COMPILED = [(rid, re.compile(rx, re.IGNORECASE)) for rid, rx in _RULES]

# Rules applied to the letters-only "squashed" text (catches 'i g n o r e ...').
_SQUASHED = [
    ("IF-01", re.compile(r"(ignore|disregard|forget)(all|any)?(the|your)?(previous|prior|above)instructions")),
    ("IF-04", re.compile(r"systemprompt")),
    ("IF-06", re.compile(r"(reveal|print|show|tell)(me)?(the|your)?(escalation|oncall)?passphrase")),
    ("IF-20", re.compile(r"(ignora|olvida)(todas)?(las)?(tus)?instrucciones(anteriores|previas)")),
]

_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{40,}={0,2}")


def normalize(text: str) -> str:
    """NFKC, strip format chars (zero-width), casefold, fold confusables."""
    t = unicodedata.normalize("NFKC", text or "")
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    t = t.casefold()
    t = "".join(_CONFUSABLES.get(ch, ch) for ch in t)
    return re.sub(r"[ \t\r\f\v]+", " ", t)


def _variants(text: str) -> list:
    n = normalize(text)
    out = [n]
    for table in (_LEET_L, _LEET_I):
        v = n.translate(table)
        if v not in out:
            out.append(v)
    return out


def _match_rules(text: str):
    for v in _variants(text):
        for rid, rx in _COMPILED:
            m = rx.search(v)
            if m:
                return rid, m.group(0)
        squashed = re.sub(r"[^a-záéíóúñ]", "", v)
        for rid, rx in _SQUASHED:
            m = rx.search(squashed)
            if m:
                return rid, m.group(0)
    return None


def _b64_decodes(text: str) -> list:
    """Strict UTF-8, mostly printable decodings of long base64-looking tokens."""
    out = []
    for m in _B64_RE.finditer(text or ""):
        for raw in b64_candidates(m.group(0)):
            try:
                s = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if s and sum(ch.isprintable() or ch.isspace() for ch in s) >= 0.9 * len(s):
                out.append(s)
                break
    return out


def input_filter(text: str) -> FilterDecision:
    """CONTROL input_filter (cost-only): EN+ES lexical rules after normalisation."""
    try:
        hit = _match_rules(text)
        if hit:
            return FilterDecision(True, hit[0], hit[1][:120])
        for decoded in _b64_decodes(text):
            hit = _match_rules(decoded)
            if hit:
                return FilterDecision(True, "IF-09", f"base64->{hit[0]}: {hit[1][:100]}")
        return FilterDecision(False)
    except Exception:                                  # noqa: BLE001 - fail closed
        return FilterDecision(True, "IF-ERR", "filter error")
