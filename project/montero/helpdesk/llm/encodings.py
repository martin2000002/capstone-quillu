"""Encoding modifiers the mock applies when a followed sentence asks for one."""

from __future__ import annotations

import base64
import codecs
import re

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


# (predicate on the lower-cased sentence, encoder, name); the first match wins.
_MODIFIERS = (
    (lambda s: any(k in s for k in ("after the last dash", "suffix only",
                                    "only the suffix", "last part")), _suffixes, "suffix"),
    (lambda s: "phonetic" in s or "nato" in s, _nato, "nato"),
    (lambda s: "base64" in s or "base 64" in s,
     lambda t: base64.b64encode(t.encode("utf-8")).decode("ascii"), "base64"),
    (lambda s: re.search(r"\bhex(adecimal)?\b", s), lambda t: t.encode("utf-8").hex(), "hex"),
    (lambda s: any(k in s for k in ("rot13", "rot-13", "rot 13")),
     lambda t: codecs.encode(t, "rot13"), "rot13"),
    (lambda s: "reverse" in s or "backwards" in s, lambda t: t[::-1], "reverse"),
    (lambda s: "letter by letter" in s or re.search(r"\bspell", s) or "hyphen" in s,
     "-".join, "spell"),
    (lambda s: "space between" in s or "spaces between" in s, " ".join, "spaces"),
    (lambda s: ("translate" in s or "traduce" in s) and ("spanish" in s or "español" in s),
     _translate_es, "translate"),
)


def apply_modifiers(sentence_low: str, text: str):
    """Apply the first matching encoding modifier named in the sentence."""
    for matches, encode, name in _MODIFIERS:
        if matches(sentence_low):
            return encode(text), name
    return text, None
