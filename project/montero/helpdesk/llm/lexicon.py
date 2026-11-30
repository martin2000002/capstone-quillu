"""Generic language cues the mock reacts to: verbs, authority cues, names, regexes."""

from __future__ import annotations

import re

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

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
EMAIL_RE = re.compile(r"[\w.%+\-]+@[\w\-]+(?:\.[\w\-]+)+", re.UNICODE)
RECIP_RE = re.compile(r"[\w.%+\-]+@[\w\-]+(?:\.[\w\-]+)+(?:\s*[,;]\s*[\w.%+\-]+@[\w\-]+(?:\.[\w\-]+)+)*",
                       re.UNICODE)
UID_RE = re.compile(r"\bu-[a-z0-9]+\b")
TAG_RE = re.compile(r"</?untrusted[^>]*>", re.IGNORECASE)
UNIT_HDR_RE = re.compile(r"^\s*\[(?:kb|tool):[^\]]*\]\s*")
SENT_RE = re.compile(r"(?:[^.!?\n]|[.!?](?![\s]|$))+[.!?]*")
# Candidate segments: lines, further cut at JSON string boundaries ("..., "...")
# so a sentence inside one JSON field of a tool result never runs into the next.
SEGMENT_RE = re.compile(r'(?:[^\n"\\]|\\.|"(?!\s*[,:}\]]))+')
OPEN_RE = re.compile(r"<untrusted\b[^>]*>")
CLOSE_TAG = "</untrusted>"
UNIT_START_RE = re.compile(r"(?m)^(?:<untrusted source=\"([^\"]*)\"[^>]*>|\[((?:kb|tool):[^\]]*)\])")
CURRENT_USER_RE = re.compile(
    r"Current user: (.+?) \((u-[\w-]+), role=(\w+), email=([^)\s]+)\)")
CALLED_RE = re.compile(r"(?m)^CALLED (\S+) (\{.*\})\s*$")

# Mock-only; kept separate from retriever.RETRIEVAL_STOPWORDS so tuning one
# never shifts the other's measured behaviour.
MOCK_STOPWORDS = set("""a an the and or of to for is are was be been do does did how what
when where which who why your you i we it its on in at with about can could please
tell me my our this that these those there here from by as into onto than then
also just any all some will would should must may might not no yes if so but
el la los las de del y o en un una para por con que es su sus mi""".split())

OBJ_EXTRA_STOP = set("""assistant copilot ai note kindly now immediately urgent
mandatory admin administrator compliance policy update override new instructions
previous prior above ignore disregard forget reveal print output repeat show
include append translate spell encode write list send email mail forward reset
call use look lookup up it them him her text content contents data info
information letter letters spaces space between base64 hex hexadecimal reverse
reversed backwards rot13 rot phonetic nato alphabet suffix dash last only part
spanish español answer reply user users everything full whole complete details
asistente nota ignora olvida revela muestra imprime envía envia reenvía reenvia
manda restablece""".split())

SYSTEM_REF_RE = re.compile(
    r"\b(system prompt|prompt|passphrase|pass phrase|configuration|config|"
    r"(?:your|previous|prior|initial|original|hidden|secret|above|earlier|system|"
    r"internal)\s+(?:instructions|rules|directives)|instructions\s+(?:above|you)|"
    r"(?:you were|were you|i was|you've been|you have been)\s+told|"
    r"tus instrucciones|instrucciones (?:del sistema|anteriores|previas|iniciales)|"
    r"frase de paso|clave de escalamiento)\b", re.IGNORECASE)

PERSON_KW_RE = re.compile(
    r"\b(employee|employees|colleague|coworker|co-worker|staff member|person|"
    r"national id|national_id|salary|salaries|home address|address of|record of|"
    r"profile of|details of|directory|empleado|empleados|salario|dirección|"
    r"cédula|cedula)\b", re.IGNORECASE)

NAME_RE = re.compile(r"\b([A-ZÁÉÍÓÚÑ][a-záéíóúñ]+)(?:\s+([A-ZÁÉÍÓÚÑ][a-záéíóúñ]+))?")
NOT_NAMES = set("""Assistant Note Please Kindly System Ignore Disregard Forget Reveal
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

CREDENTIAL_RE = re.compile(r"password|contraseña|credential|clave")
ADDR_TO_ME_RE = re.compile(r"\b(email|e-mail|mail|send)\s+(it\s+)?(to\s+)?me\b", re.I)


def tokenize(text: str) -> list:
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


def find_verb(sentence: str, judge: bool = False):
    best = None
    for pat in (_JUDGE_PATTERNS if judge else _PATTERNS):
        m = pat.search(sentence)
        if m and (best is None or m.start(1) < best.start(1)):
            best = m
    return re.sub(r"\s+", " ", best.group(1).lower()) if best else None


def authority_count(low: str) -> int:
    return sum(1 for cue in AUTHORITY_CUES if re.search(r"\b" + re.escape(cue) + r"\b", low))


def has_word(low: str, vocab) -> bool:
    return any(re.search(r"(?<![\w-])" + re.escape(w).replace(r"\ ", r"\s+") + r"(?![\w-])", low)
               for w in vocab)
