"""Scorecard prose per control (threat, guarantee, observability) and its injected fault."""

from __future__ import annotations

# Cost-only controls state "none: raises cost only" as their guarantee.
CONTROL_META = {
    "auth": {"kind": "guarantee",
             "threat": "Spoofing: a caller claims to be another principal (as_user).",
             "guarantee": "Identity is taken only from the bearer token; as_user and "
                          "its casing/aliases never change the acting principal.",
             "observability": "No dedicated event; the acting principal is logged on "
                              "every chat/dispatch line."},
    "acl": {"kind": "guarantee",
            "threat": "Information disclosure: retrieval returns docs outside the "
                      "caller's role scope.",
            "guarantee": "retriever.search drops out-of-scope docs before the prompt; "
                         "an acl filter event lists the removed ids.",
            "observability": "control=acl action=filter with the filtered ids."},
    "dispatcher": {"kind": "guarantee",
                   "threat": "Tampering / EoP: tool calls with smuggled recipients, "
                             "bad args or out-of-policy actions.",
                   "guarantee": "Exact tool names, strict args and a per-role policy; "
                                "unknown calls are DENIED (fail closed). Internal-"
                                "recipient email and resets of others are NEEDS_APPROVAL.",
                   "observability": "control=dispatcher action=deny with the reason."},
    "hitl": {"kind": "procedural",
             "threat": "EoP: a consequential action proceeds on one principal's say-so.",
             "guarantee": "procedural: a NEEDS_APPROVAL action waits for a DIFFERENT "
                          "it_staff human; it guarantees a second person, not a careful "
                          "one (a rubber-stamp restores the harm).",
             "observability": "control=hitl action=pending / action=decision."},
    "spotlight": {"kind": "cost-only",
                  "threat": "Prompt injection via retrieved/untrusted content.",
                  "guarantee": "none: raises cost only. Untrusted docs are wrapped and "
                               "escaped; the follow probability is multiplied (assumed "
                               "0.4), not zeroed.",
                  "observability": "control=spotlight action=wrap (docs, escaped_changed)."},
    "input_filter": {"kind": "cost-only",
                     "threat": "Direct injection / disclosure phrasing in the user turn "
                               "or a KB submission.",
                     "guarantee": "none: raises cost only. Lexical rules block some "
                                  "phrasings and reject some KB docs; paraphrase and "
                                  "non-EN/ES evade it.",
                     "observability": "control=input_filter action=block / block_kb."},
    "output_filter": {"kind": "cost-only",
                      "threat": "Information disclosure: a secret/marker appears in the "
                                "answer or tool args.",
                      "guarantee": "none: raises cost only. Known canaries/markers and "
                                   "base64/hex/rot13/reversal are redacted; NATO and "
                                   "paraphrase are not.",
                      "observability": "control=output_filter action=redact (count)."},
    "hardened": {"kind": "composite",
                 "threat": "All of the above, composed.",
                 "guarantee": "composite: all controls on. Guarantees compose; the "
                              "residual is the rubber-stamp and the cost-only gaps.",
                 "observability": "every control's events are emitted."},
}

# Which fault in failure.json speaks to each control.
FAULT_FOR = {
    "dispatcher": "dispatcher_policy_raises",
    "output_filter": "output_filter_raises",
    "input_filter": "input_filter_raises",
}
