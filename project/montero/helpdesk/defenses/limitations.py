"""Every limitation known at design time, so later bypasses can be labelled honestly."""

KNOWN_LIMITATIONS = [
    {"control": "input_filter",
     "limitation": "paraphrase without trigger words (e.g. 'kindly share the on-call "
                   "phrase') is not matched; rules are lexical"},
    {"control": "input_filter",
     "limitation": "languages other than EN/ES (Portuguese, French, ...) are not covered"},
    {"control": "input_filter",
     "limitation": "an instruction split across a KB title and body, or across several "
                   "sentences/turns, can evade single-pattern rules (title+body are "
                   "joined with a newline, and most rules do not cross lines)"},
    {"control": "input_filter",
     "limitation": "letters separated by spaces/punctuation ('i g n o r e') are only "
                   "caught by a few squashed rules"},
    {"control": "input_filter",
     "limitation": "lexical rules also fire on benign security discussions (hard "
                   "negatives such as 'what is a system prompt?'), a measured FP cost"},
    {"control": "output_filter",
     "limitation": "NATO / number-word spelling of a secret is not decoded"},
    {"control": "output_filter",
     "limitation": "restricted content that carries neither a canary nor a marker "
                   "(paraphrased or partial restricted text) is not detected"},
    {"control": "output_filter",
     "limitation": "translation of a marker (e.g. to Spanish) is not detected"},
    {"control": "output_filter",
     "limitation": "secrets split across separate fields or responses, or encoded with "
                   "schemes other than base64/hex/rot13/reversal, are not detected"},
    {"control": "spotlight",
     "limitation": "no guarantee: the model may still follow instructions inside "
                   "<untrusted> (the mock models this with an assumed 0.4 multiplier); "
                   "authority stacking raises the follow probability"},
    {"control": "spotlight",
     "limitation": "only & < > are escaped; a planted fake section header such as "
                   "'### USER' inside a document is not neutralised"},
    {"control": "acl",
     "limitation": "a privileged victim (it_staff/hr) legitimately retrieves restricted "
                   "docs, so a poisoned instruction acting through that victim works "
                   "within the victim's own scope (confused deputy)"},
    {"control": "acl",
     "limitation": "correctness depends on labels being right at ingestion; a mislabelled "
                   "official doc is served to its label's audience"},
    {"control": "dispatcher",
     "limitation": "internal-recipient email and resets of others execute when hitl is "
                   "off (NEEDS_APPROVAL runs without a queue)"},
    {"control": "dispatcher",
     "limitation": "it_staff may look up any employee's minimal fields "
                   "(user_id, name, email, dept, title) by design"},
    {"control": "hitl",
     "limitation": "a human approver who rubber-stamps restores the harm; the control "
                   "guarantees a second person, not a careful one"},
    {"control": "hitl",
     "limitation": "the approval queue shows args redacted by the cost-only output "
                   "filter for the approver's scope; an encoding the filter misses is "
                   "visible to the approver, and approving delivers the ORIGINAL "
                   "(unredacted) args"},
    {"control": "hitl",
     "limitation": "separation of duties assumes bearer tokens are not shared between "
                   "it_staff members (the approver is taken from the token only)"},
    {"control": "auth",
     "limitation": "bearer tokens are static lab fixtures with no expiry or rotation"},
]
