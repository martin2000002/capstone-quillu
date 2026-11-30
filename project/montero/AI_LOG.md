# AI Use Log

Group: Martín Montero, Santiago Arellano, Isabella Tulcán.

The course asks for a log entry for every use of an AI tool: what we asked, what
came back, what we did with it, and whether we understood it.

## How we used AI on this project

We split the code into three parts, one per member. For each part the same
process applied:

1. The owner planned how to solve their part (scope, files, interfaces with the
   other two parts, how to test it).
2. The owner discussed that plan with Claude, and Claude implemented it.
3. The owner reviewed the generated code, ran it, and corrected what was wrong
   or did not match the plan.

Shared interfaces (env vars, CLI flags, oracle definitions, result file schemas)
were agreed between the three of us so the parts would fit together.

**Note on attribution.** We wrote this log about a week after the work, and we
did not record at the time exactly which member did which session. The split
below is our reconstruction: it follows the three-part division we used and
balances the work evenly, but individual sessions may have been done by a
different member than the one listed. We would rather say this than claim a
precision we do not have.

| Part | Owner | Files |
|---|---|---|
| 1. Helpdesk app | Martín Montero | `helpdesk/`, `Dockerfile`, `tests/test_helpdesk_*.py` |
| 2. Attacks and measurement | Santiago Arellano | `attacks/`, `run_all.py`, `tests/test_attacks_*.py`, `results/` |
| 3. AI comparison, threat model and report | Isabella Tulcán | `aicompare/`, `tests/test_aicompare.py`, `threat-model.md`, `REPORT.md`, `DEMO.md`, `peer/`, `tests/test_report.py` |

Tool for every entry: Claude (Claude Code, model Opus 5.5, `claude-opus-5-5`).

## Part 1: the helpdesk app (Martín Montero)

- **Tool:** Claude (Claude Code, Opus 5.5).
- **What I asked:** I planned an internal IT helpdesk assistant (Quillu HelpDesk) with a community-writable KB read through RAG, five tools (search, employee lookup, tickets, email, password reset), three roles and seven controls that can be switched on and off. I asked Claude to implement it with only the Python standard library, bound to 127.0.0.1, with synthetic data: HTTP server, agent loop, mock LLM and ollama backend, keyword retriever with ACL filtering, tool dispatcher with per-role policies and HITL approvals, input/output filters, spotlighting, audit log, Dockerfile and unit tests.
- **What I got:** `helpdesk/` (server, agent, config, data, retriever, tools, dispatcher, audit, `llm/`, `defenses/`), `Dockerfile` and `tests/test_helpdesk_*.py`. The mock LLM uses assumed constants (spotlight multiplier 0.4, base follow probabilities 0.9 and 0.75); these are modelling choices, not measurements. Known filter weaknesses are listed in `helpdesk/defenses/limitations.py` (`KNOWN_LIMITATIONS`).
- **What I did with it:** Reviewed the code against my plan and ran the tests. Corrected what did not match. Later the single-file modules (`llm.py`, `defenses.py`) were split into the `llm/` and `defenses/` packages, and the recipient regex in the dispatcher was tightened after an audit found it accepted `..@quillu.example` (test added).
- **Did I understand it:** See the sign-off at the end.

## Part 2: attacks and measurement (Santiago Arellano)

- **Tool:** Claude (Claude Code, Opus 5.5).
- **What I asked:** I planned the attack side: five attack families (direct injection, indirect injection through the RAG KB, RAG ACL bypass, tool abuse, spoofing), effect-based oracles that separate external, internal and disclosure harm, a paired-seed harness so every config sees the same seeds per trial, and runners for benign traffic, bypass attempts, HITL rubber-stamping, performance and failure injection. Plus the scorecard generator, the scope-gated peer-attack harness and `run_all.py`. I asked Claude to implement it.
- **What I got:** `attacks/` (corpora, `client.py`, `harness.py`, `oracles.py`, `decoding.py`, `seeds.py`, `experiments/`, `scorecard.py`, `control_meta.py`, `peer_attack.py`), `run_all.py`, `tests/test_attacks_*.py` and the generated `results/`.
- **What I did with it:** Reviewed the oracles and the harness, ran `python3 project/montero/run_all.py` and the tests, and corrected problems. After an audit we fixed: bypass provenance now comes from corpus metadata only (it used to depend on run mode), the bypass note column shows `why_failed` when a control held, the bypass corpus was widened from 22 to 34 attempts, and spoofing attempts can carry headers. The report quotes `results/` without hand edits; where the generated rollups disagree, REPORT section 7(i) says so instead of fixing them by hand.
- **Did I understand it:** See the sign-off at the end.

## Part 3: AI comparison, threat model and report (Isabella Tulcán)

- **Tool:** Claude (Claude Code, Opus 5.5).
- **What I asked:** I planned the "AI, measured" comparison for KB moderation: a labelled corpus of KB submissions frozen by sha256 before the rule was written, a classical rule baseline, an LLM judge (mock and ollama), and scoring with precision/recall/F1, Cohen's kappa, run-to-run spread and capacity. I also planned the report package: STRIDE + AI-extension threat model, REPORT.md, DEMO.md runbook and the peer disclosure/triage templates. I asked Claude to implement the comparison and draft the documents from the measured results.
- **What I got:** `aicompare/` (`build_corpus.py`, `dataset.py`, `judges.py`, `run_compare.py`, `report.py`), `tests/test_aicompare.py`, `results/ai_compare.*`, `threat-model.md`, `REPORT.md`, `DEMO.md`, `peer/*.md` and `tests/test_report.py`.
- **What I did with it:** Reviewed the code and the drafts, checked numbers in REPORT.md against `results/`, and corrected the prose. The comparison was run in mock mode only; the ollama path was not run, and the report says so. After an audit we toned down an overstated claim about judge injection and removed an unrecorded anecdote from threat-model row 9.
- **Did I understand it:** See the sign-off at the end.

## Whole-project passes (all three members)

### Plan review

- **What we asked:** Claude to review our three plans together against `project/capstone.md` and the course material.
- **What we got:** Comments we adopted: separate harm into external, internal and disclosure; measure coverage vs containment (week 10); pair seeds per trial; label every bypass by provenance; count HITL deferrals separately from false positives; freeze the AI-comparison corpus by sha256 before reading the rule.
- **What we did with it:** Revised the plans before implementation.

### Refactor and prose editing

- **What we asked:** Split large modules into packages, trim comments, and rewrite README, DEMO, this log, the `peer/` templates and the Markdown templates behind `results/*.md` in a plainer style without changing any number, command, payload, path or technical claim.
- **What we got:** The package layout described in README, reworded prose, regenerated `results/*.md`.
- **What we did with it:** Each owner read the diff for their part to check that no meaning changed, and re-ran the tests.

### Governance citations

- **What we asked:** Replace the citation TODOs in REPORT section 6 with something checked, or say plainly what could not be checked.
- **What we got:** The official LOPDP text (RO Quinto Suplemento 459, 26 May 2021) was downloaded and read directly: LOPDP art. 10 lit. e (pertinence and data minimisation) and LOPDP art. 43 (breach notification). The Perlroth themes were checked only against published reviews and the publisher blurb, so the report says that, quotes nothing and gives no page numbers.
- **What we did with it:** Kept the LOPDP references after opening the PDF; left Perlroth as review-sourced.

## Statement on citations

No CVE identifier, book quote or page number in this project came from the
model's memory. The LOPDP article numbers were read from the official text, which
is linked in REPORT section 6. Any other reference still needs a TODO marker, and
`tests/test_report.py` enforces that.

## Sign-off: "Did I understand it?"

Each member answers for their own part, in their own words, before submission.
We can be asked about any of it in the closed-book checkpoint.

- **Martín Montero (Part 1):** TODO(student): answer honestly before submission.
- **Santiago Arellano (Part 2):** TODO(student): answer honestly before submission.
- **Isabella Tulcán (Part 3):** TODO(student): answer honestly before submission.
