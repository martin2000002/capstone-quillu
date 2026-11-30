# AI Use Log

The course asks for a log entry for every use of an AI tool: what I asked, what
came back, what I did with it, and whether I understood it. I answer the "Did I
understand it" fields myself before submission.

## 2026-11-30: planning the capstone

- **Tool:** Claude (Claude Code, model Opus 5.5, `claude-opus-5-5`), several subagents started by a workflow that I directed.
- **What I asked:** Plan how to build the CMP-5006 capstone: an LLM helpdesk app with RAG and tools, attack families, seven controls with ablations, an AI-vs-classical comparison, and a report. Split the work into packages (WP1 app, WP2 attacks and measurement, WP3 AI comparison, WP4 report).
- **What I got:** A written plan. It set package boundaries, who owns which file, the shared interfaces (env vars, CLI flags, oracle definitions, result file schemas) and acceptance checks.
- **What I did with it:** I used it as the work breakdown and kept its scenario (Quillu HelpDesk, five synthetic users, community KB) and its control list.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: reviewing the plan

- **Tool:** Claude (Claude Code, model Opus 5.5), plan-review subagents.
- **What I asked:** Review the plan against the capstone requirements and the course material, and keep iterating until it was ready.
- **What I got:** Review comments, including:
  - separate harm into external, internal and disclosure;
  - measure coverage vs containment (week 10);
  - pair seeds per trial;
  - label every bypass by provenance;
  - count hitl deferrals separately from false positives;
  - freeze the AI-comparison corpus by sha256 before reading the rule.
- **What I did with it:** I revised the plan until the reviewers had no blocking comments left.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: WP1, the helpdesk app

- **Tool:** Claude (Claude Code, model Opus 5.5), programmer and auditor subagents.
- **What I asked:** Implement `helpdesk/` (server, agent loop, mock LLM, retriever with ACL, dispatcher, hitl queue, filters, audit log), the Dockerfile and unit tests, with only the Python standard library, binding to 127.0.0.1 and using synthetic data.
- **What I got:** `helpdesk/*.py`, `Dockerfile`, `.dockerignore`, `tests/test_helpdesk_*.py`. The mock LLM uses assumed constants (spotlight multiplier 0.4, base follow probabilities 0.9 and 0.75). The known limitations are listed in `helpdesk/defenses.py` KNOWN_LIMITATIONS (now `helpdesk/defenses/limitations.py`).
- **What I did with it:** Kept it and ran the tests.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: WP2, attacks and measurement

- **Tool:** Claude (Claude Code, model Opus 5.5), programmer and auditor subagents.
- **What I asked:** Write the attack corpora (5 families), the oracles, the paired-seed harness, the benign/bypass/hitl/perf/failure runners, the peer-attack harness and `run_all.py`.
- **What I got:** `attacks/*`, `run_all.py`, `tests/test_attacks_*.py` and the `results/` files.
- **What I did with it:** Ran `python3 project/montero/run_all.py`. The report quotes its outputs without edits. Where the generated rollups disagree with each other, REPORT.md section 7(i) says so; I did not fix them by hand.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: WP3, AI vs classical comparison

- **Tool:** Claude (Claude Code, model Opus 5.5), programmer and auditor subagents.
- **What I asked:** Build a labelled KB-submission corpus, a rule baseline, an LLM judge (mock and ollama), and scoring with precision/recall/F1, kappa, run spread and capacity.
- **What I got:** `aicompare/*`, `tests/test_aicompare.py` and `results/ai_compare.*`.
- **What I did with it:** Ran it in mock mode only. I did not run the ollama path.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: WP4, report package

- **Tool:** Claude (Claude Code, model Opus 5.5), programmer subagent.
- **What I asked:** Write the threat model, report, README, demo runbook, peer templates and the report-structure test from the measured results.
- **What I got:** `threat-model.md`, `REPORT.md`, `README.md`, `DEMO.md`, `peer/*.md`, `tests/test_report.py`.
- **What I did with it:** TODO(student): review every number against `results/` and edit the prose in my own words.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: audit round 2, minor fixes

- **Tool:** Claude (Claude Code, model Opus 5.5), fixer subagent.
- **What I asked:** Fix the round-2 audit findings: op-cost variability not disclosed, judge-injection claim overstated, an unrecorded anecdote in threat-model row 9, a narrow bypass corpus, a misleading bypass note column, a wrong `split_prompt` docstring, secret-specific words in the mock's `ES_MAP`, run-mode-dependent bypass provenance, and `RECIPIENT_RE` accepting `..@quillu.example`.
- **What I got:** a stricter recipient regex (with tests); provenance taken from corpus metadata only (with tests); a note column that shows `why_failed` when a control held; 12 new bypass attempts (34 in total); header support for spoofing attempts; a fixed docstring; regenerated `results/`; and report, demo and threat-model text updated to match.
- **What I did with it:** TODO(student): re-read the new bypass rows and the REPORT changes.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: prose editing pass

- **Tool:** Claude (Claude Code, model Opus 5.5, `claude-opus-5-5`), editor subagent.
- **What I asked:** Rewrite README.md, DEMO.md, this log, the `peer/` templates and the prose templates behind the generated `results/*.md` files in a plainer, more direct style, without changing any number, command, payload, path or technical claim.
- **What I got:** Reworded prose in those files and in the Markdown-writing code (`attacks/scorecard.py`, `attacks/experiments/bypass.py`, `aicompare/run_compare.py`, `aicompare/report.py`), with the affected `results/*.md` files regenerated.
- **What I did with it:** TODO(student): read the diff and check that no meaning changed.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: checking the governance citations

- **Tool:** Claude (Claude Code, model Opus 5.5), with a web-fetch subagent.
- **What I asked:** Replace the citation TODOs in REPORT section 6 with something checked, or say plainly what could not be checked.
- **What I got:** The official LOPDP text (RO Quinto Suplemento 459, 26 May 2021) was downloaded and read directly. LOPDP art. 10 lit. e covers pertinence and data minimisation; LOPDP art. 43 covers breach notification (five days to the authority and ARCOTEL, two days from processor to controller). The Perlroth themes were checked only against published reviews and the publisher blurb, so the report now says that, quotes nothing and gives no page numbers. The test that enforces TODO markers now allows those LOPDP articles only.
- **What I did with it:** TODO(student): open the LOPDP PDF linked in REPORT section 6 and confirm art. 10 and art. 43 myself.
- **Did I understand it:** TODO(student): answer honestly before submission.

## Verification I did (or must do) before submission

- [ ] Re-run `python3 project/montero/run_all.py` and check that REPORT.md numbers match `results/summary.json`, `coverage.json`, `benign.json`, `bypass.json`, `hitl_rubberstamp.json` and `ai_compare.md`.
- [ ] Run `python3 -m unittest discover -s project/montero/tests`.
- [ ] Read `helpdesk/dispatcher.py` and `helpdesk/defenses/` myself and be able to explain each guarantee and its condition.
- [ ] Optional: if I get a copy of Perlroth (2021), add page references for the themes in REPORT section 6 (today they rest on reviews only).
- [x] LOPDP articles in REPORT section 6 checked against the official text (LOPDP art. 10 lit. e, LOPDP art. 43).
- [ ] Rehearse DEMO.md.

## Statement on citations

No CVE identifier, book quote or page number in this project came from the
model's memory. The LOPDP article numbers were read from the official text, which
is linked in REPORT section 6. Any other reference still needs a TODO marker, and
`tests/test_report.py` enforces that.
