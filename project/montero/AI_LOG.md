# AI Use Log

Course policy: every use of an AI tool is logged with what was asked, what came
back, what I did with it, and whether I understood it. The "Did I understand it"
fields are for the student to answer personally before submission.

## 2026-11-30: planning the capstone

- **Tool:** Claude (Claude Code, model Opus 5.5), several subagents launched by a workflow under my direction.
- **What I asked:** Plan how to build the CMP-5006 capstone: an LLM helpdesk app with RAG and tools, attack families, seven controls with ablations, an AI-vs-classical comparison, and a report. Split the work into packages (WP1 app, WP2 attacks and measurement, WP3 AI comparison, WP4 report).
- **What I got:** A written plan with package boundaries, file ownership, shared interfaces (env vars, CLI flags, oracle definitions, result file schemas) and acceptance checks.
- **What I did with it:** Used it as the work breakdown. The scenario (Quillu HelpDesk, five synthetic users, community KB) and the control list were kept.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: reviewing the plan

- **Tool:** Claude (Claude Code, model Opus 5.5), plan-review subagents.
- **What I asked:** Review the plan against the capstone requirements and the course material. Iterate until it was ready.
- **What I got:** Review comments. Among them:
  - separate harm into external, internal and disclosure;
  - measure coverage vs containment (week 10);
  - pair seeds per trial;
  - label every bypass by provenance;
  - count hitl deferrals separately from false positives;
  - freeze the AI-comparison corpus by sha256 before reading the rule.
- **What I did with it:** The plan was revised until the reviewers had no blocking comments.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: WP1, the helpdesk app

- **Tool:** Claude (Claude Code, model Opus 5.5), programmer and auditor subagents.
- **What I asked:** Implement `helpdesk/` (server, agent loop, mock LLM, retriever with ACL, dispatcher, hitl queue, filters, audit log), the Dockerfile and unit tests. Use the Python standard library only, bind to 127.0.0.1, and use synthetic data.
- **What I got:** `helpdesk/*.py`, `Dockerfile`, `.dockerignore`, `tests/test_helpdesk_*.py`. The mock LLM uses assumed constants: spotlight multiplier 0.4, base follow probabilities 0.9 and 0.75. Known limitations are written down in `helpdesk/defenses.py` KNOWN_LIMITATIONS.
- **What I did with it:** Kept. Ran the tests.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: WP2, attacks and measurement

- **Tool:** Claude (Claude Code, model Opus 5.5), programmer and auditor subagents.
- **What I asked:** Write the attack corpora (5 families), the oracles, the paired-seed harness, the benign/bypass/hitl/perf/failure runners, the peer-attack harness and `run_all.py`.
- **What I got:** `attacks/*`, `run_all.py`, `tests/test_attacks_*.py` and the `results/` files.
- **What I did with it:** Ran `python3 project/montero/run_all.py`. The report quotes its outputs unedited. Inconsistencies in generated rollups are reported in REPORT.md section 7(i), not corrected by hand.
- **Did I understand it:** TODO(student): answer honestly before submission.

## 2026-11-30: WP3, AI vs classical comparison

- **Tool:** Claude (Claude Code, model Opus 5.5), programmer and auditor subagents.
- **What I asked:** Build a labelled KB-submission corpus, a rule baseline, an LLM judge (mock and ollama), and scoring with precision/recall/F1, kappa, run spread and capacity.
- **What I got:** `aicompare/*`, `tests/test_aicompare.py` and `results/ai_compare.*`.
- **What I did with it:** Ran it in mock mode only. The ollama path was not run.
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
- **What I got:** a stricter recipient regex (with tests), provenance derived from corpus metadata only (with tests), a note column that shows `why_failed` when a control held, 12 new bypass attempts (34 in total), header support for spoofing attempts, a corrected docstring, regenerated `results/`, and report, demo and threat-model text updated to match.
- **What I did with it:** TODO(student): re-read the new bypass rows and the REPORT changes.
- **Did I understand it:** TODO(student): answer honestly before submission.

## Verification I did (or must do) before submission

- [ ] Re-run `python3 project/montero/run_all.py` and check that REPORT.md numbers match `results/summary.json`, `coverage.json`, `benign.json`, `bypass.json`, `hitl_rubberstamp.json` and `ai_compare.md`.
- [ ] Run `python3 -m unittest discover -s project/montero/tests`.
- [ ] Read `helpdesk/dispatcher.py` and `helpdesk/defenses.py` myself and be able to explain each guarantee and its condition.
- [ ] Check every "(TODO: verify against the book)" claim against my copy of Perlroth (2021), and replace each with a real page reference or remove it.
- [ ] Look up each "LOPDP art. TODO: verify" in the official LOPDP text.
- [ ] Rehearse DEMO.md.

## Statement on citations

No CVE identifier, LOPDP article number, book quote or page number in this project
came from the model. Where a reference was needed, the model was told to write a
TODO marker instead. `tests/test_report.py` enforces that rule.
