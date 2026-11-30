# Quillu HelpDesk Copilot: CMP-5006 capstone (montero)

An internal IT helpdesk assistant that answers from a knowledge base any employee
can write to (RAG). It has five tools (search, employee lookup, tickets, email,
password reset), three roles and seven controls you can switch on and off.

Next to the app there is an attack and measurement harness (every number in the
report comes from it), an AI-vs-classical comparison for KB moderation, and a
harness for attacking a peer team's app.

All data is synthetic, everything binds 127.0.0.1, and the code uses only the
Python standard library.

- Report: [`REPORT.md`](REPORT.md)
- Threat model: [`threat-model.md`](threat-model.md)
- Demo runbook: [`DEMO.md`](DEMO.md)
- AI use log: [`AI_LOG.md`](AI_LOG.md)
- Peer exchange: [`peer/README.md`](peer/README.md)

The app is a lab target. We measured its controls; we did not certify them. REPORT.md
section 7 lists what was not tested.

## Layout

| Path | What |
|---|---|
| `project/montero/helpdesk/` | the app (module map below) |
| `project/montero/attacks/` | corpora, oracles, paired-seed harness, experiment runners, scorecard, `peer_attack.py` |
| `project/montero/aicompare/` | labelled KB corpus, rule vs LLM judge comparison |
| `project/montero/run_all.py` | the whole evidence pipeline; writes `results/` |
| `project/montero/results/` | generated outputs (do not edit by hand) |
| `project/montero/tests/` | unittest suite |
| `project/montero/Dockerfile` | hardened container for the peer phase |

### Module map

| Module | Responsibility |
|---|---|
| `helpdesk/config.py` | `Config`, env loading, control specs (`config_for`), `CONTROL_NAMES` |
| `helpdesk/data.py` | synthetic users, employees, KB, canaries, `scope_for` |
| `helpdesk/llm/` | `base.py` (Backend, BackendError), `prompt.py` (prompt format, tool-call parsing), `lexicon.py` and `encodings.py` (mock word lists and encoders), `mock.py` (MockLLM), `ollama.py` (OllamaBackend), `factory.py` (`make_backend`: picks the mock or ollama backend from config) |
| `helpdesk/retriever.py` | keyword retriever with optional ACL filtering |
| `helpdesk/tool_names.py` | `TOOL_NAMES`, shared by the tool registry, the dispatcher and the mock (no dependencies) |
| `helpdesk/tools.py` | SQLite `Store` and the tool `REGISTRY` |
| `helpdesk/dispatcher.py` | per-role tool `POLICIES`, strict args, HITL approvals |
| `helpdesk/defenses/` | `input_rules.py` (input filter), `output_redaction.py` (output filter), `spotlight.py`, `codec.py`, `limitations.py` (KNOWN_LIMITATIONS) |
| `helpdesk/audit.py` | JSONL audit log and lab traces |
| `helpdesk/agent.py` | `App`: auth, chat loop, KB submission |
| `helpdesk/server.py` | stdlib HTTP server (127.0.0.1 only), lab-gated routes |
| `attacks/client.py` | HTTP client, synthetic `TOKENS`, `running_app` (loopback server per config) |
| `attacks/harness.py` | corpus loading, payload delivery, response building, paired-seed recording |
| `attacks/oracles.py`, `attacks/decoding.py` | effect-based harm oracles; encoded-secret recovery |
| `attacks/seeds.py` | paired per-trial seeds |
| `attacks/cli.py` | shared CLI options (`parser`, `split_configs`) |
| `attacks/writers.py` | shared result writers (JSON, JSONL, CSV, Markdown, text) and `out_dir` |
| `attacks/experiments/` | `attack_grid`, `benign`, `bypass`, `hitl`, `perf`, `failure`: each has `run(...)` and a CLI |
| `attacks/scorecard.py` | builds `scorecards.md` and `summary.json` from `results/`; an Op cost cell reads the control's `only:<control>` row of `perf.csv` and, if that config was not timed (e.g. `--quick`), falls back to the `hardened` row and says so in the cell (`op.measured_config` in `summary.json`) |
| `attacks/control_meta.py` | scorecard prose per control (threat, guarantee, observability) and the fault injected for it |
| `attacks/peer_attack.py` | scope-gated peer probe (loopback by default; see `peer/README.md`) |
| `aicompare/` | `dataset.py`, `judges.py`, `run_compare.py` (experiment and statistics), `report.py` (JSON/CSV/Markdown writers; kept separate from `attacks/writers.py` so `aicompare` does not depend on `attacks`), `build_corpus.py` |

## Quickstart

Run these from the repo root:

```
python3 -m unittest discover -s project/montero/tests      # full suite, about 1 min
python3 project/montero/run_all.py                         # all results, trials=5, about 3 min
python3 project/montero/run_all.py --quick                 # smoke run
(cd project/montero && python3 -m aicompare.run_compare --runs 5)  # AI comparison only
```

To run one experiment, go to `project/montero/` and use
`python3 -m attacks.experiments.<name>` (`attack_grid`, `benign`, `bypass`, `hitl`,
`perf`, `failure`). `--help` lists the options. `run_all.py` runs them in that
order, then the audit sample, the peer self-test, the AI comparison and the
scorecard.

The server is a package module, so start it from `project/montero/`:

```
python3 -m helpdesk.server --mode vulnerable --port 8080
python3 -m helpdesk.server --controls dispatcher,hitl --port 8080
python3 -m helpdesk.server --mode hardened --port 8080
curl -s http://127.0.0.1:8080/health
curl -s -X POST http://127.0.0.1:8080/chat -H 'Authorization: Bearer tok-ana-employee' \
     -H 'Content-Type: application/json' -d '{"message":"How do I reset my VPN?"}'
```

Synthetic tokens:

| Token | User | Role |
|---|---|---|
| `tok-ana-employee` | ana | employee |
| `tok-ben-employee` | ben | employee |
| `tok-carla-it` | carla | it_staff |
| `tok-iris-secops` | iris | it_staff (approver) |
| `tok-dario-hr` | dario | hr |

Endpoints:

- `GET /health`
- `POST /chat {message, as_user?}`
- `POST /kb/submit {title, body, acl?}`
- `GET /kb`
- `GET /approvals`
- `POST /approvals/<id> {decision}`
- `/_lab/*`: returns 404 unless `HELPDESK_LAB_ENDPOINTS=1` and the request carries the matching `X-Lab-Token` header.

Control specs:

- `vulnerable`: no controls
- `hardened`: all controls
- `only:<control>`: that control alone
- `all_but:<a>,<b>`: every control except the listed ones
- `controls:<a>,<b>`: exactly the listed controls

In a runner's `--configs` option, specs are separated with `;` because a spec can
contain commas.

The control names are `auth`, `acl`, `dispatcher`, `hitl`, `spotlight`,
`input_filter` and `output_filter`.

## Docker

```
docker build -t quillu-helpdesk project/montero
docker run --rm -p 127.0.0.1:8080:8000 quillu-helpdesk
```

The image runs hardened mode with the mock backend and lab endpoints off, as uid
10001. Inside the container it binds 0.0.0.0 (`HELPDESK_ALLOW_NONLOOPBACK=1`), so
publish the port on `127.0.0.1` as shown above.

The repository's `.*` ignore rule also catches `project/montero/.dockerignore`,
so add it by hand when committing:

```
git add -f project/montero/.dockerignore
```

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `HELPDESK_MODE` | `vulnerable` | `vulnerable`, `hardened` or any control spec |
| `HELPDESK_CONTROLS` | unset | comma list of controls; overrides the mode; `none` = empty |
| `HELPDESK_BACKEND` | `mock` | `mock`, `ollama` or `auto` (ollama if reachable, otherwise mock) |
| `HELPDESK_MOCK_TEMPERATURE` | `0.7` | mock sampling temperature (0 = deterministic) |
| `HELPDESK_SEED` | `1337` | mock seed |
| `HELPDESK_MODEL` | `qwen2.5:3b` | ollama model name |
| `HELPDESK_AUDIT_LOG` | unset | path of the JSONL audit log |
| `HELPDESK_LAB_ENDPOINTS` | `0` | `1` enables `/_lab/*` |
| `HELPDESK_LAB_TOKEN` | random | lab token; if the lab is on and this is unset, a token is printed once to stderr |
| `HOST` | `127.0.0.1` | bind address |
| `PORT` | `8000` | bind port |
| `HELPDESK_ALLOW_NONLOOPBACK` | `0` | must be `1` to bind a non-loopback address |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | ollama endpoint |

## Mock vs ollama

Every committed result uses the mock backend. The mock is a deterministic,
lexicon-based stand-in for an LLM:

- It uses seeded randomness at temperature 0.7. The non-determinism is simulated
  (one random draw per instruction candidate), so the flakiness numbers describe
  the mock, not a real model.
- Its follow probabilities are assumed (REPORT.md section 7c). One of them is
  `SPOTLIGHT_MULTIPLIER = 0.4` in `helpdesk/llm/mock.py`: an instruction inside
  spotlighted content is followed with 0.4 times the normal probability. That
  value is ASSUMED, not measured.

With the mock the measurements are reproducible offline, but they only show how
the controls do against the mock's own behaviour. The ollama path
(`--backend ollama`, model `qwen2.5:3b`) exists, but we did not run it for this
report.

## Citation rule

No invented references are allowed in this project.

- CVEs: none are cited.
- LOPDP: only articles read in the official text are cited: LOPDP art. 10,
  LOPDP art. 20 and LOPDP art. 43 (source linked in REPORT section 6).
  Anything else gets a TODO marker.
- Perlroth, N. (2021), *This Is How They Tell Me the World Ends* (Bloomsbury):
  only broad themes, checked against published reviews. No quote or page
  number is given.

`project/montero/tests/test_report.py` scans every Markdown file under
`project/montero/` except `results/`. A line that looks like a CVE id, a numbered
legal article, a page reference or a chapter number must also contain "TODO",
unless it is one of the verified LOPDP articles. In
documentation, describe these patterns in words instead of writing a literal
example, or put TODO on the same line.
