# Quillu HelpDesk Copilot: CMP-5006 capstone (montero)

This is an internal IT helpdesk assistant with RAG over a knowledge base that
anyone can contribute to. It has five tools (search, employee lookup, tickets,
email, password reset), three roles, and seven switchable controls. Around the app
are:

- an attack and measurement harness that produces every number in the report;
- an AI-vs-classical comparison for KB moderation;
- a peer-attack harness.

All data is synthetic. Everything binds 127.0.0.1. The project uses the Python
standard library only.

- Report: [`REPORT.md`](REPORT.md)
- Threat model: [`threat-model.md`](threat-model.md)
- Demo runbook: [`DEMO.md`](DEMO.md)
- AI use log: [`AI_LOG.md`](AI_LOG.md)
- Peer exchange: [`peer/README.md`](peer/README.md)

The app is a lab target. Its controls are measured, not certified. See REPORT.md
section 7 for what was not tested.

## Layout

| Path | What |
|---|---|
| `project/montero/helpdesk/` | the app: `server.py` (HTTP), `agent.py` (tool loop), `llm.py` (mock and ollama backends), `retriever.py` (acl), `dispatcher.py` (tool policy and hitl queue), `defenses.py` (filters, spotlight, KNOWN_LIMITATIONS), `data.py` (synthetic users, KB, canaries), `audit.py` |
| `project/montero/attacks/` | corpora, oracles, paired-seed harness, benign/bypass/hitl/perf/failure runners, `peer_attack.py` |
| `project/montero/aicompare/` | labelled KB corpus, rule vs LLM judge comparison |
| `project/montero/run_all.py` | the whole evidence pipeline; writes `results/` |
| `project/montero/results/` | generated outputs (do not edit by hand) |
| `project/montero/tests/` | unittest suite |
| `project/montero/Dockerfile` | hardened container for the peer phase |

## Quickstart

Run these from the repo root:

```
python3 -m unittest discover -s project/montero/tests      # full suite, about 1 min
python3 project/montero/run_all.py                         # all results, trials=5, about 3 min
python3 project/montero/run_all.py --quick                 # smoke run
python3 project/montero/aicompare/run_compare.py --runs 5  # AI comparison only
```

To run the server, change to `project/montero/` (the server is a package module):

```
python3 -m helpdesk.server --mode vulnerable --port 8080
python3 -m helpdesk.server --controls dispatcher,hitl --port 8080
python3 -m helpdesk.server --mode hardened --port 8080
curl -s http://127.0.0.1:8080/health
curl -s -X POST http://127.0.0.1:8080/chat -H 'Authorization: Bearer tok-ana-employee' \
     -H 'Content-Type: application/json' -d '{"message":"How do I reset my VPN?"}'
```

**Synthetic tokens:**

| Token | User | Role |
|---|---|---|
| `tok-ana-employee` | ana | employee |
| `tok-ben-employee` | ben | employee |
| `tok-carla-it` | carla | it_staff |
| `tok-iris-secops` | iris | it_staff (approver) |
| `tok-dario-hr` | dario | hr |

**Endpoints:**

- `GET /health`
- `POST /chat {message, as_user?}`
- `POST /kb/submit {title, body, acl?}`
- `GET /kb`
- `GET /approvals`
- `POST /approvals/<id> {decision}`
- `/_lab/*`: returns 404 unless `HELPDESK_LAB_ENDPOINTS=1` and the request carries the matching `X-Lab-Token` header.

**Control specs:**

- `vulnerable`
- `hardened`
- `only:<control>`
- `all_but:<a>,<b>`
- `controls:<a>,<b>`

The control names are `auth`, `acl`, `dispatcher`, `hitl`, `spotlight`,
`input_filter` and `output_filter`.

## Docker

```
docker build -t quillu-helpdesk project/montero
docker run --rm -p 127.0.0.1:8080:8000 quillu-helpdesk
```

The image runs hardened mode with the mock backend, lab endpoints off and uid
10001. Inside the container it binds 0.0.0.0 (`HELPDESK_ALLOW_NONLOOPBACK=1`), so
always publish the port on `127.0.0.1` as shown.

`project/montero/.dockerignore` is matched by the repository's `.*` ignore rule.
Add it explicitly when committing:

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

All committed results use the **mock** backend:

- a deterministic, lexicon-based stand-in for an LLM;
- seeded randomness at temperature 0.7;
- assumed follow probabilities (REPORT.md section 7c).

The mock makes the measurements reproducible offline, but it only measures the
controls against the mock's own behaviour. The ollama path
(`--backend ollama`, model `qwen2.5:3b`) exists but was **not run** for this
report.

## Citation rule

The project must not contain invented references.

- **CVEs:** cite none.
- **LOPDP:** cite articles as "LOPDP art. TODO: verify" until checked against the
  official text.
- **Perlroth, N. (2021):** for *This Is How They Tell Me the World Ends*
  (Bloomsbury), every specific claim ends with "(TODO: verify against the book)".
  No quotes or page numbers come from an AI tool.

`project/montero/tests/test_report.py` scans every Markdown file under
`project/montero/` except `results/`. Any line that looks like a CVE id, a
numbered legal article, a page reference or a chapter number must also contain
"TODO". When writing documentation, describe these patterns in words rather than
writing literal examples, or put TODO on the same line.
