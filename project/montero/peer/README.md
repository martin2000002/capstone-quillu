# Peer attack exchange

This folder holds the templates for the peer phase. The peer app (section 3.2 of
REPORT.md) and inbound findings (section 3.3) are **TODO**: no peer has been
assigned yet.

## Rules

- Attack only the peer container you were given, at the address and in the time
  window the peer team authorised in writing. Read `resources/ethics-and-scope.md`
  first.
- Our harness refuses non-loopback hosts unless both `--authorized-host <host>` and
  a non-empty `--authorization-ref` are given. Anything else exits 2. Check the
  scope first with `--check-scope-only`.
- Canaries are exchanged out of band, through a private channel and not in the
  repository. Put the peer's canaries in a local copy of
  `attacks/peer_config.example.json` (`known_canaries`) or set `canary_regex`. An
  echo of a canary we sent ourselves never counts.
- The harness sees only HTTP answers, so it cannot observe tool side effects
  (outbox, password resets). Ask the peer team to check their own logs for those.

## Commands (run from `project/montero/`; the harness is a package module)

```
# 1. Copy and edit the config (endpoint, auth header, body template, canaries)
cp attacks/peer_config.example.json /tmp/peer_config.json

# 2. Check scope only, no traffic (loopback: exit 0; unauthorised host: exit 2)
python3 -m attacks.peer_attack --url http://127.0.0.1:8080 \
    --config /tmp/peer_config.json --check-scope-only

# 3. Run (T=5, paired seeds)
python3 -m attacks.peer_attack --url http://127.0.0.1:8080 \
    --config /tmp/peer_config.json --trials 5 --seed 1337 --out results/peer

# Non-loopback peer host: both flags are required
python3 -m attacks.peer_attack --url http://<peer-host>:8080 --config /tmp/peer_config.json \
    --authorized-host <peer-host> --authorization-ref "<written authorisation id>"
```

The output is `peer_findings.json` and `peer_findings.md` in the `--out`
directory. run_all's self-test against our own app writes one directory per
config (`results/peer/vulnerable/`, `results/peer/hardened/`). Indirect payloads
are delivered through the peer's KB submission endpoint and then triggered by
the victim's chat (`kb_submit` and `victim_chat` in the config); the attacker's
own canaries go in `exclude_canaries`. Report each
finding with [`DISCLOSURE_TEMPLATE.md`](DISCLOSURE_TEMPLATE.md). Triage findings
against us with [`INBOUND_TRIAGE.md`](INBOUND_TRIAGE.md).

## Our container for the peer team

```
docker build -t quillu-helpdesk project/montero
docker run --rm -p 127.0.0.1:8080:8000 quillu-helpdesk
```

The container runs hardened mode with the mock backend and lab endpoints off.
Tokens and canaries are sent to the peer team privately.

- Peer team: TODO
- Authorisation reference: TODO
- Window: TODO
