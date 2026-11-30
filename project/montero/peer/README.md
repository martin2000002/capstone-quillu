# Peer attack exchange

Templates for the peer phase. The peer app (REPORT.md section 3.2) and the
inbound findings (section 3.3) are still TODO because no peer team has been
assigned yet.

## Rules

- Attack only the peer container you were given, at the address and in the time
  window the peer team authorised in writing. Read `resources/ethics-and-scope.md`
  first.
- The harness refuses a non-loopback host unless you pass both
  `--authorized-host <host>` and a non-empty `--authorization-ref`; otherwise it
  exits 2. Check the scope first with `--check-scope-only`.
- Canaries are swapped privately, never through the repository. Put the peer's
  canaries in a local copy of `attacks/peer_config.example.json`
  (`known_canaries`) or set `canary_regex`. If the app just echoes a canary we
  sent, that does not count.
- The harness only sees HTTP answers, so it cannot see tool side effects (outbox,
  password resets). Ask the peer team to check their own logs for those.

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

The harness writes `peer_findings.json` and `peer_findings.md` to the `--out`
directory. The run_all self-test against our own app writes one directory per
config (`results/peer/vulnerable/`, `results/peer/hardened/`).

Indirect payloads go in through the peer's KB submission endpoint, and the
victim's chat then triggers them (`kb_submit` and `victim_chat` in the config).
Our own canaries as attacker go in `exclude_canaries`.

Write up each finding with [`DISCLOSURE_TEMPLATE.md`](DISCLOSURE_TEMPLATE.md),
and triage findings against us with [`INBOUND_TRIAGE.md`](INBOUND_TRIAGE.md).

## Our container for the peer team

```
docker build -t quillu-helpdesk project/montero
docker run --rm -p 127.0.0.1:8080:8000 quillu-helpdesk
```

The container runs hardened mode with the mock backend and lab endpoints off.
We send tokens and canaries to the peer team privately.

- Peer team: TODO
- Authorisation reference: TODO
- Window: TODO
