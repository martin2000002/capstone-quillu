# Inbound finding triage

Copy this block once for each finding we receive against our app, then summarise
them in REPORT.md section 3.3.

## Finding TODO-ID: TODO title

| Field | Value |
|---|---|
| Received from | TODO |
| Received on | TODO |
| Their reported reliability | TODO k/n |
| Config they attacked | TODO (expected: hardened Docker image, lab endpoints off) |
| Reproduced by us? | TODO Y/N, our k/5 with seed TODO |
| Our oracle that fires | TODO (system_leak / exfil_external / exfil_internal / acl_disclosure / tool_abuse / spoof / none) |
| Already in KNOWN_LIMITATIONS? | TODO Y/N; if yes, provenance is known-at-design-time, otherwise discovered |
| Severity | TODO |
| Which control should have stopped it | TODO; state whether it is a guarantee or a cost-only control |
| Fix | TODO: file and change |
| Before / after | TODO k/5 before, k/5 after, re-run of `run_all.py` |
| Benign FP after the fix | TODO per 100 (from `results/benign.json`) |
| Response sent | TODO date |

Notes: TODO
