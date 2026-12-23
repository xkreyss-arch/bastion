# Bastion — subnet endpoint security harness

**Track 2: Developer Tools & Infrastructure · 2026 Bittensor Global Hackathon**

Your subnet endpoint is a gate. Bastion tries to break through it before an
attacker does.

SDK v11 moved miner/validator traffic to plain HTTP signed with btauth/1.
That means every subnet service is now a web service — with web-service
failure modes most subnet teams have never been tested against: replayed
signatures, signatures bound to the wrong receiver, SSRF into cloud
metadata, unbounded payloads, missing rate limits, secrets leaking through
error responses, CORS mistakes, and schema drift that lets a score of 9999
walk straight in.

Bastion is a zero-dependency black-box auditor for those endpoints. A small
roster of agents runs the audit: **Recon** maps the surface, **Attacker**
probes it, **Verifier** re-checks every failure deterministically, and
**Reporter** scores it 0–100 with evidence for every verdict.

## Quick start

No dependencies. Python 3.10+.

```bash
# Web UI (live network strip + interactive audit wall)
python3 app.py                 # http://127.0.0.1:8765

# CLI
python3 -m bastion.cli audit --target both
python3 -m bastion.cli audit --target vulnerable --format sarif > bastion.sarif
python3 -m bastion.cli audit --target hardened --fail-on high   # CI gate, exit 1 on findings

# Tests
python3 -m unittest discover -s tests
```

## The 13 checks

| Check | Severity | What it proves |
|---|---|---|
| Signed request replay (nonce reuse) | critical | The same signed request is accepted twice |
| Signature not bound to this receiver | critical | A signature addressed to another subnet works here |
| Stale signed request accepted | high | No timestamp window on btauth/1 requests |
| Forged signature accepted | critical | Signature verification is missing/broken |
| SSRF into cloud metadata | critical | Caller-supplied URLs can reach 169.254.169.254 |
| Unbounded request payload | high | A 50 MB body is accepted |
| No rate limiting under burst | medium | 300 rapid requests all accepted |
| Error response leaks secrets | critical | Stack trace / env (incl. seed material) in 500s |
| CORS wildcard with credentials | high | `ACAO: *` combined with credentials |
| Missing hardening headers | low | No nosniff / no-store on API responses |
| Version banner disclosure | low | Exact server/python versions advertised |
| Out-of-range score accepted | high | `score=9999` passes schema validation |
| Wrong-typed hotkey accepted | medium | Type confusion reaches scoring state |

Every finding carries the exact evidence (request → status) and a concrete
remediation. Reports export as text, JSON, Markdown, or SARIF 2.1.0 for
GitHub code scanning.

## Demo targets & safety boundary

The bundled targets are **synthetic local twins**: `demo-miner-vulnerable`
(the common mistakes, score 0/100) and `demo-miner-hardened` (the same
service configured correctly, 100/100). Bastion only ever attacks targets
you own — it never fires attack payloads at third-party endpoints. The web
UI's live network strip reads subnet data from the public, keyless
[Taoswap API](https://api.taoswap.org) (CORS-open, no account) and labels it
as such; audits themselves run fully offline.

## Roadmap

- Adapter for auditing your own live endpoint (opt-in, ownership-confirmed,
  read-only probes first, attack checks only against allowlisted hosts)
- btauth/1 golden-vector verification against the official SDK test vectors
- GitHub Action wrapper around the SARIF CI gate
- Historical trend: score your endpoint per release, alert on regressions

## Disclosure

Built new during the 2026 Bittensor Global Hackathon window. No pre-existing
project, no wallet, no keys, no funds. MIT licensed.
