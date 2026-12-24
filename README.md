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

## Live demo

**https://xkreyss-arch.github.io/bastion/** — click the gate wall: the
vulnerable twin scores 0/100, the hardened twin 100/100, every stone opens
its evidence, and the SARIF report downloads. Honest labelling: the hosted
page is static, so its twin audits are real engine output generated at
build time (`python3 tools/build_pages.py`), while the live network strip
is fetched live from the public Taoswap API. Auditing your own real
endpoint is a CLI job (`audit-url`, ownership-confirmed), never something
this page does.

## Quick start

No dependencies. Python 3.10+.

```bash
# Web UI (live network strip + interactive audit wall)
python3 app.py                 # http://127.0.0.1:8765

# CLI: in-process demo twins
python3 -m bastion.cli audit --target both
python3 -m bastion.cli audit --target vulnerable --format sarif > bastion.sarif
python3 -m bastion.cli audit --target hardened --fail-on high --min-score 90  # CI gate

# CLI: audit YOUR OWN endpoint over real HTTP (ownership-confirmed, see below)
python3 -m bastion.cli audit-url https://staging.example \
  --receiver <your-service-hotkey-ss58> --i-own-this-endpoint
#   ^ prompts you to type the host to confirm ownership;
#     in CI pass --confirm-host staging.example instead.

# Try the HTTP adapter against the bundled localhost twins first:
python3 -m bastion.cli twin --mode vulnerable --port 8791   # terminal 1
python3 -m bastion.cli audit-url http://127.0.0.1:8791 \
  --receiver 5HMuAqymF33H73ZiBpmZ3TigFzHCopV9doyb9UfQdyDgZMUp \
  --i-own-this-endpoint --confirm-host 127.0.0.1           # terminal 2 -> 0/100
python3 -m bastion.cli twin --mode hardened --port 8791     # same audit -> 100/100

# Tests
python3 -m unittest discover -s tests
```

## The 13 checks

| Check | Severity | What it proves |
|---|---|---|
| Signed request replay (nonce reuse) | critical | The same signed request is accepted twice |
| Signature not bound to this receiver | critical | A signature addressed to another subnet works here |
| Stale signed request accepted | high | No btauth/1 freshness window (default 10s past / 2s future) |
| Forged signature accepted | critical | Signature verification is missing/broken |
| SSRF into cloud metadata | critical | Caller-supplied URLs can reach 169.254.169.254 |
| Unbounded request payload | high | Oversized body accepted (50 MB simulated in-process; HTTP probe capped at 2 MiB) |
| No rate limiting under burst | medium | Rapid requests never answered 429 (300 simulated; HTTP probe capped at 100) |
| Error response leaks secrets | critical | Stack trace / env (incl. seed material) in 500s |
| CORS wildcard with credentials | high | `ACAO: *` combined with credentials |
| Missing hardening headers | low | No nosniff / no-store on API responses |
| Version banner disclosure | low | Exact server/python versions advertised |
| Out-of-range score accepted | high | `score=9999` passes schema validation |
| Wrong-typed hotkey accepted | medium | Type confusion reaches scoring state |

Every finding carries the exact evidence (request → status) and a concrete
remediation. Reports export as text, JSON, Markdown, or SARIF 2.1.0 for
GitHub code scanning.

## Auditing your own endpoint

`audit-url` runs the same 13 checks over real HTTP against an endpoint you
own. Safety is structural:

- **Ownership confirmation is mandatory.** `--i-own-this-endpoint` plus
  typing the exact host (or `--confirm-host <host>` in CI). Without both,
  Bastion refuses before sending a single request.
- **Probes are bounded.** Per-request timeout ≤10s, payload probe ≤2 MiB,
  burst probe ≤100 requests, redirects are not followed, and the SSRF
  probe only sends a URL *string* to your endpoint — Bastion itself never
  fetches the metadata address.
- **No production keys.** Probes are signed with an ephemeral ed25519 test
  identity in the btauth/1 wire format; the CLI prints its hotkey so you
  can trust it on staging, audit, then remove the trust. Bastion never
  asks for a hotkey seed. Endpoints that only trust sr25519 hotkeys will
  reject the test identity — auth checks then say so in their evidence
  instead of claiming a pass.

## btauth/1 implementation

The wire format follows the official Bittensor docs
([signed requests](https://www.bittensor.com/docs/guides/signed-requests),
checked 2026-12-24): `X-Bittensor-Version/Hotkey/Receiver/Nonce/Crypto/
Signature` headers, nonce = unix nanoseconds, signature over exactly eight
lines (`btauth/1`, scheme, method, request target, sha256(body), nonce,
sender, receiver or `-`), verification order shape → receiver → freshness
(default 10s past / 2s future) → signature → replay. `tests/test_btauth.py`
pins the official golden vectors: the exact sr25519 payload bytes and the
deterministic ed25519 signature for the `//Alice` → `//Bob` fixture verify
against our dependency-free implementation.

Honest limits: Bastion signs/verifies **ed25519** only (pure Python,
RFC 8032). sr25519 and hashed schemes need substrate tooling and are not
implemented; the in-process demo twin signs the real btauth/1 payload with
a demo HMAC, while the localhost HTTP twins verify real ed25519 signatures
end-to-end (vulnerable 0/100, hardened 100/100 through the HTTP adapter).

## GitHub Action

```yaml
- uses: xkreyss-arch/bastion@main
  with:
    target-url: https://staging.example
    receiver: <your-service-hotkey-ss58>
    confirm-host: staging.example
    fail-on: high
    min-score: "90"
    sarif-path: bastion.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: bastion.sarif
```

See `examples/bastion-workflow.yml` for a complete example workflow —
copy it to `.github/workflows/bastion.yml` in your repo (it audits the
hardened localhost twin; swap in your staging service).
`examples/ci-workflow.yml` is the matching test gate. They live under
`examples/` here because the publishing token lacks the `workflow` scope;
the action itself (`action.yml`) works as-is via `uses: xkreyss-arch/bastion@main`.

## Demo targets & safety boundary

The bundled targets are **synthetic local twins**: `demo-miner-vulnerable`
(the common mistakes, score 0/100) and `demo-miner-hardened` (the same
service configured correctly, 100/100), available in-process, in the web
UI, and as real localhost HTTP servers (`bastion twin`). Bastion only ever
attacks targets you own and confirm — it never fires attack payloads at
third-party endpoints. The web UI's live network strip reads subnet data
from the public, keyless [Taoswap API](https://api.taoswap.org) (CORS-open,
no account) and labels it as such; audits themselves run fully offline.

## Roadmap

- sr25519 probe signing via optional SDK integration (never seed handling)
- Historical trend: score your endpoint per release, alert on regressions
- Hosted continuous auditing for subnet owners / validator operators

## Disclosure

Built new during the 2026 Bittensor Global Hackathon window. No pre-existing
project, no wallet, no keys, no funds. MIT licensed.
