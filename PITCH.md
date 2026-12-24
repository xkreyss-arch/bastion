# Bastion — pitch (Track 2)

## Problem
SDK v11 turned every Bittensor miner/validator into a plain HTTP service
signed with btauth/1. The ecosystem's tooling still audits incentive math
(simulators, health scores) — almost nothing audits the endpoint itself.
One replayed signature, one SSRF into cloud metadata, one error response
leaking seed material, and a subnet's emissions or keys are gone.

## Product
Bastion is a zero-dependency black-box security harness for subnet HTTP
endpoints. Thirteen deterministic checks across auth (replay, receiver
binding, expiry, forgery), abuse (SSRF, payload, rate limit), leakage
(secrets in errors, CORS, headers, banners), and schema discipline. A
roster of agents — Recon, Attacker, Verifier, Reporter — runs the audit
and scores the gate 0–100, with request-level evidence and a concrete fix
for every breach. Web UI with a live network strip (public keyless Taoswap
API), CLI, SARIF export, and a GitHub Action CI gate. The own-endpoint
adapter audits your staging service over real HTTP — ownership-confirmed,
bounded probes, signed with an ephemeral ed25519 test identity in the
official btauth/1 wire format (golden-vector tested against the Bittensor
docs), never your production hotkey.

## Why now / why Bittensor
The v11 migration is happening during this hackathon. Every subnet team
shipping HTTP endpoints this quarter needs exactly this check before
mainnet, and validators can require a Bastion pass from miners they score.

## Market & GTM
- Wedge: free open-source CLI + GitHub Action (`fail-on: high`, `min-score: 90`) for subnet
  repos; SARIF lands findings in GitHub code scanning where teams already work.
- Expansion: hosted continuous auditing (score per release, regression
  alerts) for subnet owners and validator operators, priced per endpoint.
- Distribution: subnet launch checklists, validator onboarding requirements,
  hackathon/ideathon starter kits.

## Honest limits (today)
Demo targets are synthetic local twins (in-process, web UI, and real
localhost HTTP servers the adapter scores 0/100 vs 100/100 end-to-end).
Bastion does not attack third-party endpoints: the own-endpoint adapter
requires explicit ownership confirmation and bounded probes. Probe signing
is ed25519 only; sr25519-only endpoints will reject the test identity and
the auth checks report that honestly. Live network data is read-only
public data via Taoswap, labelled as such in the UI.
