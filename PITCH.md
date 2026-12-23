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
API), CLI, and SARIF export for CI gates.

## Why now / why Bittensor
The v11 migration is happening during this hackathon. Every subnet team
shipping HTTP endpoints this quarter needs exactly this check before
mainnet, and validators can require a Bastion pass from miners they score.

## Market & GTM
- Wedge: free open-source CLI + GitHub Action (`--fail-on high`) for subnet
  repos; SARIF lands findings in GitHub code scanning where teams already work.
- Expansion: hosted continuous auditing (score per release, regression
  alerts) for subnet owners and validator operators, priced per endpoint.
- Distribution: subnet launch checklists, validator onboarding requirements,
  hackathon/ideathon starter kits.

## Honest limits (today)
Demo targets are synthetic local twins; Bastion does not attack third-party
endpoints. The own-endpoint live adapter is the first roadmap item, gated
on explicit ownership confirmation. Live network data is read-only public
data via Taoswap, labelled as such in the UI.
