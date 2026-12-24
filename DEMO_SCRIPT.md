# Bastion — demo video script (~90 seconds)

**Setup:** `python3 app.py`, open http://127.0.0.1:8765. Record 1280×720+.

1. **0:00 — The gate.** Show the Bastion header. Say: "SDK v11 made every
   subnet endpoint a web service. Bastion tries to break through that gate
   before an attacker does."
2. **0:10 — Live network.** Point at the live strip: real subnet count,
   active miners, block height from the public keyless Taoswap API.
   "This is the live network your endpoint serves."
3. **0:20 — Audit the vulnerable twin.** It auto-runs on load: score 0/100,
   wall mostly red. Click the replay stone: "The same signed request,
   accepted twice." Click SSRF: "Cloud metadata, reachable." Click secret
   leakage: "And the error page hands out seed material."
4. **0:50 — Audit the hardened twin.** Click the button: 100/100, wall
   green. "Same service, configured correctly. Every breach has a named fix."
5. **1:05 — Real HTTP + CI gate.** Terminal: start the vulnerable twin
   (`python3 -m bastion.cli twin --mode vulnerable --port 8791`), then
   `audit-url http://127.0.0.1:8791 --receiver <twin hotkey>
   --i-own-this-endpoint --confirm-host 127.0.0.1` → 0/100 over real HTTP
   with real btauth/1 signatures. Restart the twin `--mode hardened`,
   same command → 100/100. "Ownership-confirmed, bounded probes, ephemeral
   test hotkey — never your production key. In CI it's one GitHub Action
   step; SARIF findings land in code scanning."
6. **1:20 — Close.** "Zero dependencies, no wallet, no keys. Bastion —
   test your gate before someone else does."

**Honesty notes for the recording:** say "synthetic local twin" out loud;
do not claim live attacks on real subnets. The HTTP audit in step 5 is
real HTTP against our own localhost twin — say exactly that. The live
strip is real public data; the audit targets are local.
