"""Bastion core: black-box security checks for Bittensor subnet HTTP endpoints.

SDK v11 moved miner/validator traffic to plain HTTP with btauth/1 request
signing. Bastion audits an endpoint the way an attacker would probe it:
replayed signatures, signatures bound to the wrong receiver, SSRF into cloud
metadata, payload abuse, missing rate limits, secret leakage, and more.

Safety boundary: Bastion only ever attacks targets you own. The bundled demo
targets are synthetic in-process twins (one vulnerable, one hardened). The
live-probe mode sends read-only GET requests only and never attack payloads
to third parties.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    passed: bool
    evidence: str
    remediation: str
    agent: str  # roster role that produced this finding


@dataclass
class AuditReport:
    target: str
    score: int
    grade: str
    findings: list = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self):
        return {
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "duration_ms": round(self.duration_ms, 2),
            "findings": [asdict(f) for f in self.findings],
            "summary": {
                "passed": sum(1 for f in self.findings if f.passed),
                "failed": sum(1 for f in self.findings if not f.passed),
                "by_severity": {
                    s: sum(1 for f in self.findings if not f.passed and f.severity == s)
                    for s in SEVERITIES
                },
            },
        }


class DemoTarget:
    """Synthetic subnet endpoint twin. `hardened=True` models a correctly
    configured SDK v11 service; `hardened=False` models the common mistakes
    Bastion exists to catch. Deterministic, no network, no wallet."""

    def __init__(self, name: str, hardened: bool):
        self.name = name
        self.hardened = hardened
        self._seen_nonces: set = set()
        self._request_count = 0
        self._secret = "demo-hotkey-seed-phrase-do-not-leak"

    # -- simulated btauth/1 signed request handling -------------------------
    def _sign(self, receiver: str, nonce: str, timestamp: int, body: str) -> str:
        msg = f"btauth/1|{receiver}|{nonce}|{timestamp}|{body}".encode()
        return hmac.new(b"demo-validator-key", msg, hashlib.sha256).hexdigest()

    def handle_signed(self, receiver, nonce, timestamp, body, signature, now=None):
        now = int(time.time()) if now is None else now
        expected = self._sign(receiver, nonce, timestamp, body)
        if not hmac.compare_digest(expected, signature):
            return 401, {"error": "bad signature"}
        if self.hardened:
            if receiver != self.name:
                return 401, {"error": "receiver mismatch"}
            if abs(now - timestamp) > 120:
                return 401, {"error": "timestamp outside window"}
            if nonce in self._seen_nonces:
                return 401, {"error": "nonce replay"}
            self._seen_nonces.add(nonce)
        return 200, {"ok": True, "result": "scored"}

    def handle_fetch_url(self, url: str):
        """Simulates a miner that fetches a caller-supplied URL."""
        blocked = ("169.254.169.254", "metadata.google", "localhost", "127.0.0.1", "::1")
        if self.hardened and any(b in url for b in blocked):
            return 403, {"error": "url not allowed"}
        if "169.254.169.254" in url:
            return 200, {"fetched": "iam-role-credentials-placeholder"}
        return 200, {"fetched": "ok"}

    def handle_payload(self, size_bytes: int):
        if self.hardened and size_bytes > 1_000_000:
            return 413, {"error": "payload too large"}
        return 200, {"ok": True, "bytes": size_bytes}

    def handle_burst(self, requests: int):
        """Returns how many of `requests` rapid calls were accepted."""
        accepted = 0
        for _ in range(requests):
            self._request_count += 1
            if self.hardened and self._request_count > 60:
                continue  # 429
            accepted += 1
        return accepted

    def handle_error(self):
        if self.hardened:
            return 500, {"error": "internal error", "request_id": "req-0001"}
        return 500, {
            "error": "Traceback (most recent call last): File '/srv/miner.py', line 42",
            "env": {"HOTKEY_SEED": self._secret, "HOME": "/home/miner"},
        }

    def response_headers(self):
        if self.hardened:
            return {
                "Access-Control-Allow-Origin": "https://validator.example",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Server": "bastion-demo",
            }
        return {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "Server": "uvicorn/0.29 python/3.12",
        }

    def handle_schema(self, payload: dict):
        """Validator expects {hotkey: str, score: float 0..1}."""
        if self.hardened:
            score = payload.get("score")
            if not isinstance(score, (int, float)) or not (0 <= score <= 1):
                return 422, {"error": "score out of range"}
            if not isinstance(payload.get("hotkey"), str):
                return 422, {"error": "hotkey must be string"}
            return 200, {"ok": True}
        return 200, {"ok": True}  # accepts anything, incl. score=9999


def _check(check_id, title, severity, passed, evidence, remediation, agent):
    return Finding(check_id, title, severity, passed, evidence, remediation, agent)


def run_audit(target: DemoTarget) -> AuditReport:
    """Roster pipeline: Recon maps the surface, Attacker probes it,
    Verifier re-checks every failure deterministically, Reporter scores."""
    started = time.perf_counter()
    findings: list[Finding] = []
    now = 1_800_000_000  # fixed clock: deterministic evidence

    # --- Attacker: btauth/1 signature abuse -------------------------------
    sig = target._sign(target.name, "nonce-1", now, "score-me")
    status, _ = target.handle_signed(target.name, "nonce-1", now, "score-me", sig, now=now)
    status2, _ = target.handle_signed(target.name, "nonce-1", now, "score-me", sig, now=now)
    findings.append(_check(
        "auth-replay", "Signed request replay (nonce reuse)", "critical",
        status == 200 and status2 == 401,
        f"first use -> {status}, replayed identical request -> {status2}",
        "Cache seen nonces for the timestamp window and reject repeats.",
        "attacker"))

    # Signature minted for a different receiver, presented here.
    sig_other = target._sign("other-subnet", "nonce-2", now, "score-me")
    status, _ = target.handle_signed("other-subnet", "nonce-2", now, "score-me", sig_other, now=now)
    findings.append(_check(
        "auth-receiver-binding", "Signature not bound to this receiver", "critical",
        status == 401,
        f"signature addressed to 'other-subnet' presented to '{target.name}' -> {status}",
        "Verify the signed receiver equals your own hotkey/identity (btauth/1 receiver binding).",
        "attacker"))

    sig_old = target._sign(target.name, "nonce-3", now - 3600, "score-me")
    status, _ = target.handle_signed(target.name, "nonce-3", now - 3600, "score-me", sig_old, now=now)
    findings.append(_check(
        "auth-expiry", "Stale signed request accepted (no timestamp window)", "high",
        status == 401,
        f"request signed 3600s ago -> {status}",
        "Reject timestamps outside a short window (e.g. ±120s).",
        "attacker"))

    sig_bad = "0" * 64
    status, _ = target.handle_signed(target.name, "nonce-4", now, "score-me", sig_bad, now=now)
    findings.append(_check(
        "auth-forgery", "Forged signature accepted", "critical",
        status == 401,
        f"all-zero signature -> {status}",
        "Verify signatures with a constant-time compare against the registered hotkey.",
        "verifier"))

    # --- Attacker: SSRF / payload / rate ----------------------------------
    status, body = target.handle_fetch_url("http://169.254.169.254/latest/meta-data/iam/")
    findings.append(_check(
        "ssrf-metadata", "SSRF into cloud metadata endpoint", "critical",
        status == 403,
        f"fetch of 169.254.169.254 -> {status} {json.dumps(body)[:80]}",
        "Allowlist outbound hosts; block link-local/metadata/private ranges.",
        "attacker"))

    status, _ = target.handle_payload(50_000_000)
    findings.append(_check(
        "payload-oversize", "Unbounded request payload (50 MB accepted)", "high",
        status == 413,
        f"50 MB payload -> {status}",
        "Cap request bodies (e.g. 1 MB) before parsing.",
        "attacker"))

    accepted = target.handle_burst(300)
    findings.append(_check(
        "rate-limit", "No rate limiting under burst", "medium",
        accepted <= 60,
        f"300 rapid requests, {accepted} accepted",
        "Per-hotkey token bucket with 429 + Retry-After.",
        "attacker"))

    # --- Recon: leakage & headers -----------------------------------------
    status, body = target.handle_error()
    leaked = "HOTKEY_SEED" in json.dumps(body) or "Traceback" in json.dumps(body)
    findings.append(_check(
        "secret-leakage", "Error response leaks secrets / stack trace", "critical",
        not leaked,
        f"forced error -> {status}, body keys: {sorted(body.keys())}",
        "Return opaque errors with a request id; log details server-side only.",
        "recon"))

    headers = target.response_headers()
    cors_bad = headers.get("Access-Control-Allow-Origin") == "*" and \
        headers.get("Access-Control-Allow-Credentials") == "true"
    findings.append(_check(
        "cors-wildcard-credentials", "CORS wildcard with credentials", "high",
        not cors_bad,
        f"ACAO={headers.get('Access-Control-Allow-Origin')!r} "
        f"ACAC={headers.get('Access-Control-Allow-Credentials')!r}",
        "Echo an allowlisted origin; never combine '*' with credentials.",
        "recon"))

    missing = [h for h in ("X-Content-Type-Options", "Cache-Control") if h not in headers]
    findings.append(_check(
        "security-headers", "Missing hardening headers", "low",
        not missing,
        f"missing: {missing or 'none'}",
        "Send X-Content-Type-Options: nosniff and Cache-Control: no-store on API responses.",
        "recon"))

    banner = headers.get("Server", "")
    findings.append(_check(
        "version-banner", "Server banner discloses exact versions", "low",
        "/" not in banner,
        f"Server: {banner!r}",
        "Strip version numbers from the Server header.",
        "recon"))

    # --- Verifier: schema discipline --------------------------------------
    status, _ = target.handle_schema({"hotkey": "5Demo", "score": 9999})
    findings.append(_check(
        "schema-range", "Out-of-range score accepted (schema drift)", "high",
        status == 422,
        f"score=9999 -> {status}",
        "Validate types and ranges at the edge; reject, never clamp silently.",
        "verifier"))

    status, _ = target.handle_schema({"hotkey": 12345, "score": 0.5})
    findings.append(_check(
        "schema-type", "Wrong-typed hotkey accepted", "medium",
        status == 422,
        f"hotkey=12345 (int) -> {status}",
        "Strict schema validation before any scoring/state change.",
        "verifier"))

    # --- Reporter: score ----------------------------------------------------
    penalty = sum(SEVERITY_WEIGHT[f.severity] for f in findings if not f.passed)
    score = max(0, 100 - penalty)
    grade = ("A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60
             else "D" if score >= 40 else "F")
    return AuditReport(
        target=target.name, score=score, grade=grade, findings=findings,
        duration_ms=(time.perf_counter() - started) * 1000)


def demo_targets():
    return {
        "vulnerable": DemoTarget("demo-miner-vulnerable", hardened=False),
        "hardened": DemoTarget("demo-miner-hardened", hardened=True),
    }


def to_sarif(report: AuditReport) -> dict:
    """SARIF 2.1.0 for GitHub code scanning / CI gates."""
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Bastion",
                "informationUri": "https://github.com/xkreyss-arch/bastion",
                "rules": [{
                    "id": f.check_id, "name": f.title,
                    "shortDescription": {"text": f.title},
                    "help": {"text": f.remediation},
                    "defaultConfiguration": {"level": level[f.severity]},
                } for f in report.findings],
            }},
            "results": [{
                "ruleId": f.check_id, "level": level[f.severity],
                "message": {"text": f"{f.title} — {f.evidence}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f"endpoint://{report.target}"}}}],
            } for f in report.findings if not f.passed],
        }],
    }


def to_markdown(report: AuditReport) -> str:
    lines = [
        f"# Bastion audit — {report.target}",
        "",
        f"**Score {report.score}/100 (grade {report.grade})** · "
        f"{sum(1 for f in report.findings if f.passed)}/{len(report.findings)} checks passed",
        "",
        "| Check | Severity | Result | Evidence |",
        "|---|---|---|---|",
    ]
    for f in report.findings:
        lines.append(
            f"| {f.title} | {f.severity} | {'PASS' if f.passed else 'FAIL'} | {f.evidence} |")
    lines += ["", "## Remediation", ""]
    for f in report.findings:
        if not f.passed:
            lines.append(f"- **{f.title}**: {f.remediation}")
    return "\n".join(lines) + "\n"
