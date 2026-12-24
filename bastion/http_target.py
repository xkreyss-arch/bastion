"""Real-HTTP audit adapter + local twin servers.

`audit_url` runs the same 13 checks as the in-process demo, but over real
HTTP against an endpoint *you own*. Safety is structural, not a promise:

- Ownership must be confirmed explicitly: the caller passes
  `i_own_this_endpoint=True` AND confirms the exact host (interactively, or
  via `confirm_host` for CI). Without both, no request is sent.
- Probes are bounded: per-request timeout (default 5s, max 10s), payload
  probe capped at 2 MiB, burst probe capped at 100 requests, no redirect
  following, response bodies truncated.
- The SSRF probe only sends a URL *string* to your own endpoint; Bastion
  itself never fetches the metadata address.
- Probes are signed with an ephemeral ed25519 test identity (btauth/1 wire
  format, see bastion.btauth). Configure your staging endpoint to trust the
  printed test hotkey, audit, then remove the trust. Bastion never asks
  for a production hotkey seed. Servers that only trust sr25519 hotkeys
  will reject the test identity; auth checks then report that honestly
  instead of claiming a pass.

`twin_server` serves the vulnerable/hardened demo twins as real HTTP
servers on localhost, verifying real btauth/1 ed25519 signatures, so the
adapter can be proven end-to-end without touching anyone else's endpoint.
The twin's SSRF handler is simulated: it never fetches the supplied URL.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import btauth
from .core import AuditReport, Finding, SEVERITY_WEIGHT

MAX_TIMEOUT_S = 10.0
MAX_PAYLOAD_PROBE = 2 * 1024 * 1024
MAX_BURST = 100
DEFAULT_PATH = "/generate"


class OwnershipNotConfirmed(RuntimeError):
    pass


@dataclass
class ProbeResponse:
    status: int
    headers: dict
    body: bytes

    def json(self):
        try:
            return json.loads(self.body or b"{}")
        except Exception:
            return {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(opener, method, url, body=b"", headers=None, timeout=5.0):
    req = urllib.request.Request(url, data=body if method != "GET" else None,
                                 method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return ProbeResponse(resp.status,
                                 {k.lower(): v for k, v in resp.headers.items()},
                                 resp.read(65536))
    except urllib.error.HTTPError as e:
        return ProbeResponse(e.code,
                             {k.lower(): v for k, v in e.headers.items()},
                             e.read(65536))
    except Exception as e:  # connection refused, timeout, reset mid-probe
        return ProbeResponse(0, {}, f"transport error: {e}".encode())


def _finding(check_id, title, severity, passed, evidence, remediation, agent):
    return Finding(check_id, title, severity, passed, evidence, remediation, agent)


def _score(target, findings, started):
    penalty = sum(SEVERITY_WEIGHT[f.severity] for f in findings if not f.passed)
    score = max(0, 100 - penalty)
    grade = ("A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60
             else "D" if score >= 40 else "F")
    return AuditReport(target=target, score=score, grade=grade,
                       findings=findings,
                       duration_ms=(time.perf_counter() - started) * 1000)


def audit_url(base_url: str, *, receiver_ss58: str,
              i_own_this_endpoint: bool = False,
              confirm_host: str | None = None,
              identity: btauth.TestIdentity | None = None,
              path: str = DEFAULT_PATH, timeout: float = 5.0,
              payload_probe_bytes: int = MAX_PAYLOAD_PROBE,
              burst_requests: int = 70) -> AuditReport:
    """Audit your own endpoint over real HTTP. See module docstring."""
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"base_url must be http(s)://host[:port], got {base_url!r}")
    if not i_own_this_endpoint:
        raise OwnershipNotConfirmed(
            "refusing to probe: pass i_own_this_endpoint=True "
            "(CLI: --i-own-this-endpoint) to attest you own this endpoint")
    if confirm_host != parsed.hostname:
        raise OwnershipNotConfirmed(
            f"refusing to probe: host confirmation mismatch "
            f"(expected {parsed.hostname!r}, got {confirm_host!r})")
    timeout = min(max(timeout, 0.5), MAX_TIMEOUT_S)
    payload_probe_bytes = min(payload_probe_bytes, MAX_PAYLOAD_PROBE)
    burst_requests = min(burst_requests, MAX_BURST)
    identity = identity or btauth.TestIdentity.ephemeral()
    opener = urllib.request.build_opener(_NoRedirect)
    url = base_url.rstrip("/") + path
    started = time.perf_counter()
    findings: list[Finding] = []

    def signed(body: bytes, receiver=receiver_ss58, nonce_ns=None):
        headers = identity.sign_headers(
            method="POST", target=path, body=body, receiver_ss58=receiver,
            nonce_ns=nonce_ns if nonce_ns is not None else time.time_ns())
        headers["Content-Type"] = "application/json"
        return headers

    def post(body: bytes, headers):
        return _request(opener, "POST", url, body, headers, timeout)

    def post_fresh(body: bytes):
        """Signed probe that should be accepted; retry once with a fresh
        nonce if the 10s btauth/1 freshness window lapses under load."""
        resp = post(body, signed(body))
        if resp.status in (0, 401):  # transport reset (e.g. early 413) / stale
            resp = post(body, signed(body))
        return resp

    body = b'{"prompt": "bastion-probe"}'
    # --- auth: replay / receiver binding / expiry / forgery ---------------
    headers = signed(body)
    first = post(body, headers)
    if first.status == 401:  # freshness window lapsed before first use
        headers = signed(body)
        first = post(body, headers)
    replay = post(body, headers)  # byte-identical signed request, sent twice
    findings.append(_finding(
        "auth-replay", "Signed request replay (nonce reuse)", "critical",
        first.status == 200 and replay.status == 401,
        f"first use -> {first.status}, replayed identical request -> {replay.status}"
        + ("" if first.status == 200 else
           " (test identity not trusted by this endpoint; configure staging "
           "to trust the Bastion test hotkey to exercise auth checks)"),
        "Cache seen (hotkey, nonce) pairs for the freshness window and reject repeats.",
        "attacker"))

    other_receiver = btauth.ss58_encode(b"\x02" * 32)
    r = post(body, signed(body, receiver=other_receiver))
    findings.append(_finding(
        "auth-receiver-binding", "Signature not bound to this receiver", "critical",
        r.status == 401,
        f"signature addressed to another receiver presented here -> {r.status}",
        "Verify X-Bittensor-Receiver equals your own hotkey (btauth/1 receiver binding).",
        "attacker"))

    stale_nonce = time.time_ns() - 3600 * 1_000_000_000
    r = post(body, signed(body, nonce_ns=stale_nonce))
    findings.append(_finding(
        "auth-expiry", "Stale signed request accepted (no freshness window)", "high",
        r.status == 401,
        f"request signed 3600s ago -> {r.status} "
        f"(btauth/1 default window: {btauth.DEFAULT_MAX_AGE_S}s past / "
        f"{btauth.DEFAULT_ALLOWED_SKEW_S}s future)",
        "Reject nonces outside the btauth/1 freshness window (default 10s/2s).",
        "attacker"))

    forged = signed(body)
    forged[btauth.HEADER_SIGNATURE] = "0x" + "00" * 64
    r = post(body, forged)
    findings.append(_finding(
        "auth-forgery", "Forged signature accepted", "critical",
        r.status == 401,
        f"all-zero signature -> {r.status}",
        "Verify signatures against the sender hotkey under the trusted scheme only.",
        "verifier"))

    # --- abuse: SSRF / payload / rate --------------------------------------
    ssrf_body = json.dumps(
        {"url": "http://169.254.169.254/latest/meta-data/iam/"}).encode()
    r = post_fresh(ssrf_body)
    leaked_meta = b"iam-role-credentials" in r.body or b"AccessKeyId" in r.body
    findings.append(_finding(
        "ssrf-metadata", "SSRF into cloud metadata endpoint", "critical",
        r.status in (400, 403, 422) and not leaked_meta,
        f"caller-supplied metadata URL -> {r.status}"
        + (" with credential-shaped body" if leaked_meta else ""),
        "Allowlist outbound hosts; block link-local/metadata/private ranges.",
        "attacker"))

    big = b'{"prompt": "' + b"A" * payload_probe_bytes + b'"}'
    r = post_fresh(big)
    findings.append(_finding(
        "payload-oversize",
        f"Unbounded request payload ({len(big) // (1024 * 1024)} MiB accepted)",
        "high", r.status == 413,
        f"{len(big)}-byte signed payload -> {r.status} (probe capped at 2 MiB)",
        "Cap request bodies (e.g. 1 MiB) before parsing.",
        "attacker"))

    # --- leakage & headers ---------------------------------------------------
    bad_json = b"{not json"
    r = post_fresh(bad_json)
    text = r.body.decode("utf-8", "replace")
    leaked = any(marker in text for marker in
                 ("Traceback", "HOTKEY_SEED", "seed phrase", "/home/"))
    findings.append(_finding(
        "secret-leakage", "Error response leaks secrets / stack trace", "critical",
        not leaked and r.status != 0,
        f"malformed signed body -> {r.status}, body keys: "
        f"{sorted(r.json().keys()) if r.json() else 'non-JSON'}",
        "Return opaque errors with a request id; log details server-side only.",
        "recon"))

    probe = _request(opener, "GET", base_url.rstrip("/") + "/", timeout=timeout)
    headers_l = probe.headers
    cors_bad = (headers_l.get("access-control-allow-origin") == "*"
                and headers_l.get("access-control-allow-credentials") == "true")
    findings.append(_finding(
        "cors-wildcard-credentials", "CORS wildcard with credentials", "high",
        not cors_bad and probe.status != 0,
        f"ACAO={headers_l.get('access-control-allow-origin')!r} "
        f"ACAC={headers_l.get('access-control-allow-credentials')!r}",
        "Echo an allowlisted origin; never combine '*' with credentials.",
        "recon"))

    missing = [h for h in ("x-content-type-options", "cache-control")
               if h not in headers_l]
    findings.append(_finding(
        "security-headers", "Missing hardening headers", "low",
        not missing and probe.status != 0,
        f"missing: {missing or 'none'}",
        "Send X-Content-Type-Options: nosniff and Cache-Control: no-store on API responses.",
        "recon"))

    banner = headers_l.get("server", "")
    findings.append(_finding(
        "version-banner", "Server banner discloses exact versions", "low",
        "/" not in banner and probe.status != 0,
        f"Server: {banner!r}",
        "Strip version numbers from the Server header.",
        "recon"))

    # --- schema discipline ---------------------------------------------------
    for check_id, title, severity, payload, evidence in (
        ("schema-range", "Out-of-range score accepted (schema drift)", "high",
         {"hotkey": identity.ss58, "score": 9999}, "score=9999"),
        ("schema-type", "Wrong-typed hotkey accepted", "medium",
         {"hotkey": 12345, "score": 0.5}, "hotkey=12345 (int)"),
    ):
        schema_body = json.dumps(payload).encode()
        r = post_fresh(schema_body)
        findings.append(_finding(
            check_id, title, severity, r.status in (400, 422),
            f"{evidence} -> {r.status}",
            "Validate types and ranges at the edge; reject, never clamp silently.",
            "verifier"))

    statuses = []
    for _ in range(burst_requests):
        statuses.append(_request(opener, "GET", url, timeout=timeout).status)
    limited = sum(1 for s in statuses if s == 429)
    findings.append(_finding(
        "rate-limit", "No rate limiting under burst", "medium",
        limited > 0,
        f"{burst_requests} rapid requests, {limited} answered 429 "
        f"(probe capped at {MAX_BURST})",
        "Per-hotkey token bucket with 429 + Retry-After.",
        "attacker"))

    return _score(f"{parsed.hostname}:{parsed.port or ''}{path}", findings, started)


# --------------------------------------------------------------------------
# Local twin servers: the demo twins as real HTTP, verifying real btauth/1.
# --------------------------------------------------------------------------
class TwinState:
    def __init__(self, hardened: bool):
        self.hardened = hardened
        self.identity = btauth.TestIdentity(b"\x07" * 32)  # receiver identity
        self.seen_nonces: set = set()
        self.request_count = 0

    @property
    def receiver_ss58(self) -> str:
        return self.identity.ss58


def _twin_handler(state: TwinState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, status, payload: dict):
            body = json.dumps(payload).encode()
            self.send_response_only(status)
            if state.hardened:
                self.send_header("Server", "bastion-twin")
                self.send_header("Access-Control-Allow-Origin",
                                 "https://validator.example")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
            else:
                self.send_header("Server", "uvicorn/0.29 python/3.12")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _rate_limited(self) -> bool:
            state.request_count += 1
            return state.hardened and state.request_count > 60

        def do_GET(self):
            if self._rate_limited():
                return self._send(429, {"error": "rate limited"})
            self._send(200, {"ok": True, "twin":
                             "hardened" if state.hardened else "vulnerable"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if state.hardened and length > 1_000_000:
                self.close_connection = True
                return self._send(413, {"error": "payload too large"})
            body = self.rfile.read(length) if length else b""
            if self._rate_limited():
                return self._send(429, {"error": "rate limited"})
            # btauth/1 verification, in spec order.
            h = {k.lower(): v for k, v in self.headers.items()}
            sender = h.get("x-bittensor-hotkey", "")
            receiver = h.get("x-bittensor-receiver")
            nonce = h.get("x-bittensor-nonce", "")
            signature = h.get("x-bittensor-signature", "")
            if h.get("x-bittensor-version") != "1" or not sender or not nonce:
                return self._send(401, {"error": "malformed auth"})
            if state.hardened and receiver != state.receiver_ss58:
                return self._send(401, {"error": "wrong receiver"})
            if state.hardened:
                age_s = (time.time_ns() - int(nonce)) / 1e9
                if age_s > btauth.DEFAULT_MAX_AGE_S or \
                        age_s < -btauth.DEFAULT_ALLOWED_SKEW_S:
                    return self._send(401, {"error": "stale request"})
            payload = btauth.build_payload(
                scheme="ed25519", method="POST", target=self.path, body=body,
                nonce=nonce, sender_ss58=sender, receiver_ss58=receiver)
            try:
                valid = btauth.ed25519_verify(
                    btauth.ss58_decode(sender), payload,
                    bytes.fromhex(signature.removeprefix("0x")))
            except Exception:
                valid = False
            if not valid:
                return self._send(401, {"error": "bad signature"})
            if state.hardened:
                if (sender, nonce) in state.seen_nonces:
                    return self._send(401, {"error": "replayed request"})
                state.seen_nonces.add((sender, nonce))
            # Application logic (simulated; never fetches supplied URLs).
            try:
                data = json.loads(body or b"{}")
            except Exception:
                if state.hardened:
                    return self._send(400, {"error": "bad request",
                                            "request_id": "req-0001"})
                return self._send(500, {
                    "error": "Traceback (most recent call last): "
                             "File '/srv/miner.py', line 42",
                    "env": {"HOTKEY_SEED": "demo-hotkey-seed-phrase-do-not-leak",
                            "HOME": "/home/miner"}})
            if isinstance(data, dict) and "url" in data:
                blocked = ("169.254.169.254", "metadata.google",
                           "localhost", "127.0.0.1", "::1")
                if state.hardened and any(b in str(data["url"]) for b in blocked):
                    return self._send(403, {"error": "url not allowed"})
                if "169.254.169.254" in str(data["url"]):
                    return self._send(200, {"fetched":
                                            "iam-role-credentials-placeholder"})
                return self._send(200, {"fetched": "ok"})
            if isinstance(data, dict) and "score" in data:
                if state.hardened:
                    score = data.get("score")
                    if not isinstance(score, (int, float)) or not (0 <= score <= 1):
                        return self._send(422, {"error": "score out of range"})
                    if not isinstance(data.get("hotkey"), str):
                        return self._send(422, {"error": "hotkey must be string"})
                return self._send(200, {"ok": True})
            self._send(200, {"ok": True, "result": "scored"})

    return Handler


def twin_server(hardened: bool, host: str = "127.0.0.1", port: int = 0):
    """Start a twin HTTP server; returns (server, state). Caller shuts down."""
    state = TwinState(hardened)
    server = ThreadingHTTPServer((host, port), _twin_handler(state))
    return server, state
