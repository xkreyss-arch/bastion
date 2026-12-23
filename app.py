"""Bastion web app: stdlib-only server.

    python3 app.py            # http://127.0.0.1:8765
    PORT=9000 python3 app.py

Serves web/index.html plus:
    GET /api/health
    GET /api/audit?target=vulnerable|hardened|both
    GET /api/audit.sarif?target=vulnerable|hardened
Live subnet data is fetched by the browser directly from the public,
keyless Taoswap API (CORS-open); this server never proxies or stores it.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from bastion.core import demo_targets, run_audit, to_sarif

ROOT = Path(__file__).parent
INDEX = (ROOT / "web" / "index.html").read_bytes()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # quiet
        pass

    def _send(self, code, body: bytes, content_type: str):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        target = query.get("target", ["both"])[0]
        if parsed.path == "/":
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if parsed.path == "/api/health":
            return self._send(200, b'{"ok": true, "service": "bastion"}',
                              "application/json")
        if parsed.path in ("/api/audit", "/api/audit.sarif"):
            targets = demo_targets()
            if target not in (*targets, "both"):
                return self._send(400, b'{"error": "unknown target"}',
                                  "application/json")
            names = list(targets) if target == "both" else [target]
            reports = [run_audit(targets[n]) for n in names]
            payload = (to_sarif(reports[0]) if parsed.path.endswith(".sarif")
                       else [r.to_dict() for r in reports])
            return self._send(200, json.dumps(payload).encode(),
                              "application/json")
        return self._send(404, b'{"error": "not found"}', "application/json")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8765"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Bastion listening on http://127.0.0.1:{port}")
    server.serve_forever()
