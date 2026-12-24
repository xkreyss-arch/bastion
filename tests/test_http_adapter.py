import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from bastion.cli import main as cli_main
from bastion.http_target import OwnershipNotConfirmed, audit_url, twin_server


def serve(hardened):
    server, state = twin_server(hardened)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state, f"http://127.0.0.1:{server.server_address[1]}"


class TestHttpAdapterAgainstTwins(unittest.TestCase):
    """The adapter must distinguish the twins over real HTTP, with real
    btauth/1 ed25519 signatures verified by the twin servers."""

    @classmethod
    def setUpClass(cls):
        cls.reports = {}
        for name, hardened in (("vulnerable", False), ("hardened", True)):
            server, state, base = serve(hardened)
            try:
                cls.reports[name] = audit_url(
                    base, receiver_ss58=state.receiver_ss58,
                    i_own_this_endpoint=True, confirm_host="127.0.0.1")
            finally:
                server.shutdown()
                server.server_close()

    def test_thirteen_checks_over_http(self):
        for report in self.reports.values():
            self.assertEqual(len(report.findings), 13)

    def test_hardened_twin_scores_100_over_http(self):
        report = self.reports["hardened"]
        self.assertEqual([f.check_id for f in report.findings if not f.passed], [])
        self.assertEqual(report.score, 100)

    def test_vulnerable_twin_scores_0_over_http(self):
        report = self.reports["vulnerable"]
        self.assertEqual(report.score, 0)
        failed = {f.check_id for f in report.findings if not f.passed}
        self.assertEqual(len(failed), 12)  # only forgery is rejected
        self.assertNotIn("auth-forgery", failed)

    def test_evidence_is_http_statuses(self):
        replay = next(f for f in self.reports["vulnerable"].findings
                      if f.check_id == "auth-replay")
        self.assertIn("replayed identical request -> 200", replay.evidence)


class TestOwnershipGate(unittest.TestCase):
    def test_refuses_without_attestation(self):
        with self.assertRaises(OwnershipNotConfirmed):
            audit_url("http://127.0.0.1:9", receiver_ss58="x",
                      confirm_host="127.0.0.1")

    def test_refuses_on_host_mismatch(self):
        with self.assertRaises(OwnershipNotConfirmed):
            audit_url("http://127.0.0.1:9", receiver_ss58="x",
                      i_own_this_endpoint=True, confirm_host="example.com")

    def test_refuses_non_http_scheme(self):
        with self.assertRaises(ValueError):
            audit_url("file:///etc/passwd", receiver_ss58="x",
                      i_own_this_endpoint=True, confirm_host="")

    def test_cli_refuses_without_flag(self):
        self.assertEqual(cli_main([
            "audit-url", "http://127.0.0.1:9", "--receiver", "x",
            "--confirm-host", "127.0.0.1"]), 2)


class TestCliAuditUrl(unittest.TestCase):
    def test_cli_against_hardened_twin_and_min_score_gate(self):
        server, state, base = serve(True)
        try:
            self.assertEqual(cli_main([
                "audit-url", base, "--receiver", state.receiver_ss58,
                "--i-own-this-endpoint", "--confirm-host", "127.0.0.1",
                "--min-score", "90", "--fail-on", "high"]), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_min_score_gate_trips_on_vulnerable(self):
        server, state, base = serve(False)
        try:
            self.assertEqual(cli_main([
                "audit-url", base, "--receiver", state.receiver_ss58,
                "--i-own-this-endpoint", "--confirm-host", "127.0.0.1",
                "--min-score", "90"]), 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
