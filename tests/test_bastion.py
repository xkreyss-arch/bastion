import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from bastion.cli import main as cli_main
from bastion.core import demo_targets, run_audit, to_markdown, to_sarif


class TestAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        targets = demo_targets()
        cls.vuln = run_audit(targets["vulnerable"])
        cls.hard = run_audit(targets["hardened"])

    def test_thirteen_checks(self):
        self.assertEqual(len(self.vuln.findings), 13)
        self.assertEqual(len(self.hard.findings), 13)

    def test_hardened_passes_everything(self):
        failed = [f.check_id for f in self.hard.findings if not f.passed]
        self.assertEqual(failed, [])
        self.assertEqual(self.hard.score, 100)
        self.assertEqual(self.hard.grade, "A")

    def test_vulnerable_fails_the_serious_ones(self):
        failed = {f.check_id for f in self.vuln.findings if not f.passed}
        for expected in ("auth-replay", "auth-receiver-binding", "auth-expiry",
                         "ssrf-metadata", "secret-leakage", "payload-oversize",
                         "rate-limit", "cors-wildcard-credentials", "schema-range"):
            self.assertIn(expected, failed)
        self.assertLess(self.vuln.score, 40)
        self.assertEqual(self.vuln.grade, "F")

    def test_forgery_rejected_even_when_vulnerable(self):
        f = next(f for f in self.vuln.findings if f.check_id == "auth-forgery")
        self.assertTrue(f.passed)

    def test_every_finding_has_evidence_and_fix(self):
        for report in (self.vuln, self.hard):
            for f in report.findings:
                self.assertTrue(f.evidence)
                self.assertTrue(f.remediation)
                self.assertIn(f.agent, ("recon", "attacker", "verifier", "reporter"))

    def test_deterministic(self):
        again = run_audit(demo_targets()["vulnerable"])
        self.assertEqual(
            [(f.check_id, f.passed, f.evidence) for f in again.findings],
            [(f.check_id, f.passed, f.evidence) for f in self.vuln.findings])

    def test_report_dict_summary(self):
        d = self.vuln.to_dict()
        self.assertEqual(d["summary"]["passed"] + d["summary"]["failed"], 13)
        json.dumps(d)  # serializable

    def test_sarif_shape(self):
        sarif = to_sarif(self.vuln)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Bastion")
        self.assertTrue(all(r["level"] in ("error", "warning", "note")
                            for r in run["results"]))
        self.assertEqual(len(run["results"]),
                         sum(1 for f in self.vuln.findings if not f.passed))

    def test_markdown_report(self):
        md = to_markdown(self.vuln)
        self.assertIn("Score", md)
        self.assertIn("Remediation", md)


class TestCLI(unittest.TestCase):
    def test_audit_both_exit_zero(self):
        self.assertEqual(cli_main(["audit", "--target", "both"]), 0)

    def test_ci_gate_trips_on_vulnerable(self):
        self.assertEqual(
            cli_main(["audit", "--target", "vulnerable", "--fail-on", "high"]), 1)

    def test_ci_gate_passes_on_hardened(self):
        self.assertEqual(
            cli_main(["audit", "--target", "hardened", "--fail-on", "low"]), 0)


class TestServer(unittest.TestCase):
    def test_health_and_audit_endpoints(self):
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer
        import app as app_module

        server = ThreadingHTTPServer(("127.0.0.1", 0), app_module.Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health") as r:
                self.assertEqual(json.load(r)["service"], "bastion")
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/audit?target=hardened") as r:
                reports = json.load(r)
            self.assertEqual(reports[0]["score"], 100)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as r:
                self.assertIn(b"Bastion", r.read())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
