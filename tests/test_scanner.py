import io
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
from qtrace_scanner import QTraceScanner, QTraceScanError

CONFIG = {"endpoint": "https://collector.example.invalid", "research_endpoint": "https://research.example.invalid", "collector_token": "offline-test-token"}

class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        def local(request, timeout):
            self.sent.append((request.full_url, json.loads(request.data), timeout))
            return io.BytesIO(json.dumps({"saved": True, "plugins": []}).encode())
        self.scanner = QTraceScanner(dict(CONFIG), opener=local)

    def test_findings_preserve_evidence_and_reported_status(self):
        finding = self.scanner.plugin_finding(asset="demo-service", cve="cve-2021-44228", cvss_score=9.8, port=443, solution="Review vendor guidance")
        self.assertEqual(finding["cve_id"], "CVE-2021-44228")
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["cvss_score"], 9.8)
        self.assertEqual(finding["port"], "443")
        self.assertEqual(finding["status"], "reported")
        self.assertEqual(finding["solution"], "Review vendor guidance")
        self.assertFalse(self.sent)

    def test_unknown_and_invalid_inputs(self):
        self.assertEqual(self.scanner.plugin_finding(asset="demo")["cvss_score"], -1)
        for value in [{"asset": ""}, {"asset": "demo", "cve": "invalid"}, {"asset": "demo", "cvss_score": True}, {"asset": "demo", "cvss_score": 11}, {"asset": "demo", "cvss_score": -2}]:
            with self.assertRaises(ValueError):
                self.scanner.plugin_finding(**value)

    def test_scan_requires_targets_and_bounded_findings(self):
        with self.assertRaises(ValueError):
            self.scanner.submit_scan(name="No target")
        with self.assertRaises(ValueError):
            self.scanner.submit_scan(name="Too many", targets=["demo"], findings=[{"asset": "demo"}] * 201)
        self.assertFalse(self.sent)
        self.scanner.submit_scan(name="Review", targets=["demo", "demo"], findings=[{"asset": "demo", "cvss_score": -1}])
        payload = self.sent[0][1]
        self.assertEqual(payload["action"], "scan")
        self.assertEqual(payload["scan"]["targets"], ["demo"])
        self.assertTrue(payload["nonSensitive"])
        self.assertEqual(payload["scan"]["findings"][0]["cvss_score"], -1)

    def test_finding_batch_limits(self):
        for findings in [[], [{"asset": "demo"}] * 101]:
            with self.assertRaises(ValueError):
                self.scanner.submit_findings(findings)
        self.assertFalse(self.sent)
        self.scanner.submit_findings([{"asset": "demo", "cve": "CVE-2021-44228"}])
        self.assertEqual(self.sent[0][1]["findings"][0]["status"], "reported")

    def test_research_requires_opt_in(self):
        with self.assertRaises(ValueError):
            self.scanner.research(["CVE-2021-44228"])
        self.assertFalse(self.sent)

    def test_research_sends_supplied_context(self):
        result = self.scanner.research(["CVE-2021-44228"], targets=["declared-demo"], confirm_internet_lookup=True)
        endpoint, payload, timeout = self.sent[0]
        self.assertEqual(endpoint, CONFIG["research_endpoint"])
        self.assertEqual(payload["queries"], ["CVE-2021-44228"])
        self.assertEqual(payload["targets"], ["declared-demo"])
        self.assertTrue(payload["confirmInternetLookup"])
        self.assertEqual(timeout, 120)
        self.assertEqual(result["plugins"], [])

    def test_https_configuration_required(self):
        with self.assertRaises(ValueError):
            QTraceScanner({"endpoint": "http://example.invalid"})

    def test_failed_delivery_is_uncertain_without_retry(self):
        calls = []
        def offline(request, timeout):
            calls.append(request)
            raise OSError("offline")
        scanner = QTraceScanner(dict(CONFIG), opener=offline)
        with self.assertRaises(QTraceScanError) as raised:
            scanner.submit_scan(name="Review", targets=["demo"])
        self.assertTrue(raised.exception.uncertain)
        self.assertEqual(len(calls), 1)

if __name__ == "__main__":
    unittest.main()
