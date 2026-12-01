"""Tests for reporting (JSON + Markdown)."""

import json
import tempfile
import unittest
from pathlib import Path

from neuroseeker.recon import Finding
from neuroseeker.report import build_report, report_to_markdown, write_report


def _finding(status="CONFIRMED", **kw):
    base = dict(id="NSF-1", title="Missing header", check="http-headers",
                target="example.com", severity="low",
                evidence="header missing", status=status)
    base.update(kw)
    return Finding(**base)


class TestReport(unittest.TestCase):
    def test_summary_counts(self):
        r = build_report(["example.com"], "black-box",
                         [_finding(), _finding(status="UNVERIFIED"),
                          _finding(status="DISCARDED")])
        self.assertEqual(r["summary"], {"total": 3, "confirmed": 1,
                                        "unverified": 1, "discarded": 1})

    def test_report_lists_rules(self):
        r = build_report(["example.com"], "host", [])
        self.assertIn("NS-001", r["rules_applied"])
        self.assertGreaterEqual(len(r["rules_applied"]), 18)

    def test_report_carries_disclaimer(self):
        r = build_report(["example.com"], "host", [])
        self.assertIn("AUTHORISED USE ONLY", r["disclaimer"])

    def test_markdown_lists_findings_by_status(self):
        r = build_report(["example.com"], "host",
                         [_finding(), _finding(status="UNVERIFIED")])
        md = report_to_markdown(r)
        self.assertIn("CONFIRMED", md)
        self.assertIn("UNVERIFIED", md)
        self.assertIn("AUTHORISED USE ONLY", md)

    def test_markdown_empty_findings(self):
        md = report_to_markdown(build_report(["example.com"], "host", []))
        self.assertIn("No findings", md)

    def test_write_report_creates_both_files(self):
        r = build_report(["example.com"], "host", [_finding()])
        with tempfile.TemporaryDirectory() as d:
            paths = write_report(r, d)
            self.assertTrue(paths["json"].is_file())
            self.assertTrue(paths["markdown"].is_file())
            data = json.loads(paths["json"].read_text())
            self.assertEqual(data["summary"]["confirmed"], 1)
            self.assertIn("NeuroSeeker Report", paths["markdown"].read_text())


if __name__ == "__main__":
    unittest.main()
