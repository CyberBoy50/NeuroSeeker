"""Tests for the CLI end-to-end (scope gate, estimate, verify, release)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from neuroseeker.cli import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_REFUSED,
    _verify_release,
    main,
)


class TestCli(unittest.TestCase):
    def test_estimate_command(self):
        self.assertEqual(
            main(["estimate", "--mode", "host", "--targets", "2",
                  "--model", "gpt-4o-mini"]), EXIT_OK)

    def test_estimate_over_budget_exits_refused(self):
        self.assertEqual(
            main(["estimate", "--mode", "llm", "--targets", "10",
                  "--model", "gpt-4o", "--max-cost", "0.0001"]), EXIT_REFUSED)

    def test_estimate_unknown_model_errors(self):
        self.assertEqual(
            main(["estimate", "--mode", "host", "--model", "nope"]), EXIT_ERROR)

    def test_recon_localhost_ok(self):
        self.assertEqual(
            main(["recon", "--target", "localhost", "--mode", "black-box"]),
            EXIT_OK)

    def test_recon_public_without_auth_refused(self):
        self.assertEqual(
            main(["recon", "--target", "example.com", "--mode", "black-box"]),
            EXIT_REFUSED)

    def test_recon_dos_intent_refused(self):
        self.assertEqual(
            main(["recon", "--target", "localhost", "--intent", "dos"]),
            EXIT_REFUSED)

    def test_scan_dry_run_only_estimates(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            self.assertEqual(
                main(["scan", "--target", "localhost", "--mode", "host",
                      "--dry-run", "--out-dir", str(out)]), EXIT_OK)
            self.assertFalse(out.exists())

    def test_scan_writes_report(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            self.assertEqual(
                main(["scan", "--target", "localhost", "--mode", "black-box",
                      "--out-dir", str(out)]), EXIT_OK)
            self.assertTrue((out / "neuroseeker-report.json").is_file())
            self.assertTrue((out / "neuroseeker-report.md").is_file())

    def test_scan_over_budget_refused(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(
                main(["scan", "--target", "localhost", "--mode", "llm",
                      "--model", "gpt-4o", "--max-cost", "0.0001",
                      "--out-dir", str(Path(d) / "out")]), EXIT_REFUSED)

    def test_verify_findings_file(self):
        findings = {"findings": [
            {"id": "NSF-1", "title": "Missing Strict-Transport-Security header",
             "check": "http-headers", "target": "example.com",
             "severity": "low", "evidence": "x", "status": "UNVERIFIED"}]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(findings, f)
            path = f.name
        try:
            self.assertEqual(main(["verify", "--findings", path]), EXIT_OK)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_verify_without_args_errors(self):
        self.assertEqual(main(["verify"]), EXIT_ERROR)

    def test_report_command(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            self.assertEqual(
                main(["report", "--mode", "host",
                      "--scope-targets", "localhost",
                      "--out-dir", str(out)]), EXIT_OK)
            self.assertTrue((out / "neuroseeker-report.json").is_file())

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as cm:
            main(["--version"])
        self.assertEqual(cm.exception.code, 0)


class TestReleaseVerify(unittest.TestCase):
    def _archive_with_sums(self, content=b"fake release bytes"):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        archive = Path(d.name) / "neuroseeker-1.0.0.tar.gz"
        archive.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        sums = Path(d.name) / "SHA256SUMS"
        sums.write_text(f"{digest}  {archive.name}\n")
        return archive, sums

    def test_matching_checksum_ok(self):
        archive, sums = self._archive_with_sums()
        ok, msgs = _verify_release(str(archive), str(sums))
        self.assertTrue(ok)
        self.assertIn("OK", msgs[0])

    def test_tampered_archive_fails(self):
        archive, sums = self._archive_with_sums()
        archive.write_bytes(b"tampered")
        ok, msgs = _verify_release(str(archive), str(sums))
        self.assertFalse(ok)
        self.assertTrue(any("MISMATCH" in m for m in msgs))

    def test_missing_archive_fails(self):
        _, sums = self._archive_with_sums()
        ok, _ = _verify_release("/tmp/no-such-archive-neuroseeker.tar.gz", str(sums))
        self.assertFalse(ok)

    def test_missing_checksum_entry_fails(self):
        archive, sums = self._archive_with_sums()
        sums.write_text("deadbeef  other-file.tar.gz\n")
        ok, _ = _verify_release(str(archive), str(sums))
        self.assertFalse(ok)

    def test_verify_release_via_cli(self):
        archive, sums = self._archive_with_sums()
        self.assertEqual(
            main(["verify", "--release", str(archive),
                  "--checksums", str(sums)]), EXIT_OK)


if __name__ == "__main__":
    unittest.main()
