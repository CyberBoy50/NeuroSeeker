"""Tests for recon checks, replay verification and cross-model voting."""

import unittest

from neuroseeker.recon import (
    Finding,
    check_config_text,
    check_security_headers,
    check_server_banner,
    check_tls_version,
    cross_model_vote,
    replay_verify,
    run_recon,
)


class TestHeaderChecks(unittest.TestCase):
    def test_missing_headers_flagged(self):
        findings = check_security_headers({}, "example.com")
        self.assertEqual(len(findings), 5)
        titles = {f.title for f in findings}
        self.assertIn("Missing Strict-Transport-Security header", titles)

    def test_present_headers_not_flagged(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        }
        self.assertEqual(check_security_headers(headers, "example.com"), [])

    def test_findings_start_unverified(self):
        findings = check_security_headers({}, "example.com")
        self.assertTrue(all(f.status == "UNVERIFIED" for f in findings))

    def test_findings_carry_evidence(self):
        findings = check_security_headers({}, "example.com")
        self.assertTrue(all(f.evidence for f in findings))

    def test_server_banner_version_flagged(self):
        findings = check_server_banner({"Server": "nginx/1.24.0"}, "example.com")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "info")

    def test_server_banner_without_version_ok(self):
        self.assertEqual(check_server_banner({"Server": "nginx"}, "example.com"), [])

    def test_outdated_tls_flagged(self):
        findings = check_tls_version("TLSv1.1", "example.com")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_modern_tls_ok(self):
        self.assertEqual(check_tls_version("TLSv1.3", "example.com"), [])


class TestConfigChecks(unittest.TestCase):
    def test_debug_mode_flagged(self):
        findings = check_config_text("DEBUG = True\nport = 8000", "app.conf")
        self.assertTrue(any("Debug" in f.title for f in findings))

    def test_hardcoded_password_flagged(self):
        findings = check_config_text("password = 'hunter2'", "app.conf")
        self.assertTrue(any("credential" in f.title.lower() for f in findings))

    def test_clean_config_ok(self):
        findings = check_config_text("port = 8000\nlog_level = info", "app.conf")
        self.assertEqual(findings, [])

    def test_tls_verify_disabled_flagged(self):
        findings = check_config_text("verify = False", "app.conf")
        self.assertTrue(any("TLS" in f.title for f in findings))


class TestCrossModelVote(unittest.TestCase):
    def _finding(self, **kw):
        base = dict(id="NSF-TEST", title="T", check="http-headers",
                    target="example.com", evidence="some evidence")
        base.update(kw)
        return Finding(**base)

    def test_unanimous_vote_confirms(self):
        f = cross_model_vote(self._finding(),
                             votes={"a": True, "b": True, "c": True})
        self.assertEqual(f.status, "CONFIRMED")

    def test_majority_vote_confirms(self):
        f = cross_model_vote(self._finding(),
                             votes={"a": True, "b": True, "c": False})
        self.assertEqual(f.status, "CONFIRMED")

    def test_tie_stays_unverified(self):
        f = cross_model_vote(self._finding(), votes={"a": True, "b": False})
        self.assertEqual(f.status, "UNVERIFIED")
        self.assertIn("no majority", f.vote_note.lower())

    def test_minority_stays_unverified(self):
        f = cross_model_vote(self._finding(),
                             votes={"a": False, "b": False, "c": True})
        self.assertEqual(f.status, "UNVERIFIED")

    def test_unverified_severity_capped_at_low(self):
        f = self._finding(severity="high")
        cross_model_vote(f, votes={"a": False, "b": False, "c": False})
        self.assertEqual(f.severity, "low")

    def test_default_simulation_votes_yes_with_evidence(self):
        f = cross_model_vote(self._finding())
        self.assertEqual(f.status, "CONFIRMED")

    def test_default_simulation_votes_no_without_evidence(self):
        f = cross_model_vote(self._finding(evidence=""))
        self.assertEqual(f.status, "UNVERIFIED")

    def test_no_votes_stays_unverified(self):
        f = cross_model_vote(self._finding(), votes={})
        self.assertEqual(f.status, "UNVERIFIED")


class TestReplayVerify(unittest.TestCase):
    def test_replay_confirms_reproducible_finding(self):
        f = Finding(id="NSF-1", title="Missing Strict-Transport-Security header",
                    check="http-headers", target="example.com",
                    evidence="old evidence")
        out = replay_verify(f, {"headers": {}})
        self.assertEqual(out.status, "CONFIRMED")

    def test_replay_discards_unreproducible_finding(self):
        f = Finding(id="NSF-1", title="Missing Strict-Transport-Security header",
                    check="http-headers", target="example.com",
                    evidence="old evidence")
        headers = {"Strict-Transport-Security": "max-age=31536000",
                   "Content-Security-Policy": "default-src 'self'",
                   "X-Content-Type-Options": "nosniff",
                   "X-Frame-Options": "DENY",
                   "Referrer-Policy": "no-referrer"}
        out = replay_verify(f, {"headers": headers})
        self.assertEqual(out.status, "DISCARDED")

    def test_replay_unknown_check_stays_unverified(self):
        f = Finding(id="NSF-1", title="Mystery", check="ports",
                    target="example.com", evidence="x")
        out = replay_verify(f, {})
        self.assertEqual(out.status, "UNVERIFIED")


class TestRunRecon(unittest.TestCase):
    def test_black_box_runs_header_checks(self):
        result = run_recon("example.com", "black-box", {"headers": {}})
        self.assertIn("http-headers", result["checks_run"])
        self.assertGreater(len(result["findings"]), 0)

    def test_modes_enable_different_checks(self):
        host = run_recon("example.com", "host", {})
        cloud = run_recon("example.com", "cloud", {})
        self.assertNotEqual(host["checks_run"], cloud["checks_run"])

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            run_recon("example.com", "nope", {})

    def test_checks_needing_live_data_are_skipped(self):
        result = run_recon("example.com", "black-box", {})
        self.assertIn("ports", result["checks_skipped"])


if __name__ == "__main__":
    unittest.main()
