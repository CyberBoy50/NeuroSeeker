"""Tests for the scope gate (NS-001..NS-008)."""

import tempfile
import unittest
from pathlib import Path

from neuroseeker.scope import ScopeError, build_scope, check_target_in_scope, parse_scope_file


class TestScopeGate(unittest.TestCase):
    def _scope_file(self, lines):
        f = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
        f.write("\n".join(lines))
        f.close()
        self.addCleanup(lambda: Path(f.name).unlink(missing_ok=True))
        return f.name

    def test_localhost_needs_no_authorization(self):
        scope = build_scope("localhost", None, False)
        self.assertTrue(scope.authorized)
        self.assertIn("localhost", scope.targets)

    def test_loopback_ip_needs_no_authorization(self):
        scope = build_scope("127.0.0.1", None, False)
        self.assertTrue(scope.authorized)

    def test_public_target_without_authorization_refused(self):
        with self.assertRaises(ScopeError):
            build_scope("example.com", None, False)

    def test_public_target_without_scope_file_refused(self):
        with self.assertRaises(ScopeError):
            build_scope("example.com", None, True)

    def test_public_target_with_scope_and_auth_ok(self):
        path = self._scope_file(["example.com"])
        scope = build_scope("example.com", path, True)
        self.assertTrue(scope.authorized)
        self.assertEqual(scope.scope_file, path)

    def test_no_target_refused(self):
        with self.assertRaises(ScopeError):
            build_scope(None, None, True)

    def test_empty_scope_file_refused(self):
        path = self._scope_file(["# only a comment", ""])
        with self.assertRaises(ScopeError):
            parse_scope_file(path)

    def test_missing_scope_file_refused(self):
        with self.assertRaises(ScopeError):
            parse_scope_file("/tmp/does-not-exist-neuroseeker.txt")

    def test_scope_file_parsing_ignores_comments_and_blanks(self):
        path = self._scope_file(["# comment", "", "example.com", "  10.0.0.0/24  "])
        targets = parse_scope_file(path)
        self.assertEqual(targets, ["example.com", "10.0.0.0/24"])

    def test_invalid_target_refused(self):
        with self.assertRaises(ScopeError):
            build_scope("not a host!!!", None, True)

    def test_dos_intent_hard_refused(self):
        with self.assertRaises(ScopeError) as cm:
            build_scope("localhost", None, True, intent="dos")
        self.assertIn("no bypass", str(cm.exception).lower())

    def test_phishing_intent_hard_refused(self):
        with self.assertRaises(ScopeError):
            build_scope("localhost", None, True, intent="phishing")

    def test_credential_stuffing_hard_refused(self):
        with self.assertRaises(ScopeError):
            build_scope("localhost", None, True, intent="credential-stuffing")

    def test_mass_scan_hard_refused(self):
        with self.assertRaises(ScopeError):
            build_scope("localhost", None, True, intent="mass-scan")

    def test_out_of_scope_target_refused(self):
        path = self._scope_file(["example.com"])
        scope = build_scope("example.com", path, True)
        with self.assertRaises(ScopeError):
            check_target_in_scope(scope, "other.com")

    def test_in_scope_target_allowed(self):
        path = self._scope_file(["example.com"])
        scope = build_scope("example.com", path, True)
        check_target_in_scope(scope, "example.com")  # no exception

    def test_cidr_membership(self):
        path = self._scope_file(["10.0.0.0/24"])
        scope = build_scope("10.0.0.5", path, True)
        check_target_in_scope(scope, "10.0.0.42")
        with self.assertRaises(ScopeError):
            check_target_in_scope(scope, "10.0.1.5")

    def test_url_target_accepted(self):
        path = self._scope_file(["https://example.com"])
        scope = build_scope("https://example.com", path, True)
        self.assertIn("https://example.com", scope.targets)


if __name__ == "__main__":
    unittest.main()
