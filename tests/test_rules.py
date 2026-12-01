"""Tests for the rules engine (NS-001..NS-020)."""

import unittest

from neuroseeker.rules import (
    FORBIDDEN_INTENTS,
    MODE_CHECKS,
    MODES,
    RULES,
    RULES_BY_ID,
    check_forbidden_intent,
    get_rule,
    rules_for_category,
)


class TestRules(unittest.TestCase):
    def test_at_least_18_rules(self):
        self.assertGreaterEqual(len(RULES), 18)

    def test_rule_ids_unique_and_sequential(self):
        ids = [r.id for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for i, rule in enumerate(RULES, start=1):
            self.assertEqual(rule.id, f"NS-{i:03d}")

    def test_every_rule_has_title_description_category(self):
        for rule in RULES:
            self.assertTrue(rule.title)
            self.assertTrue(rule.description)
            self.assertIn(rule.category,
                          {"scope", "recon", "validation", "reporting"})

    def test_get_rule_known_and_unknown(self):
        self.assertEqual(get_rule("NS-001").title, "Scope gate required")
        self.assertIsNone(get_rule("NS-999"))

    def test_rules_by_id_matches_list(self):
        self.assertEqual(set(RULES_BY_ID), {r.id for r in RULES})

    def test_rules_for_category(self):
        scope = rules_for_category("scope")
        self.assertEqual(len(scope), 8)
        self.assertTrue(all(r.category == "scope" for r in scope))
        self.assertEqual(rules_for_category("nope"), [])

    def test_no_proof_no_report_rule_exists(self):
        rule = get_rule("NS-011")
        self.assertIn("no proof", rule.description.lower())

    def test_cross_model_vote_rule_exists(self):
        self.assertIsNotNone(get_rule("NS-014"))

    def test_docs_rule_exists(self):
        self.assertIsNotNone(get_rule("NS-018"))

    def test_eight_modes(self):
        self.assertEqual(len(MODES), 8)
        for mode in ("black-box", "white-box", "grey-box", "host",
                     "cloud", "llm", "mobile", "container"):
            self.assertIn(mode, MODES)

    def test_every_mode_has_checks(self):
        for mode in MODES:
            self.assertIn(mode, MODE_CHECKS)
            self.assertTrue(MODE_CHECKS[mode])

    def test_forbidden_intents_have_no_bypass(self):
        for intent in ("dos", "ddos", "credential-stuffing", "brute-force",
                       "phishing", "mass-scan", "internet-scan"):
            self.assertIsNotNone(check_forbidden_intent(intent))

    def test_allowed_intents_pass(self):
        self.assertIsNone(check_forbidden_intent("recon"))
        self.assertIsNone(check_forbidden_intent("audit"))

    def test_forbidden_intent_normalisation(self):
        self.assertEqual(check_forbidden_intent("Credential Stuffing"),
                         "credential stuffing")
        self.assertEqual(check_forbidden_intent("BRUTE_FORCE"),
                         "credential stuffing")


if __name__ == "__main__":
    unittest.main()
