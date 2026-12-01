"""Tests for the cost estimator."""

import json
import tempfile
import unittest
from pathlib import Path

from neuroseeker.estimator import DEFAULT_PRICING, estimate_cost, load_pricing


class TestEstimator(unittest.TestCase):
    def test_local_model_is_free(self):
        est = estimate_cost("black-box", 1, "local-ollama")
        self.assertEqual(est.cost_usd, 0.0)
        self.assertGreater(est.total_tokens, 0)

    def test_cost_scales_with_targets(self):
        one = estimate_cost("host", 1, "gpt-4o-mini")
        five = estimate_cost("host", 5, "gpt-4o-mini")
        self.assertGreater(five.cost_usd, one.cost_usd)
        self.assertGreater(five.total_tokens, one.total_tokens)

    def test_modes_have_different_token_budgets(self):
        host = estimate_cost("host", 1, "gpt-4o-mini")
        llm = estimate_cost("llm", 1, "gpt-4o-mini")
        self.assertGreater(llm.total_tokens, host.total_tokens)

    def test_unknown_model_rejected(self):
        with self.assertRaises(ValueError):
            estimate_cost("host", 1, "not-a-model")

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            estimate_cost("not-a-mode", 1, "gpt-4o-mini")

    def test_budget_within_and_over(self):
        est = estimate_cost("host", 1, "gpt-4o-mini", max_cost=100.0)
        self.assertTrue(est.within_budget)
        cheap = estimate_cost("host", 1, "gpt-4o", max_cost=0.0001)
        self.assertFalse(cheap.within_budget)

    def test_as_dict_round_trips(self):
        est = estimate_cost("cloud", 2, "claude-haiku")
        d = est.as_dict()
        self.assertEqual(d["mode"], "cloud")
        self.assertEqual(d["targets"], 2)
        self.assertIn("cost_usd", d)

    def test_summary_contains_cost(self):
        est = estimate_cost("host", 1, "gpt-4o-mini")
        self.assertIn("Estimated cost", est.summary())
        self.assertIn("gpt-4o-mini", est.summary())

    def test_pricing_file_is_editable(self):
        pricing = load_pricing()
        self.assertIn("gpt-4o-mini", pricing["models"])
        custom = json.loads(json.dumps(DEFAULT_PRICING))
        custom["models"]["gpt-4o-mini"]["input_per_1m"] = 999.0
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(custom, f)
            path = f.name
        try:
            est = estimate_cost("host", 1, "gpt-4o-mini",
                                pricing=load_pricing(path))
            self.assertGreater(est.cost_usd, 1.0)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_missing_pricing_file_falls_back_to_defaults(self):
        pricing = load_pricing("/tmp/no-such-pricing-neuroseeker.json")
        self.assertEqual(pricing["models"]["local-ollama"]["input_per_1m"], 0.0)


if __name__ == "__main__":
    unittest.main()
