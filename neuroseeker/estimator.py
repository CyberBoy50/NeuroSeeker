"""Pre-run cost estimator (upgrade angle 2).

Estimates LLM token / API cost before a run from the chosen mode, target
size and model. Prices live in pricing.json next to this module so the
user can edit them; the estimator never makes a network call.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

PRICING_PATH = Path(__file__).with_name("pricing.json")

DEFAULT_PRICING = {
    "models": {
        "local-ollama": {"input_per_1m": 0.0, "output_per_1m": 0.0,
                         "note": "Local model — no API cost."},
        "gpt-4o-mini": {"input_per_1m": 0.15, "output_per_1m": 0.60,
                        "note": "Example public list price (USD per 1M tokens)."},
        "gpt-4o": {"input_per_1m": 2.50, "output_per_1m": 10.00,
                   "note": "Example public list price (USD per 1M tokens)."},
        "claude-haiku": {"input_per_1m": 0.80, "output_per_1m": 4.00,
                         "note": "Example public list price (USD per 1M tokens)."},
        "claude-sonnet": {"input_per_1m": 3.00, "output_per_1m": 15.00,
                          "note": "Example public list price (USD per 1M tokens)."},
    },
    # Rough token budget per target, per mode (input + output tokens).
    "tokens_per_target": {
        "black-box": {"input": 12000, "output": 4000},
        "white-box": {"input": 20000, "output": 6000},
        "grey-box": {"input": 15000, "output": 5000},
        "host": {"input": 8000, "output": 3000},
        "cloud": {"input": 14000, "output": 4500},
        "llm": {"input": 18000, "output": 8000},
        "mobile": {"input": 10000, "output": 3500},
        "container": {"input": 9000, "output": 3000},
    },
    "overhead_tokens": {"input": 2000, "output": 1000},
}


def load_pricing(path: str | Path | None = None) -> dict:
    """Load the editable price table (falls back to built-in defaults)."""
    p = Path(path) if path else PRICING_PATH
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "models" in data:
                return data
        except (json.JSONDecodeError, OSError):
            pass
    return json.loads(json.dumps(DEFAULT_PRICING))


@dataclass
class Estimate:
    model: str
    mode: str
    targets: int
    input_tokens: int
    output_tokens: int
    total_tokens: int
    cost_usd: float
    within_budget: bool
    max_cost: float | None = None

    def as_dict(self) -> dict:
        return {
            "model": self.model,
            "mode": self.mode,
            "targets": self.targets,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": round(self.cost_usd, 4),
            "max_cost_usd": self.max_cost,
            "within_budget": self.within_budget,
        }

    def summary(self) -> str:
        lines = [
            f"Mode:            {self.mode}",
            f"Model:           {self.model}",
            f"Targets:         {self.targets}",
            f"Input tokens:    {self.input_tokens:,}",
            f"Output tokens:   {self.output_tokens:,}",
            f"Total tokens:    {self.total_tokens:,}",
            f"Estimated cost:  ${self.cost_usd:.4f} USD",
        ]
        if self.max_cost is not None:
            lines.append(
                f"Budget:          ${self.max_cost:.2f} USD — "
                + ("within budget" if self.within_budget else "OVER BUDGET")
            )
        return "\n".join(lines)


def estimate_cost(mode: str, num_targets: int, model: str,
                  max_cost: float | None = None,
                  pricing: dict | None = None) -> Estimate:
    """Estimate the cost of a run before it starts (rule NS-017)."""
    table = pricing or load_pricing()
    models = table.get("models", {})
    if model not in models:
        known = ", ".join(sorted(models))
        raise ValueError(f"unknown model {model!r}; known models: {known}")
    per_target = table.get("tokens_per_target", {}).get(mode)
    if per_target is None:
        raise ValueError(f"unknown mode {mode!r}")
    overhead = table.get("overhead_tokens", {"input": 0, "output": 0})
    n = max(1, int(num_targets))
    input_tokens = per_target["input"] * n + overhead["input"]
    output_tokens = per_target["output"] * n + overhead["output"]
    price = models[model]
    cost = (input_tokens * price["input_per_1m"] / 1_000_000
            + output_tokens * price["output_per_1m"] / 1_000_000)
    within = True if max_cost is None else cost <= max_cost
    return Estimate(model=model, mode=mode, targets=n,
                    input_tokens=input_tokens, output_tokens=output_tokens,
                    total_tokens=input_tokens + output_tokens,
                    cost_usd=cost, within_budget=within, max_cost=max_cost)
