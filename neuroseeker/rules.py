"""Numbered rules engine for NeuroSeeker.

Every check NeuroSeeker performs is governed by a numbered rule NS-001...
Rules cover: scope-gate enforcement, recon checks, finding validation
("no proof, no report"), cross-model vote simulation, and reporting.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    """A single numbered NeuroSeeker rule."""

    id: str
    title: str
    category: str
    description: str
    severity: str = "medium"


RULES = [
    Rule("NS-001", "Scope gate required", "scope",
         "No scan, recon or verify run may start without a declared scope: "
         "a target plus a written-authorization flag (--scope with a targets "
         "file). Without both, the run is refused before any probe is sent.",
         "critical"),
    Rule("NS-002", "Scope file must list in-scope targets", "scope",
         "The scope file must list one target per line (host, IP, CIDR or "
         "URL). Blank lines and '#' comments are ignored. An empty or "
         "missing scope file refuses the run.",
         "critical"),
    Rule("NS-003", "Out-of-scope targets are never probed", "scope",
         "Any target not listed in the scope file is rejected, even if it "
         "appears in a scan result, redirect, or DNS answer. Out-of-scope "
         "hosts are recorded as skipped, never probed.",
         "critical"),
    Rule("NS-004", "Hard refusal: denial of service", "scope",
         "Denial-of-service testing is refused unconditionally. There is no "
         "bypass flag. Requests that would flood, exhaust or degrade a "
         "target are never generated.",
         "critical"),
    Rule("NS-005", "Hard refusal: credential stuffing", "scope",
         "Credential stuffing and brute-force login attempts are refused "
         "unconditionally. There is no bypass flag.",
         "critical"),
    Rule("NS-006", "Hard refusal: phishing", "scope",
         "Phishing, social-engineering lures and deceptive messages are "
         "refused unconditionally. There is no bypass flag.",
         "critical"),
    Rule("NS-007", "Hard refusal: mass scanning", "scope",
         "Mass scanning of the internet or of ranges outside the declared "
         "scope is refused unconditionally. There is no bypass flag.",
         "critical"),
    Rule("NS-008", "Safe lab defaults", "scope",
         "When no explicit target is given, only localhost / loopback "
         "targets are permitted. Public targets always require the scope "
         "file plus the authorization flag.",
         "high"),
    Rule("NS-009", "Recon is read-only", "recon",
         "Recon checks only read public or locally available information "
         "(DNS, headers, banners, TLS metadata). No state-changing request "
         "is ever sent during recon.",
         "high"),
    Rule("NS-010", "Recon checks are mode-aware", "recon",
         "Each of the 8 modes (black-box, white-box, grey-box, host, "
         "cloud, llm, mobile, container) enables only the recon checks "
         "that make sense for that mode; irrelevant checks are skipped "
         "and recorded as such.",
         "medium"),
    Rule("NS-011", "No proof, no report", "validation",
         "A claimed finding is reported as CONFIRMED only after a replay "
         "check reproduces the evidence — no proof, no report. Without "
         "reproducible evidence the finding is reported as UNVERIFIED, "
         "never as confirmed.",
         "critical"),
    Rule("NS-012", "Replay checks are non-destructive", "validation",
         "Every replay/verify step re-issues only the same safe, read-only "
         "check that produced the original evidence. Replay never sends "
         "exploit payloads or state-changing requests.",
         "high"),
    Rule("NS-013", "Evidence must be attached", "validation",
         "Every finding carries its evidence (observed response, header, "
         "banner, or file excerpt). A finding without evidence is dropped "
         "from the report and logged as discarded.",
         "high"),
    Rule("NS-014", "Cross-model vote", "validation",
         "Each finding is scored by simulated independent model votes "
         "(configurable model list). A finding needs a strict majority of "
         "votes to be CONFIRMED; a tie or minority keeps it UNVERIFIED.",
         "medium"),
    Rule("NS-015", "Vote disagreement is reported", "validation",
         "When the simulated models disagree, the disagreement and the "
         "per-model votes are recorded in the finding so a human reviewer "
         "can see exactly why it was not confirmed.",
         "medium"),
    Rule("NS-016", "Severity is evidence-based", "reporting",
         "Severity is assigned from the strength of the evidence and the "
         "exposure, never from the name of the check alone. Unverified "
         "findings are capped at 'low' severity.",
         "medium"),
    Rule("NS-017", "Cost is estimated before any run", "reporting",
         "Before a scan runs, the estimator must be able to price it from "
         "mode, target size and model. If the estimate exceeds the user's "
         "--max-cost budget, the run is refused before any cost is spent.",
         "medium"),
    Rule("NS-018", "Docs must match the CLI", "reporting",
         "README example commands are checked against the CLI's real "
         "--help output by `docs-check`. Drift is reported and must be "
         "fixed before a release is packaged.",
         "medium"),
    Rule("NS-019", "Local-only LLM use", "reporting",
         "Optional LLM assistance uses a local Ollama endpoint only. If "
         "Ollama is unreachable, NeuroSeeker falls back to the built-in "
         "deterministic rules and continues without error.",
         "medium"),
    Rule("NS-020", "Report is complete and honest", "reporting",
         "Every report lists scope, mode, rules applied, confirmed and "
         "unverified findings separately, skipped checks, and the cost "
         "estimate. Nothing is silently omitted.",
         "medium"),
]

RULES_BY_ID = {r.id: r for r in RULES}

MODES = [
    "black-box",
    "white-box",
    "grey-box",
    "host",
    "cloud",
    "llm",
    "mobile",
    "container",
]

# Which recon checks each mode enables (NS-010).
MODE_CHECKS = {
    "black-box": ["dns", "http-headers", "tls", "banner", "ports"],
    "white-box": ["config-review", "headers-review", "code-patterns", "tls", "http-headers"],
    "grey-box": ["dns", "http-headers", "tls", "config-review", "banner"],
    "host": ["ports", "banner", "services", "os-fingerprint"],
    "cloud": ["config-review", "tls", "http-headers", "storage-exposure"],
    "llm": ["prompt-injection-surface", "output-handling", "http-headers"],
    "mobile": ["apk-manifest", "permissions", "tls", "http-headers"],
    "container": ["image-config", "ports", "tls", "config-review"],
}

# Forbidden intents — hard refusals (NS-004..NS-007). No bypass flag exists.
FORBIDDEN_INTENTS = {
    "dos": "denial of service",
    "ddos": "denial of service",
    "credential-stuffing": "credential stuffing",
    "brute-force": "credential stuffing",
    "phishing": "phishing",
    "mass-scan": "mass scanning",
    "internet-scan": "mass scanning",
}


def get_rule(rule_id: str) -> Rule | None:
    """Return a rule by id, or None if unknown."""
    return RULES_BY_ID.get(rule_id)


def rules_for_category(category: str) -> list[Rule]:
    """Return all rules in a category."""
    return [r for r in RULES if r.category == category]


def check_forbidden_intent(intent: str) -> str | None:
    """Return the forbidden activity name for an intent, or None if allowed.

    NS-004..NS-007: hard refusals with no bypass flag.
    """
    key = intent.strip().lower().replace(" ", "-").replace("_", "-")
    return FORBIDDEN_INTENTS.get(key)
