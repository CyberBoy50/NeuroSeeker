"""Reporting: JSON + Markdown output (rule NS-020)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .recon import Finding
from .rules import RULES


def build_report(scope_targets: list[str], mode: str, findings: list[Finding],
                 checks_run: list[str] | None = None,
                 checks_skipped: list[str] | None = None,
                 estimate: dict | None = None) -> dict:
    """Build the report dict (NS-020: complete and honest)."""
    confirmed = [f for f in findings if f.status == "CONFIRMED"]
    unverified = [f for f in findings if f.status == "UNVERIFIED"]
    discarded = [f for f in findings if f.status == "DISCARDED"]
    return {
        "tool": "NeuroSeeker",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": scope_targets,
        "mode": mode,
        "rules_applied": [r.id for r in RULES],
        "summary": {
            "total": len(findings),
            "confirmed": len(confirmed),
            "unverified": len(unverified),
            "discarded": len(discarded),
        },
        "checks_run": checks_run or [],
        "checks_skipped": checks_skipped or [],
        "estimate": estimate,
        "findings": [f.as_dict() for f in findings],
        "disclaimer": "AUTHORISED USE ONLY — only test systems you own or "
                      "have written permission to test. Unverified findings "
                      "are not confirmed vulnerabilities.",
    }


def report_to_markdown(report: dict) -> str:
    """Render a report dict as Markdown."""
    lines = [
        "# NeuroSeeker Report",
        "",
        f"- **Tool:** NeuroSeeker {report['version']}",
        f"- **Generated:** {report['generated_at']}",
        f"- **Mode:** {report['mode']}",
        f"- **Scope:** {', '.join(report['scope']) or '(none)'}",
        "",
        "## Summary",
        "",
        f"- Total findings: {report['summary']['total']}",
        f"- Confirmed: {report['summary']['confirmed']}",
        f"- Unverified: {report['summary']['unverified']}",
        f"- Discarded: {report['summary']['discarded']}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("_No findings._")
    for f in report["findings"]:
        lines += [
            f"### {f['id']} — {f['title']}",
            "",
            f"- **Status:** {f['status']}",
            f"- **Severity:** {f['severity']}",
            f"- **Check:** {f['check']}",
            f"- **Target:** {f['target']}",
            f"- **Evidence:** {f['evidence']}",
        ]
        if f.get("vote_note"):
            lines.append(f"- **Votes:** {f['vote_note']}")
        lines.append("")
    lines += [
        "## Rules applied",
        "",
        ", ".join(report["rules_applied"]),
        "",
        "> AUTHORISED USE ONLY — only test systems you own or have written "
        "permission to test.",
        "",
    ]
    return "\n".join(lines)


def write_report(report: dict, out_dir: str | Path, stem: str = "neuroseeker-report") -> dict[str, Path]:
    """Write JSON + Markdown reports; return the paths written."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / f"{stem}.json"
    md_path = out / f"{stem}.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(report_to_markdown(report), encoding="utf-8")
    return {"json": json_path, "markdown": md_path}
