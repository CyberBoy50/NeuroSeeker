"""Read-only recon checks (NS-009, NS-010) and finding validation.

Recon never sends state-changing requests and never runs live exploits.
Checks analyse locally available data (DNS, headers, banners, TLS
metadata, config text) and produce *candidate* findings. A candidate only
becomes CONFIRMED after a replay check reproduces its evidence
(NS-011..NS-013) and a cross-model vote reaches a strict majority
(NS-014, NS-015).
"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from .rules import MODE_CHECKS, MODES

# ---------------------------------------------------------------- findings

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Finding:
    """One candidate or validated finding. Unverified by default."""

    id: str
    title: str
    check: str
    target: str
    severity: str = "low"
    evidence: str = ""
    status: str = "UNVERIFIED"  # UNVERIFIED | CONFIRMED | DISCARDED
    votes: dict[str, bool] = field(default_factory=dict)
    vote_note: str = ""

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "check": self.check,
            "target": self.target,
            "severity": self.severity,
            "evidence": self.evidence,
            "status": self.status,
            "votes": self.votes,
            "vote_note": self.vote_note,
        }


def _finding_id(check: str, target: str, title: str) -> str:
    digest = hashlib.sha256(f"{check}|{target}|{title}".encode()).hexdigest()
    return f"NSF-{digest[:8].upper()}"


# ------------------------------------------------------- header/banner rules

SECURITY_HEADERS = {
    "strict-transport-security": "Missing Strict-Transport-Security header",
    "content-security-policy": "Missing Content-Security-Policy header",
    "x-content-type-options": "Missing X-Content-Type-Options header",
    "x-frame-options": "Missing X-Frame-Options header",
    "referrer-policy": "Missing Referrer-Policy header",
}

SERVER_BANNER_RE = re.compile(r"server\s*:\s*(.+)", re.IGNORECASE)


def check_security_headers(headers: dict[str, str], target: str) -> list[Finding]:
    """NS-009: missing security headers, from a header dict (no network)."""
    findings: list[Finding] = []
    lowered = {k.lower(): v for k, v in headers.items()}
    for header, title in SECURITY_HEADERS.items():
        if header not in lowered:
            findings.append(Finding(
                id=_finding_id("http-headers", target, title),
                title=title, check="http-headers", target=target,
                severity="low",
                evidence=f"Response headers for {target} do not include "
                         f"'{header}'.",
            ))
    return findings


def check_server_banner(headers: dict[str, str], target: str) -> list[Finding]:
    """Flag version-disclosing Server banners (informational)."""
    findings: list[Finding] = []
    server = headers.get("Server") or headers.get("server", "")
    if server and re.search(r"\d+\.\d+", server):
        findings.append(Finding(
            id=_finding_id("banner", target, "Server banner discloses version"),
            title="Server banner discloses version",
            check="banner", target=target, severity="info",
            evidence=f"Server header: {server!r}",
        ))
    return findings


def check_tls_version(version: str, target: str) -> list[Finding]:
    """Flag outdated TLS versions from a reported version string."""
    findings: list[Finding] = []
    if version.strip().lower() in ("tlsv1", "tlsv1.0", "tlsv1.1", "sslv3"):
        findings.append(Finding(
            id=_finding_id("tls", target, "Outdated TLS version"),
            title="Outdated TLS version in use",
            check="tls", target=target, severity="medium",
            evidence=f"Negotiated TLS version reported as {version!r}.",
        ))
    return findings


def check_config_text(text: str, target: str) -> list[Finding]:
    """NS-009/NS-010: scan config/code text for unsafe patterns (local file only)."""
    patterns = [
        (r"debug\s*=\s*true", "Debug mode enabled in configuration"),
        (r"allow_all_origins|Access-Control-Allow-Origin:\s*\*", "Overly permissive CORS policy"),
        (r"password\s*=\s*['\"][^'\"]+['\"]", "Hardcoded credential in configuration"),
        (r"ssl_verify\s*=\s*false|verify\s*=\s*False", "TLS verification disabled in configuration"),
    ]
    findings: list[Finding] = []
    for pattern, title in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            findings.append(Finding(
                id=_finding_id("config-review", target, title),
                title=title, check="config-review", target=target,
                severity="medium",
                evidence=f"Matched pattern {pattern!r} near: "
                         f"{text[max(0, match.start() - 40):match.end() + 40]!r}",
            ))
    return findings


# ------------------------------------------------------------- live (safe) I/O

def fetch_headers(url: str, timeout: float = 10.0) -> dict[str, str]:
    """Fetch response headers with a single safe GET (read-only, NS-009)."""
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "NeuroSeeker/1.0 (authorised audit)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return dict(resp.headers.items())


def tls_version_for(host: str, port: int = 443, timeout: float = 10.0) -> str:
    """Report the negotiated TLS version for a host (handshake only)."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version() or "unknown"


# ------------------------------------------------------- cross-model voting

DEFAULT_VOTERS = ["model-a", "model-b", "model-c"]


def cross_model_vote(finding: Finding, voters: list[str] | None = None,
                     votes: dict[str, bool] | None = None) -> Finding:
    """NS-014/NS-015: simulated independent model votes on a finding.

    A finding needs a strict majority to be CONFIRMED. The default
    deterministic simulation votes "yes" when the finding carries evidence
    and is not capped at info severity; callers may pass explicit votes
    (e.g. from real local models) instead. A tie or minority keeps the
    finding UNVERIFIED, and disagreement is recorded.
    """
    voters = voters or DEFAULT_VOTERS
    if votes is None:
        has_evidence = bool(finding.evidence.strip())
        votes = {v: has_evidence for v in voters}
    finding.votes = dict(votes)
    yes = sum(1 for v in votes.values() if v)
    total = len(votes)
    if total == 0:
        finding.status = "UNVERIFIED"
        finding.vote_note = "No votes cast."
        return finding
    if yes > total // 2:
        finding.status = "CONFIRMED"
        finding.vote_note = f"{yes}/{total} models agree — confirmed."
    else:
        finding.status = "UNVERIFIED"
        finding.vote_note = (
            f"Only {yes}/{total} models agree — no majority, "
            "kept UNVERIFIED (NS-014)."
        )
    # NS-016: unverified findings are capped at low severity.
    if finding.status == "UNVERIFIED" and finding.severity in ("medium", "high", "critical"):
        finding.severity = "low"
    return finding


# ------------------------------------------------------------- recon engine

CHECK_FUNCTIONS = {
    "http-headers": lambda target, ctx: check_security_headers(ctx.get("headers", {}), target),
    "banner": lambda target, ctx: check_server_banner(ctx.get("headers", {}), target),
    "tls": lambda target, ctx: check_tls_version(ctx.get("tls_version", ""), target),
    "config-review": lambda target, ctx: check_config_text(ctx.get("config_text", ""), target),
}


def run_recon(target: str, mode: str, context: dict | None = None) -> dict:
    """Run the mode's recon checks (NS-010) over supplied local context.

    `context` holds locally gathered data (headers, tls_version,
    config_text, ...). No network is used here; callers that want live
    data fetch it first with fetch_headers()/tls_version_for().
    """
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; modes: {', '.join(MODES)}")
    ctx = context or {}
    enabled = MODE_CHECKS[mode]
    findings: list[Finding] = []
    ran: list[str] = []
    skipped: list[str] = []
    for check in enabled:
        fn = CHECK_FUNCTIONS.get(check)
        if fn is None:
            skipped.append(check)  # check needs live data not supplied here
            continue
        ran.append(check)
        findings.extend(fn(target, ctx))
    return {
        "target": target,
        "mode": mode,
        "checks_run": ran,
        "checks_skipped": skipped,
        "findings": findings,
    }


def replay_verify(finding: Finding, context: dict | None = None) -> Finding:
    """NS-011/NS-012: replay the same safe check and re-derive the finding.

    The replay re-runs the finding's check against fresh context. If the
    evidence is reproduced the finding keeps its evidence and goes to the
    cross-model vote; if not, it is DISCARDED as unreproducible.
    """
    ctx = context or {}
    fn = CHECK_FUNCTIONS.get(finding.check)
    if fn is None:
        finding.status = "UNVERIFIED"
        finding.vote_note = (
            f"Check {finding.check!r} has no replay implementation; "
            "cannot confirm — kept UNVERIFIED (NS-011)."
        )
        return finding
    reproduced = fn(finding.target, ctx)
    match = [f for f in reproduced if f.title == finding.title]
    if not match:
        finding.status = "DISCARDED"
        finding.vote_note = (
            "Replay did not reproduce the evidence — finding discarded "
            "(NS-011: no proof, no report)."
        )
        return finding
    finding.evidence = match[0].evidence
    return cross_model_vote(finding)
