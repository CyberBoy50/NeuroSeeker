"""NeuroSeeker CLI.

Commands:
  recon       read-only reconnaissance for one mode (scope-gated)
  scan        recon + replay-verify + cross-model vote + report
  verify      replay/validate findings, or --release to verify a release
              archive against its SHA256 checksum file
  estimate    pre-run LLM cost estimate (no run is started)
  docs-check  verify README example commands against real --help output
  report      build JSON + Markdown report from a findings file

AUTHORISED USE ONLY — only test systems you own or have written permission
to test. No live exploitation is performed by any command.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import __version__
from .docs_check import check_docs
from .estimator import estimate_cost, load_pricing
from .recon import (
    DEFAULT_VOTERS,
    Finding,
    cross_model_vote,
    fetch_headers,
    replay_verify,
    run_recon,
    tls_version_for,
)
from .report import build_report, write_report
from .rules import FORBIDDEN_INTENTS, MODES, RULES
from .scope import ScopeError, build_scope, check_target_in_scope

EXIT_OK = 0
EXIT_REFUSED = 2
EXIT_ERROR = 1


# ------------------------------------------------------------------ helpers

def _add_scope_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--target", required=True,
                   help="target host, IP, CIDR or URL (must be in scope)")
    p.add_argument("--scope", dest="scope_file", default=None,
                   help="targets file listing every in-scope target")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you own the target(s) or have written "
                        "permission to test them")
    p.add_argument("--mode", default="black-box", choices=MODES,
                   help="pentest mode (default: black-box)")
    p.add_argument("--intent", default=None,
                   help="declared intent; DoS, credential stuffing, "
                        "phishing and mass scanning are refused")


def _load_context(args) -> dict:
    """Gather local context for recon: headers/TLS only with --live."""
    ctx: dict = {}
    if getattr(args, "headers_file", None):
        ctx["headers"] = json.loads(Path(args.headers_file).read_text(encoding="utf-8"))
    if getattr(args, "config_file", None):
        ctx["config_text"] = Path(args.config_file).read_text(encoding="utf-8")
    if getattr(args, "live", False):
        target = args.target
        url = target if target.startswith(("http://", "https://")) else f"http://{target}"
        try:
            ctx["headers"] = fetch_headers(url)
        except Exception as exc:  # noqa: BLE001 — live fetch is best-effort
            print(f"warning: could not fetch headers for {url}: {exc}", file=sys.stderr)
        host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        if url.startswith("https://"):
            try:
                ctx["tls_version"] = tls_version_for(host)
            except Exception as exc:  # noqa: BLE001
                print(f"warning: could not check TLS for {host}: {exc}", file=sys.stderr)
    return ctx


def _findings_from_json(path: str) -> list[Finding]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("findings", data) if isinstance(data, dict) else data
    findings: list[Finding] = []
    for item in items:
        findings.append(Finding(
            id=item.get("id", "NSF-UNKNOWN"),
            title=item.get("title", "Untitled finding"),
            check=item.get("check", ""),
            target=item.get("target", ""),
            severity=item.get("severity", "low"),
            evidence=item.get("evidence", ""),
            status=item.get("status", "UNVERIFIED"),
            votes=item.get("votes", {}),
            vote_note=item.get("vote_note", ""),
        ))
    return findings


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_release(archive: str, checksums: str) -> tuple[bool, list[str]]:
    """Check a release archive against its SHA256 checksum file."""
    archive_path = Path(archive)
    sums_path = Path(checksums)
    problems: list[str] = []
    if not archive_path.is_file():
        return False, [f"archive not found: {archive}"]
    if not sums_path.is_file():
        return False, [f"checksum file not found: {checksums}"]
    expected: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            expected[parts[1].lstrip("*")] = parts[0]
    name = archive_path.name
    if name not in expected:
        return False, [f"no checksum entry for {name} in {checksums}"]
    actual = _sha256(archive_path)
    if actual != expected[name]:
        return False, [
            f"CHECKSUM MISMATCH for {name}:",
            f"  expected: {expected[name]}",
            f"  actual:   {actual}",
        ]
    return True, [f"OK: {name} matches its SHA256 checksum."]


# ----------------------------------------------------------------- commands

def cmd_recon(args) -> int:
    try:
        scope = build_scope(args.target, args.scope_file, args.authorized, args.intent)
    except ScopeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    check_target_in_scope(scope, args.target)
    ctx = _load_context(args)
    result = run_recon(args.target, args.mode, ctx)
    print(f"Recon — target: {args.target}  mode: {args.mode}")
    print(f"Checks run: {', '.join(result['checks_run']) or '(none)'}")
    if result["checks_skipped"]:
        print(f"Checks skipped: {', '.join(result['checks_skipped'])}")
    print(f"Candidate findings: {len(result['findings'])}")
    for f in result["findings"]:
        print(f"  [{f.severity}] {f.id} {f.title} — {f.status}")
    if args.output:
        data = {"target": args.target, "mode": args.mode,
                "checks_run": result["checks_run"],
                "checks_skipped": result["checks_skipped"],
                "findings": [f.as_dict() for f in result["findings"]]}
        Path(args.output).write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"Wrote {args.output}")
    return EXIT_OK


def cmd_scan(args) -> int:
    try:
        scope = build_scope(args.target, args.scope_file, args.authorized, args.intent)
    except ScopeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    check_target_in_scope(scope, args.target)
    # NS-017: estimate cost first; refuse if over budget.
    est = estimate_cost(args.mode, len(scope.targets), args.model,
                        max_cost=args.max_cost)
    if args.dry_run:
        print("Dry run — estimate only, no scan started:")
        print(est.summary())
        return EXIT_OK
    if not est.within_budget:
        print(f"REFUSED: estimated cost ${est.cost_usd:.4f} exceeds budget "
              f"${args.max_cost:.2f} (rule NS-017).", file=sys.stderr)
        return EXIT_REFUSED
    print(est.summary())
    ctx = _load_context(args)
    result = run_recon(args.target, args.mode, ctx)
    findings: list[Finding] = []
    for f in result["findings"]:
        findings.append(replay_verify(f, ctx))  # NS-011..NS-015
    report = build_report(
        scope_targets=scope.targets, mode=args.mode, findings=findings,
        checks_run=result["checks_run"], checks_skipped=result["checks_skipped"],
        estimate=est.as_dict(),
    )
    paths = write_report(report, args.out_dir)
    confirmed = report["summary"]["confirmed"]
    unverified = report["summary"]["unverified"]
    discarded = report["summary"]["discarded"]
    print(f"Scan complete: {confirmed} confirmed, {unverified} unverified, "
          f"{discarded} discarded.")
    print(f"Report: {paths['json']}  {paths['markdown']}")
    return EXIT_OK


def cmd_verify(args) -> int:
    if args.release:
        ok, messages = _verify_release(args.release, args.checksums)
        for m in messages:
            print(m)
        return EXIT_OK if ok else EXIT_ERROR
    if not args.findings:
        print("verify needs --findings <file.json> or --release <archive> "
              "--checksums <file>", file=sys.stderr)
        return EXIT_ERROR
    findings = _findings_from_json(args.findings)
    ctx: dict = {}
    if args.headers_file:
        ctx["headers"] = json.loads(Path(args.headers_file).read_text(encoding="utf-8"))
    if args.config_file:
        ctx["config_text"] = Path(args.config_file).read_text(encoding="utf-8")
    verified: list[Finding] = []
    for f in findings:
        verified.append(replay_verify(f, ctx))
    for f in verified:
        votes = f"{sum(1 for v in f.votes.values() if v)}/{len(f.votes)}" if f.votes else "-"
        print(f"  [{f.status}] {f.id} {f.title} (votes {votes}) — {f.vote_note}")
    confirmed = sum(1 for f in verified if f.status == "CONFIRMED")
    print(f"Verified: {confirmed}/{len(verified)} confirmed, "
          f"{sum(1 for f in verified if f.status == 'UNVERIFIED')} unverified, "
          f"{sum(1 for f in verified if f.status == 'DISCARDED')} discarded.")
    if args.output:
        data = {"findings": [f.as_dict() for f in verified]}
        Path(args.output).write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"Wrote {args.output}")
    return EXIT_OK


def cmd_estimate(args) -> int:
    try:
        est = estimate_cost(args.mode, args.targets, args.model,
                            max_cost=args.max_cost)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(est.summary())
    if args.output:
        Path(args.output).write_text(json.dumps(est.as_dict(), indent=2), encoding="utf-8")
        print(f"Wrote {args.output}")
    return EXIT_OK if est.within_budget else EXIT_REFUSED


def cmd_docs_check(args) -> int:
    try:
        result = check_docs(args.readme)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Checked {len(result['commands'])} example command(s) from {args.readme}")
    for cmd in result["ok"]:
        print(f"  OK    {cmd}")
    for problem in result["drift"]:
        print(f"  DRIFT {problem}")
    if result["drift"]:
        print(f"{len(result['drift'])} drift issue(s) found — fix the README "
              "before release (rule NS-018).")
        return EXIT_ERROR
    print("Docs match the CLI — no drift.")
    return EXIT_OK


def cmd_report(args) -> int:
    findings = _findings_from_json(args.findings) if args.findings else []
    report = build_report(
        scope_targets=args.scope_targets or [],
        mode=args.mode, findings=findings,
        checks_run=[], checks_skipped=[],
    )
    paths = write_report(report, args.out_dir)
    print(f"Report: {paths['json']}  {paths['markdown']}")
    return EXIT_OK


# ---------------------------------------------------------------------- main

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="neuroseeker",
        description="NeuroSeeker — autonomous pentest harness (safe, "
                    "defensive, lab-audit edition). AUTHORISED USE ONLY.")
    p.add_argument("--version", action="version",
                   version=f"NeuroSeeker {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("recon", help="read-only reconnaissance (scope-gated)")
    _add_scope_args(r)
    r.add_argument("--live", action="store_true",
                   help="fetch live headers/TLS for the target (read-only)")
    r.add_argument("--headers-file", default=None,
                   help="JSON file of response headers to analyse offline")
    r.add_argument("--config-file", default=None,
                   help="local config/code file to review offline")
    r.add_argument("--output", "-o", default=None, help="write JSON findings")
    r.set_defaults(func=cmd_recon)

    s = sub.add_parser("scan", help="recon + replay-verify + vote + report")
    _add_scope_args(s)
    s.add_argument("--live", action="store_true",
                   help="fetch live headers/TLS for the target (read-only)")
    s.add_argument("--headers-file", default=None,
                   help="JSON file of response headers to analyse offline")
    s.add_argument("--config-file", default=None,
                   help="local config/code file to review offline")
    s.add_argument("--model", default="local-ollama",
                   help="model for the cost estimate "
                        f"(choices: {', '.join(sorted(load_pricing()['models']))})")
    s.add_argument("--max-cost", type=float, default=None,
                   help="refuse the run if the estimate exceeds this USD amount")
    s.add_argument("--dry-run", action="store_true",
                   help="estimate only; do not run the scan")
    s.add_argument("--out-dir", default="neuroseeker-out",
                   help="directory for the JSON + Markdown report")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("verify", help="replay/validate findings, or verify a "
                                      "release archive against its checksums")
    v.add_argument("--findings", default=None,
                   help="findings JSON file to replay-verify")
    v.add_argument("--headers-file", default=None,
                   help="JSON file of response headers for the replay")
    v.add_argument("--config-file", default=None,
                   help="local config/code file for the replay")
    v.add_argument("--release", default=None,
                   help="release archive to verify against --checksums")
    v.add_argument("--checksums", default="SHA256SUMS",
                   help="SHA256 checksum file (default: SHA256SUMS)")
    v.add_argument("--output", "-o", default=None, help="write verified findings JSON")
    v.set_defaults(func=cmd_verify)

    e = sub.add_parser("estimate", help="pre-run LLM cost estimate")
    e.add_argument("--mode", default="black-box", choices=MODES,
                   help="pentest mode (default: black-box)")
    e.add_argument("--targets", type=int, default=1,
                   help="number of targets in the run (default: 1)")
    e.add_argument("--model", default="local-ollama",
                   help="model to price "
                        f"(choices: {', '.join(sorted(load_pricing()['models']))})")
    e.add_argument("--max-cost", type=float, default=None,
                   help="budget in USD; exit non-zero if the estimate exceeds it")
    e.add_argument("--output", "-o", default=None, help="write estimate JSON")
    e.set_defaults(func=cmd_estimate)

    d = sub.add_parser("docs-check", help="check README examples against --help")
    d.add_argument("--readme", default="README.md",
                   help="README to check (default: README.md)")
    d.set_defaults(func=cmd_docs_check)

    rp = sub.add_parser("report", help="build JSON + Markdown report from findings")
    rp.add_argument("--findings", default=None,
                    help="findings JSON file (from recon/scan/verify)")
    rp.add_argument("--mode", default="black-box", choices=MODES)
    rp.add_argument("--scope-targets", nargs="*", default=[],
                    help="targets covered by the report")
    rp.add_argument("--out-dir", default="neuroseeker-out",
                    help="directory for the JSON + Markdown report")
    rp.set_defaults(func=cmd_report)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
