"""Scope gate (NS-001..NS-008).

Refuses any run without a declared scope (target + written authorization
flag). Hard refusals for DoS, credential stuffing, phishing and mass
scanning have no bypass flag.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from .rules import FORBIDDEN_INTENTS, check_forbidden_intent

_HOST_RE = re.compile(
    r"^(?:[a-zA-Z0-9-]+\.)*[a-zA-Z0-9-]+(?:\.[a-zA-Z]{2,})?$"
)
_URL_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)


class ScopeError(Exception):
    """Raised when a run is refused by the scope gate."""


@dataclass
class Scope:
    """A declared, authorised scope for one run."""

    targets: list[str] = field(default_factory=list)
    authorized: bool = False
    scope_file: str | None = None

    def contains(self, target: str) -> bool:
        """True if target is in scope (exact match, or inside an in-scope CIDR)."""
        target = target.strip().lower()
        for entry in self.targets:
            entry = entry.strip().lower()
            if target == entry:
                return True
            try:
                network = ipaddress.ip_network(entry, strict=False)
                addr = ipaddress.ip_address(target)
                if addr in network:
                    return True
            except ValueError:
                continue
        return False


def parse_scope_file(path: str | Path) -> list[str]:
    """Parse a scope file: one target per line, '#' comments ignored (NS-002)."""
    p = Path(path)
    if not p.is_file():
        raise ScopeError(f"scope file not found: {path}")
    targets: list[str] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        targets.append(line)
    if not targets:
        raise ScopeError(f"scope file is empty: {path}")
    return targets


def _is_loopback(target: str) -> bool:
    t = target.strip().lower()
    if t in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(t).is_loopback
    except ValueError:
        return False


def _valid_target(target: str) -> bool:
    t = target.strip()
    if not t:
        return False
    if _URL_RE.match(t):
        return True
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        pass
    try:
        ipaddress.ip_address(t)
        return True
    except ValueError:
        pass
    return bool(_HOST_RE.match(t))


def build_scope(target: str | None, scope_file: str | None,
                authorized: bool, intent: str | None = None) -> Scope:
    """Enforce the scope gate and return a Scope, or raise ScopeError.

    NS-001: a target AND the authorization flag are both required, unless
    the target is a safe lab default (localhost / loopback, NS-008).
    NS-004..NS-007: forbidden intents are refused unconditionally.
    """
    if intent:
        forbidden = check_forbidden_intent(intent)
        if forbidden:
            raise ScopeError(
                f"REFUSED: {forbidden} is not permitted by NeuroSeeker "
                "(rules NS-004..NS-007). There is no bypass flag."
            )

    targets: list[str] = []
    if scope_file:
        targets = parse_scope_file(scope_file)
    if target:
        if not _valid_target(target):
            raise ScopeError(f"invalid target: {target!r}")
        if target not in targets:
            targets.append(target)

    if not targets:
        raise ScopeError(
            "no scope declared: pass --target and --scope <targets-file> "
            "with --authorized (rule NS-001)."
        )

    # Safe lab defaults: loopback-only targets need no authorization flag.
    if all(_is_loopback(t) for t in targets):
        return Scope(targets=targets, authorized=True, scope_file=scope_file)

    if not authorized:
        raise ScopeError(
            "written authorization required: pass --authorized to confirm "
            "you own the target(s) or have written permission to test them "
            "(rule NS-001). AUTHORISED USE ONLY."
        )
    if not scope_file:
        raise ScopeError(
            "a scope file is required for non-localhost targets: pass "
            "--scope <targets-file> listing every in-scope target "
            "(rule NS-002)."
        )
    return Scope(targets=targets, authorized=True, scope_file=scope_file)


def check_target_in_scope(scope: Scope, target: str) -> None:
    """NS-003: refuse to probe anything outside the declared scope."""
    if not scope.contains(target):
        raise ScopeError(
            f"target {target!r} is outside the declared scope; refusing "
            "to probe it (rule NS-003)."
        )
