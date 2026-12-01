"""docs-check (upgrade angle 3, rule NS-018).

Verifies the README's example commands against the CLI's actual --help
output and reports drift. Run it before packaging a release.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

FENCE_RE = re.compile(r"```(?:bash|sh|console)?\n(.*?)```", re.DOTALL)


def extract_example_commands(readme_text: str) -> list[str]:
    """Pull shell commands out of fenced code blocks in the README."""
    commands: list[str] = []
    for block in FENCE_RE.findall(readme_text):
        for line in block.splitlines():
            line = line.strip()
            if line.startswith("$ "):
                line = line[2:].strip()
            if line.startswith("neuroseeker") or line.startswith("python3 -m neuroseeker"):
                commands.append(line)
    return commands


def _cli_help(argv: list[str]) -> str:
    """Run the CLI's --help for a subcommand (or the top level)."""
    cmd = [sys.executable, "-m", "neuroseeker", *argv, "--help"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout + proc.stderr


def _normalise(command: str) -> list[str]:
    return command.replace("python3 -m neuroseeker", "neuroseeker").split()


def check_docs(readme_path: str | Path, cli_help: dict[str, str] | None = None) -> dict:
    """Check README commands against real --help output.

    Returns {"commands": [...], "ok": [...], "drift": [...]} where drift
    entries describe each mismatch.
    """
    readme = Path(readme_path)
    if not readme.is_file():
        raise FileNotFoundError(f"README not found: {readme_path}")
    commands = extract_example_commands(readme.read_text(encoding="utf-8"))
    help_texts: dict[str, str] = cli_help if cli_help is not None else {}
    if cli_help is None:
        help_texts[""] = _cli_help([])
        for sub in ("recon", "scan", "verify", "estimate", "docs-check", "report"):
            help_texts[sub] = _cli_help([sub])
    ok: list[str] = []
    drift: list[str] = []
    for command in commands:
        parts = _normalise(command)
        if len(parts) < 2:
            drift.append(f"{command!r}: not a neuroseeker subcommand invocation")
            continue
        sub = parts[1]
        if sub in ("--help", "-h", "--version"):
            ok.append(command)
            continue
        help_text = help_texts.get(sub)
        if help_text is None:
            drift.append(f"{command!r}: unknown subcommand {sub!r}")
            continue
        bad_flags: list[str] = []
        for token in parts[2:]:
            if token.startswith("--"):
                flag = token.split("=")[0]
                if flag not in help_text:
                    bad_flags.append(flag)
            elif token.startswith("-") and len(token) == 2 and token != "-":
                if token not in help_text:
                    bad_flags.append(token)
        if bad_flags:
            drift.append(
                f"{command!r}: flag(s) not in `{sub} --help`: "
                + ", ".join(bad_flags)
            )
        else:
            ok.append(command)
    return {"commands": commands, "ok": ok, "drift": drift}
