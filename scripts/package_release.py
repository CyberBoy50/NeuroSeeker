#!/usr/bin/env python3
"""Package a NeuroSeeker release safely (upgrade angle 1).

Builds a .tar.gz archive of the repo (excluding VCS, caches and output
dirs), writes a SHA256SUMS file next to it, and verifies the archive
against the checksums before finishing.

Refuses to package while `docs-check` reports drift (rule NS-018).

Usage:
    python3 scripts/package_release.py --version 1.0.0 [--out-dir dist]

Verify afterwards:
    python3 -m neuroseeker verify --release dist/neuroseeker-1.0.0.tar.gz \
        --checksums dist/SHA256SUMS
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tarfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

EXCLUDE_DIRS = {".git", "__pycache__", ".venv", "venv", "dist",
                "neuroseeker-out", ".pytest_cache"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".log"}


def _files_to_package() -> list[Path]:
    files: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(REPO_ROOT).parts):
            continue
        if path.suffix in EXCLUDE_SUFFIXES:
            continue
        files.append(path)
    return files


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package a NeuroSeeker release.")
    parser.add_argument("--version", required=True, help="release version, e.g. 1.0.0")
    parser.add_argument("--out-dir", default="dist", help="output directory (default: dist)")
    args = parser.parse_args(argv)

    # NS-018: docs must match the CLI before a release is packaged.
    print("Running docs-check ...")
    check = subprocess.run(
        [sys.executable, "-m", "neuroseeker", "docs-check",
         "--readme", str(REPO_ROOT / "README.md")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    print(check.stdout, end="")
    if check.returncode != 0:
        print("REFUSED: docs-check reports drift — fix the README before "
              "packaging a release (rule NS-018).", file=sys.stderr)
        return 1

    out_dir = REPO_ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"neuroseeker-{args.version}.tar.gz"
    files = _files_to_package()
    with tarfile.open(archive, "w:gz") as tar:
        for path in files:
            tar.add(path, arcname=str(path.relative_to(REPO_ROOT)))
    digest = _sha256(archive)
    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")

    # Verify the archive against the checksum file before finishing.
    from neuroseeker.cli import _verify_release
    ok, messages = _verify_release(str(archive), str(sums_path))
    for m in messages:
        print(m)
    if not ok:
        return 1
    print(f"Packaged {len(files)} files into {archive}")
    print(f"SHA256: {digest}")
    print(f"Checksums: {sums_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
