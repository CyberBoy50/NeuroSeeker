# NeuroSeeker

**NeuroSeeker** is an autonomous pentest harness — a safe, defensive, lab-audit
edition written in Python 3.10+ using only the standard library.

> **AUTHORISED USE ONLY — only test systems you own or have written
> permission to test.**

## What it does

NeuroSeeker runs read-only reconnaissance across 8 pentest modes
(black-box, white-box, grey-box, host, cloud, LLM testing, mobile APK,
container), then **validates every claimed finding by replaying the same
safe check** before reporting it. A finding with no reproducible evidence
is reported as **UNVERIFIED**, never as confirmed — *no proof, no report*.
Findings are also scored by a simulated cross-model vote: only a strict
majority confirms a finding.

## Original project credited

This tool is an **original Python implementation inspired by the idea** of
[NeuroSploit](https://github.com/JoasASantos/NeuroSploit) by JoasASantos
(**MIT licence, 1,599 stars**, Rust) — an autonomous pentest harness with
8 modes and cross-model voting on findings. **No code was copied** from
NeuroSploit; the design, rules engine and all code here are original.

## Upgrades over the original

1. **Safe distribution** — no `curl | bash` installer. Ship a Docker image
   (`docker build` / `docker run`) plus a release-packaging script that
   produces SHA256 checksums and a `verify` command that checks a release
   archive against its checksum file.
2. **Pre-run cost estimator** — an `estimate` command (and `--dry-run`
   estimate mode on `scan`) that prices a run from mode, target size and
   model before anything runs. Prices live in
   `neuroseeker/pricing.json`, which you can edit.
3. **Synced docs** — a `docs-check` command that verifies the README's
   example commands against the CLI's actual `--help` output and reports
   drift.

## Installation

```bash
git clone https://github.com/CyberBoy50/NeuroSeeker.git
cd NeuroSeeker
python3 -m neuroseeker --help
```

No dependencies — Python 3.10+ standard library only. Or run it in Docker:

```bash
docker build -t neuroseeker .
docker run --rm neuroseeker estimate --mode host --targets 1 --model local-ollama
```

## Usage

Scope gate: every `recon` / `scan` run needs a declared scope — a target
plus a written-authorization flag. Localhost targets are safe lab
defaults and need no flag; public targets need `--scope <targets-file>`
(one target per line) **and** `--authorized`.

DoS, credential stuffing, phishing and mass scanning are **refused
unconditionally** — there is no bypass flag.

```bash
python3 -m neuroseeker recon --target localhost --mode black-box
python3 -m neuroseeker scan --target localhost --mode host --dry-run
python3 -m neuroseeker estimate --mode host --targets 2 --model gpt-4o-mini
python3 -m neuroseeker estimate --mode llm --targets 3 --model gpt-4o --max-cost 1.00
python3 -m neuroseeker scan --target localhost --mode black-box --out-dir neuroseeker-out
python3 -m neuroseeker verify --findings neuroseeker-out/neuroseeker-report.json
python3 -m neuroseeker report --findings neuroseeker-out/neuroseeker-report.json --mode black-box --scope-targets localhost --out-dir neuroseeker-out
python3 -m neuroseeker docs-check --readme README.md
python3 -m neuroseeker verify --release neuroseeker-1.0.0.tar.gz --checksums SHA256SUMS
```

Authorised (non-localhost) scan — scope file `scope.txt` lists the targets:

```bash
python3 -m neuroseeker scan --target example.com --scope scope.txt --authorized --mode black-box --model gpt-4o-mini --max-cost 5.00 --out-dir neuroseeker-out
```

Live header/TLS checks (read-only) for an authorised target:

```bash
python3 -m neuroseeker recon --target example.com --scope scope.txt --authorized --mode black-box --live
```

Offline analysis of captured headers / config text:

```bash
python3 -m neuroseeker recon --target localhost --mode white-box --config-file app.conf --output findings.json
```

## Commands

| Command | Purpose |
|---|---|
| `recon` | Read-only reconnaissance for one mode |
| `scan` | Recon + replay-verify + cross-model vote + JSON/Markdown report |
| `verify` | Replay/validate findings, or verify a release archive (`--release`) |
| `estimate` | Pre-run LLM cost estimate from mode, targets and model |
| `docs-check` | Check README examples against real `--help` output |
| `report` | Build JSON + Markdown report from a findings file |

## Rules engine

20 numbered rules (`NS-001` … `NS-020`) govern every run: scope-gate
enforcement, read-only recon, finding validation ("no proof, no report"),
cross-model voting, evidence-based severity, cost estimation before a run,
and docs/CLI sync. See `neuroseeker/rules.py`.

## Pricing

Edit `neuroseeker/pricing.json` to match your provider's current prices
(USD per 1M tokens). `local-ollama` is free — it runs on your own machine.

## Releases

```bash
python3 scripts/package_release.py --version 1.0.0
python3 -m neuroseeker verify --release dist/neuroseeker-1.0.0.tar.gz --checksums dist/SHA256SUMS
```

The packaging script refuses to build a release while `docs-check`
reports drift, and it writes `SHA256SUMS` next to the archive.

## Tests

```bash
python3 -m unittest discover -s tests
```

98 tests, standard library `unittest` only, no network required.

## Security

NeuroSeeker is a **defensive / lab-audit tool only**. It performs no live
exploitation, sends no payloads, and never changes target state. Findings
carry evidence; unverified claims are reported as UNVERIFIED, never as
confirmed. Optional LLM use is local-only (Ollama) with graceful fallback
to the built-in deterministic rules.

## Licence

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 CyberBoy50.
