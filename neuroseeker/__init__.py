"""NeuroSeeker — autonomous pentest harness (safe, defensive, lab-audit edition).

NeuroSeeker is an ORIGINAL Python implementation inspired by the *idea* of
JoasASantos/NeuroSploit (MIT, 1,599 stars, Rust) — an autonomous pentest
harness with multiple modes and cross-model voting on findings. No code was
copied from that project; the design, rules engine and code here are original.

AUTHORISED USE ONLY — only test systems you own or have written permission
to test. NeuroSeeker performs no live exploitation: it runs read-only
reconnaissance checks, validates claimed findings by replaying safe checks,
and reports unverified claims as UNVERIFIED, never as confirmed.
"""

__version__ = "1.0.0"
__author__ = "CyberBoy50"
__license__ = "MIT"
