# NeuroSeeker — safe distribution via Docker (no curl-pipe-to-bash).
# Build:  docker build -t neuroseeker .
# Run:    docker run --rm neuroseeker estimate --mode host --targets 1 --model local-ollama
FROM python:3.12-slim

LABEL org.opencontainers.image.title="NeuroSeeker"
LABEL org.opencontainers.image.description="Autonomous pentest harness (safe, defensive, lab-audit edition). AUTHORISED USE ONLY."
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY neuroseeker/ ./neuroseeker/
COPY run.py README.md LICENSE ./

# No network calls at runtime for the core; no extra packages installed.
USER nobody
ENTRYPOINT ["python3", "-m", "neuroseeker"]
CMD ["--help"]
