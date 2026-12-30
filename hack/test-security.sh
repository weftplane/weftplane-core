#!/usr/bin/env bash
# Static and dependency security scans; each scanner is skipped with a notice
# when the binary is not installed locally.
set -euo pipefail
cd "$(dirname "$0")/.."

ran=0
if command -v gosec >/dev/null 2>&1; then
  echo "==> gosec ./..."
  gosec -quiet -exclude-generated -exclude-dir=.git,chart,docs,test ./...
  ran=1
else
  echo "NOTICE: gosec not installed — skipping"
fi

if command -v govulncheck >/dev/null 2>&1; then
  echo "==> govulncheck ./..."
  govulncheck ./...
  ran=1
else
  echo "NOTICE: govulncheck not installed — skipping"
fi

if command -v semgrep >/dev/null 2>&1; then
  echo "==> semgrep scan (p/golang)"
  semgrep scan --config=p/golang --error --metrics=off --quiet \
    --exclude=chart --exclude=docs --exclude=.envtest .
  ran=1
else
  echo "NOTICE: semgrep not installed — skipping"
fi

if [ "$ran" -eq 0 ]; then
  echo "NOTICE: no security scanners installed (install gosec, govulncheck, semgrep)"
fi
