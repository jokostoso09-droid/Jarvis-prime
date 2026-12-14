#!/usr/bin/env bash
set -euo pipefail

echo "[JARVIS PRIME] Preparing Python environment..."
python -m pip install --upgrade pip
python -m pip install -e ".[test]"

echo "[JARVIS PRIME] Checking source..."
python -m compileall -q src

echo "[JARVIS PRIME] Running tests..."
python -m pytest -q

echo "[JARVIS PRIME] Installation and checks completed."
echo "Run: jarvis-prime doctor"
echo "Help: jarvis-prime --help"
