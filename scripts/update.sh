#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
git pull --ff-only
python -m pip install --upgrade -e ".[web,intel,test]"
python -m pytest -q
echo "JARVIS PRIME updated and tests passed."
