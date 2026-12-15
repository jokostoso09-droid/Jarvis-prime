#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/jokostoso09-droid/Jarvis-prime.git"
INSTALL_DIR="${JARVIS_PRIME_HOME:-$HOME/JARVIS-PRIME}"

echo "=========================================="
echo "       J.A.R.V.I.S. PRIME INSTALLER"
echo "=========================================="

if [[ -n "${PREFIX:-}" && "$PREFIX" == *com.termux* ]]; then
  echo "[+] Termux detected"
  pkg update -y
  pkg install -y git python
else
  command -v git >/dev/null 2>&1 || { echo "Git belum terpasang."; exit 1; }
  command -v python3 >/dev/null 2>&1 || { echo "Python 3 belum terpasang."; exit 1; }
fi

if [[ -d "$INSTALL_DIR/.git" ]]; then
  echo "[+] Updating existing repository: $INSTALL_DIR"
  git -C "$INSTALL_DIR" pull --ff-only
else
  echo "[+] Cloning JARVIS PRIME"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"
PYTHON_BIN="$(command -v python3 || command -v python)"
echo "[+] Installing JARVIS PRIME core, dashboard, DNS and metadata dependencies"
"$PYTHON_BIN" -m pip install -e ".[web,intel]"
echo "[+] Initializing local database"
"$PYTHON_BIN" -m jarvis_prime.cli init
echo
echo "INSTALLATION COMPLETE"
echo "Start dashboard: jarvis-prime serve"
echo "Then open:       http://127.0.0.1:8000"
echo "Health check:    jarvis-prime doctor"
echo "Module list:     jarvis-prime modules"
