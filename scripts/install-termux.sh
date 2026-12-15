#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
if [ -z "${PREFIX:-}" ] || [[ "$PREFIX" != *com.termux* ]]; then
  echo "Jalankan skrip ini dari aplikasi Termux resmi."
  exit 1
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
pkg update -y
pkg install -y python git
cd "$ROOT"
python -m pip install -e ".[web,intel]"
python -m jarvis_prime.cli init
echo
echo "JARVIS PRIME siap. Jalankan: jarvis-prime serve"
echo "Buka http://127.0.0.1:8000 di browser Android."
