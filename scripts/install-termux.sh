#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
if [ -z "${PREFIX:-}" ] || [[ "$PREFIX" != *com.termux* ]]; then
  echo "Jalankan skrip ini dari aplikasi Termux resmi."; exit 1
fi
pkg update -y
pkg install -y python git
python -m pip install --upgrade pip
if [ ! -d "$HOME/JARVIS-PRIME" ]; then
  git clone https://github.com/jokostoso09-droid/Jarvis-prime.git "$HOME/JARVIS-PRIME"
else
  git -C "$HOME/JARVIS-PRIME" pull --ff-only
fi
cd "$HOME/JARVIS-PRIME"
python -m pip install -e ".[web,intel,test]"
jarvis-prime init
echo
echo "JARVIS PRIME siap. Jalankan: jarvis-prime serve"
echo "Buka http://127.0.0.1:8000 di browser Android."
