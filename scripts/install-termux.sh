#!/data/data/com.termux/files/usr/bin/bash
set -Eeuo pipefail
if [[ -z "\${PREFIX:-}" || "$PREFIX" != *com.termux* ]]; then echo "Jalankan dari aplikasi Termux resmi." >&2; exit 1; fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
pkg update -y
pkg install -y python git
cd "$ROOT"
python -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[web,intel]"
.venv/bin/python -m jarvis_prime.cli init
cat > "$PREFIX/bin/jarvis-prime" <<EOF
#!/data/data/com.termux/files/usr/bin/bash
exec "$ROOT/.venv/bin/python" -m jarvis_prime.cli "\$@"
EOF
chmod 755 "$PREFIX/bin/jarvis-prime"
jarvis-prime doctor
echo "Siap. Jalankan: jarvis-prime serve"
