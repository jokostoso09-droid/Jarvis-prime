#!/usr/bin/env bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
say(){ printf '\n[JARVIS INSTALL] %s\n' "$*"; }
fail(){ printf '[ERROR] %s\n' "$*" >&2; exit 1; }
# Detect the actual package manager before classifying Linux.
# Codespaces may use Alpine-based devcontainers, not Debian/Ubuntu.
if { [[ -n "${PREFIX:-}" && "$PREFIX" == *com.termux* ]] ||
     [[ "${HOME:-}" == /data/data/com.termux/* ]] ||
     { command -v pkg >/dev/null 2>&1 && [[ -d /data/data/com.termux/files/usr ]]; }; }; then
  OS=termux
  PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
  BIN_DIR="$PREFIX/bin"
elif [[ "$(uname -s)" == Darwin ]]; then
  OS=macos; BIN_DIR=/usr/local/bin
elif [[ "$(uname -s)" == Linux ]] && command -v apk >/dev/null 2>&1; then
  OS=alpine; BIN_DIR="$HOME/.local/bin"
elif [[ "$(uname -s)" == Linux ]] && command -v apt-get >/dev/null 2>&1; then
  OS=debian; BIN_DIR=/usr/local/bin
elif [[ "$(uname -s)" == Linux ]]; then
  OS=linux-unsupported
  fail "Linux terdeteksi, tetapi package manager yang didukung (apk/apt-get) tidak ditemukan."
else
  fail "OS tidak didukung."
fi
say "Platform terdeteksi: $OS"

if [[ "$OS" == debian ]]; then
  if [[ $EUID -ne 0 ]]; then SUDO=sudo; else SUDO=""; fi
  command -v "$([[ -n "$SUDO" ]] && echo sudo || echo true)" >/dev/null 2>&1 || fail "sudo diperlukan untuk memasang paket sistem."
  $SUDO apt-get update -y
  SYSTEM_PACKAGES=(git python3 python3-venv python3-pip build-essential libpcap-dev libssl-dev
    nmap netcat-openbsd traceroute dnsutils whois tshark whatweb nikto gobuster ffuf
    libimage-exiftool-perl yara binwalk foremost clamav sleuthkit)
  for package in "${SYSTEM_PACKAGES[@]}"; do
    say "Installing $package"
    if ! $SUDO apt-get install -y "$package"; then say "SKIP: package $package unavailable in configured repositories."; fi
  done
elif [[ "$OS" == alpine ]]; then
  APK_CMD=(apk)
  if [[ $EUID -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then APK_CMD=(sudo apk)
    elif command -v doas >/dev/null 2>&1; then APK_CMD=(doas apk)
    else
      say "Alpine berjalan tanpa hak root (Codespaces). Paket sistem dilewati; instalasi Python dan CLI lokal tetap dilanjutkan."
      APK_CMD=()
    fi
  fi
  if (("${#APK_CMD[@]}")); then
    "${APK_CMD[@]}" update || say "WARNING: apk update gagal; mencoba repository cache yang tersedia."
    ALPINE_PACKAGES=(git python3 py3-pip py3-virtualenv build-base libpcap-dev openssl-dev
      nmap netcat-openbsd traceroute bind-tools whois wireshark-cli
      perl-image-exiftool yara binwalk foremost clamav sleuthkit
      whatweb nikto gobuster ffuf)
    for package in "${ALPINE_PACKAGES[@]}"; do
      say "Installing Alpine package $package"
      "${APK_CMD[@]}" add --no-cache "$package" || say "SKIP: $package tidak tersedia atau tidak dapat dipasang."
    done
  fi
elif [[ "$OS" == termux ]]; then
  command -v pkg >/dev/null || fail "pkg tidak ditemukan; gunakan Termux resmi."
  pkg update -y
  TERMUX_PACKAGES=(git python clang make libpcap openssl nmap netcat-openbsd traceroute dnsutils whois exiftool yara binwalk clamav)
  for package in "${TERMUX_PACKAGES[@]}"; do
    say "Installing $package"
    pkg install -y "$package" || say "SKIP: $package tidak tersedia pada repository Termux aktif."
  done
else
  command -v brew >/dev/null || fail "Install Homebrew terlebih dahulu untuk macOS."
  brew update
  for package in git python nmap whois exiftool yara binwalk clamav; do
    brew install "$package" || say "SKIP: $package tidak tersedia."
  done
fi
PYTHON_BIN="$(command -v python3 || command -v python)"
"$PYTHON_BIN" -m venv "$ROOT/.venv" || {
  if [[ "$OS" == termux ]]; then "$PYTHON_BIN" -m pip install --upgrade pip; else fail "Gagal membuat virtualenv."; fi
}
VENV="$ROOT/.venv/bin/python"
"$VENV" -m pip install --upgrade pip setuptools wheel
if ! "$VENV" -m pip install -r "$ROOT/requirements.txt"; then
  say "Bulk requirements install failed; retrying packages individually for platform compatibility."
  while IFS= read -r requirement; do
    case "$requirement" in ""|"#"*) continue ;; esac
    "$VENV" -m pip install "$requirement" || say "MISSING: Python dependency $requirement could not be built on this platform."
  done < "$ROOT/requirements.txt"
fi
for package in sherlock-project maigret holehe theHarvester volatility3; do
  "$VENV" -m pip install "$package" || say "SKIP: Python package $package gagal dipasang; cek log pip di atas."
done
if command -v freshclam >/dev/null 2>&1; then
  say "Memulai update signature ClamAV secara background"
  mkdir -p "$ROOT/data"
  nohup freshclam --quiet >"$ROOT/data/freshclam.log" 2>&1 </dev/null &
fi
if [[ "$OS" != termux && ! -w "$BIN_DIR" ]]; then BIN_DIR="$HOME/.local/bin"; fi
mkdir -p "$BIN_DIR"
cat > "$ROOT/jarvis" <<EOF
#!/usr/bin/env bash
exec "$VENV" "$ROOT/main.py" "\$@"
EOF
chmod 755 "$ROOT/jarvis"
ln -sf "$ROOT/jarvis" "$BIN_DIR/jarvis"
chmod 755 "$ROOT/scripts/install_full_packages.sh" "$ROOT/main.py"
if [[ "$OS" == termux ]]; then
  ln -sf "$BIN_DIR/jarvis" "$BIN_DIR/jarvis-prime"
else
  cat > "$BIN_DIR/jarvis-prime" <<EOF
#!/usr/bin/env bash
exec "$VENV" "$ROOT/main.py" "\$@"
EOF
  chmod 755 "$BIN_DIR/jarvis-prime"
fi
say "Memeriksa aplikasi"
"$VENV" "$ROOT/main.py" --check
say "Selesai. Jalankan: jarvis"
