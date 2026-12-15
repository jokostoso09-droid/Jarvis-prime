#!/usr/bin/env bash
set -Eeuo pipefail
REPO_URL="https://github.com/jokostoso09-droid/Jarvis-prime.git"
INSTALL_DIR="${JARVIS_PRIME_HOME:-$HOME/JARVIS-PRIME}"
say() { printf '[JARVIS PRIME] %s\n' "$*"; }
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }
detect_platform() {
  if [[ -n "${PREFIX:-}" && "$PREFIX" == *com.termux* ]]; then PLATFORM="termux"; return; fi
  case "$(uname -s)" in
    Linux)
      PLATFORM="linux"
      if [[ -r /etc/os-release ]]; then
        . /etc/os-release
        DISTRO="${ID:-linux}"
        if [[ " ${ID_LIKE:-} " == *" debian "* || "$DISTRO" == "kali" || "$DISTRO" == "ubuntu" || "$DISTRO" == "debian" ]]; then DISTRO_FAMILY="debian"
        elif [[ " ${ID_LIKE:-} " == *" rhel "* || "$DISTRO" == "fedora" || "$DISTRO" == "rhel" || "$DISTRO" == "centos" ]]; then DISTRO_FAMILY="rhel"
        elif [[ "$DISTRO" == "arch" || "$DISTRO" == "manjaro" ]]; then DISTRO_FAMILY="arch"
        elif [[ "$DISTRO" == "alpine" ]]; then DISTRO_FAMILY="alpine"
        else DISTRO_FAMILY="unknown"; fi
      else DISTRO="unknown"; DISTRO_FAMILY="unknown"; fi
      ;;
    Darwin) PLATFORM="macos"; DISTRO="macOS"; DISTRO_FAMILY="macos" ;;
    *) fail "OS tidak didukung: $(uname -s). Didukung: Termux, Linux, macOS." ;;
  esac
}
install_system_dependencies() {
  if [[ "$PLATFORM" == "termux" ]]; then
    command -v pkg >/dev/null 2>&1 || fail "Perintah pkg tidak ditemukan. Gunakan aplikasi Termux resmi."
    pkg update -y
    pkg install -y git python
  elif [[ "${DISTRO_FAMILY:-}" == "alpine" ]]; then
    if [[ $EUID -eq 0 ]]; then APK=(apk); elif command -v sudo >/dev/null 2>&1; then APK=(sudo apk); elif command -v doas >/dev/null 2>&1; then APK=(doas apk); else APK=(); fi
    if (("${#APK[@]}")); then
      "${APK[@]}" update || say "WARNING: apk update failed."
      for package in git python3 py3-pip; do "${APK[@]}" add --no-cache "$package" || say "WARNING: could not install $package."; done
    fi
  fi
  command -v git >/dev/null 2>&1 || {
    case "${DISTRO_FAMILY:-}" in
      debian) fail "Git belum ada. Pasang: sudo apt update && sudo apt install -y git python3 python3-venv" ;;
      rhel) fail "Git belum ada. Pasang: sudo dnf install -y git python3" ;;
      arch) fail "Git belum ada. Pasang: sudo pacman -S --needed git python" ;;
      alpine) fail "Git belum ada. Pasang: apk add git (perlu root)." ;;
      macos) fail "Git belum ada. Pasang Xcode Command Line Tools: xcode-select --install" ;;
      *) fail "Git belum ada. Pasang Git menggunakan package manager sistem." ;;
    esac
  }
  if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
    case "${DISTRO_FAMILY:-}" in
      debian) fail "Python belum ada. Pasang: sudo apt install -y python3 python3-venv" ;;
      rhel) fail "Python belum ada. Pasang: sudo dnf install -y python3" ;;
      arch) fail "Python belum ada. Pasang: sudo pacman -S --needed python" ;;
      alpine) fail "Python belum ada. Pasang: apk add python3 py3-pip (perlu root)." ;;
      macos) fail "Python belum ada. Pasang dari python.org atau: brew install python" ;;
      *) fail "Python 3.10+ belum ada. Pasang Python dari python.org atau package manager." ;;
    esac
  fi
}
detect_platform
say "Platform: $PLATFORM${DISTRO:+ ($DISTRO)}"
install_system_dependencies
PYTHON_BIN="$(command -v python3 || command -v python)"
"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || fail "Diperlukan Python 3.10+. Versi: $("$PYTHON_BIN" --version 2>&1)"
if [[ -d "$INSTALL_DIR/.git" ]]; then
  say "Memperbarui repository: $INSTALL_DIR"
  git -C "$INSTALL_DIR" pull --ff-only
else
  [[ ! -e "$INSTALL_DIR" ]] || fail "$INSTALL_DIR sudah ada tetapi bukan repository Git. Atur JARVIS_PRIME_HOME."
  say "Mengunduh JARVIS PRIME"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"
VENV_DIR="$INSTALL_DIR/.venv"
say "Membuat/memperbarui virtual environment"
"$PYTHON_BIN" -m venv "$VENV_DIR"
"$VENV_DIR/bin/python" -m ensurepip --upgrade >/dev/null 2>&1 || true
"$VENV_DIR/bin/python" -m pip install --upgrade pip setuptools wheel
"$VENV_DIR/bin/python" -m pip install -e ".[intel]"
"$VENV_DIR/bin/python" -m jarvis_prime.cli init
if [[ "$PLATFORM" == "termux" ]]; then BIN_DIR="$PREFIX/bin"; else BIN_DIR="$HOME/.local/bin"; fi
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/jarvis-prime" <<EOF
#!/usr/bin/env bash
exec "$VENV_DIR/bin/python" -m jarvis_prime.cli "\$@"
EOF
chmod 755 "$BIN_DIR/jarvis-prime"
say "Menjalankan pemeriksaan kesehatan"
"$BIN_DIR/jarvis-prime" doctor
printf '\nINSTALLATION COMPLETE\nJalankan terminal: jarvis-prime\nPanduan: jarvis-prime guide\nPemeriksaan: jarvis-prime doctor\n'
if [[ "$PLATFORM" != "termux" && ":$PATH:" != *":$BIN_DIR:"* ]]; then
  printf '\nTambahkan ke PATH:\n  export PATH="%s:$PATH"\n' "$BIN_DIR"
fi
