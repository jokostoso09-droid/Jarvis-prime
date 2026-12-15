# Installation Guide

JARVIS PRIME requires Python 3.10+ and supports Termux, Debian/Ubuntu/Kali Linux, Fedora/RHEL, Arch Linux/Manjaro, macOS, and GitHub Codespaces.

## Termux (Android)

    pkg update -y && pkg install -y curl
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## Debian, Ubuntu, and Kali Linux

    sudo apt update
    sudo apt install -y git python3 python3-venv python3-pip
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

Kali Linux is Debian-based and uses the same commands. The installer uses an isolated virtual environment and does not modify system Python.

## Fedora / RHEL family

    sudo dnf install -y git python3
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## Arch Linux / Manjaro

    sudo pacman -S --needed git python
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## macOS

Install command-line tools if Git is unavailable:

    xcode-select --install

Install Python 3.10+ (Homebrew example):

    brew install python

Run installer:

    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

The launcher is placed in \`$HOME/.local/bin\`. If needed, add it to zsh PATH:

    echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
    source ~/.zshrc

## Manual install (supported Python platform)

    git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
    cd Jarvis-prime
    python3 -m venv .venv
    .venv/bin/python -m pip install --upgrade pip
    .venv/bin/python -m pip install -e ".[web,intel]"
    .venv/bin/python -m jarvis_prime.cli init
    .venv/bin/python -m jarvis_prime.cli doctor
    .venv/bin/python -m jarvis_prime.cli serve

## GitHub Codespaces

1. Open the repository on GitHub.
2. Select **Code → Codespaces → Create codespace**.
3. Wait for the devcontainer to finish installing dependencies.
4. Run:

    jarvis-prime init
    jarvis-prime serve --host 0.0.0.0 --port 8000

5. Open port 8000 from the Ports tab. Keep visibility private; the development dashboard has no authentication.

## Start and update

Start: \`jarvis-prime serve\`. Stop with Ctrl+C.

    cd ~/JARVIS-PRIME
    git pull --ff-only
    .venv/bin/python -m pip install --upgrade -e ".[web,intel]"
    jarvis-prime doctor

## Troubleshooting

- **command not found:** add \`$HOME/.local/bin\` to PATH on Linux/macOS, or reopen Termux.
- **Python too old:** install Python 3.10+ and rerun the installer.
- **venv missing on Debian/Kali:** install \`python3-venv\` using apt.
- **port busy:** run \`jarvis-prime serve --port 8080\`.
- **dashboard offline:** ensure the serve command is still running.

## Native package availability

The GitHub installer is supported. A native package named \`jarvis-prime\` is not currently published in Kali/Debian, Homebrew, or official Termux repositories. Do not assume \`apt install jarvis-prime\`, \`brew install jarvis-prime\`, or \`pkg install jarvis-prime\` is available.
