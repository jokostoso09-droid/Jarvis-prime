# Installation Guide

JARVIS PRIME requires Python 3.10+ and supports Termux, Debian/Ubuntu/Kali Linux, Fedora/RHEL, Arch Linux/Manjaro, macOS, and GitHub Codespaces.

## Termux (Android)

    pkg update -y && pkg install -y curl
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## Debian, Ubuntu, and Kali Linux

    sudo apt update
    sudo apt install -y git python3 python3-venv python3-pip
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## Fedora / RHEL family

    sudo dnf install -y git python3
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## Arch Linux / Manjaro

    sudo pacman -S --needed git python
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## macOS

Install Git and Python 3.10+ (Homebrew example: `brew install python`), then run:

    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

## Manual install

    git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
    cd Jarvis-prime
    python3 -m venv .venv
    .venv/bin/python -m pip install --upgrade pip
    .venv/bin/python -m pip install -e ".[intel]"
    .venv/bin/python -m jarvis_prime.cli init
    .venv/bin/python -m jarvis_prime.cli doctor

## GitHub Codespaces

Create a Codespace for the repository, then run `jarvis-prime` to open the terminal menu or `jarvis-prime guide` to view examples.

## Start and update

Start: `jarvis-prime` or `jarvis-prime menu`. Exit from the menu with 0.

    cd ~/JARVIS-PRIME
    git pull --ff-only
    .venv/bin/python -m pip install --upgrade -e ".[intel]"
    jarvis-prime doctor

## Help

- `jarvis-prime guide`: all commands, descriptions, and examples.
- `jarvis-prime guide rdap`: guide for one command.
- `jarvis-prime rdap --help`: detailed command options.
- `jarvis-prime --help`: top-level CLI help.

## Troubleshooting

- **command not found:** add `$HOME/.local/bin` to PATH on Linux/macOS, or reopen Termux.
- **Python too old:** install Python 3.10+ and rerun the installer.
- **venv missing on Debian/Kali:** install `python3-venv` using apt.

## Native package availability

The GitHub installer is supported. A native package named `jarvis-prime` is not currently published in Kali/Debian, Homebrew, or official Termux repositories.


## Optional external security utilities

The Python core installs independently. To see which optional system programs are present:

    jarvis-prime external-tools

To display the package-manager command for Termux, Kali/Debian, Fedora, Arch, or macOS:

    jarvis-prime setup-tools

You can review and run the displayed command yourself, or explicitly authorize JARVIS to invoke the package manager:

    jarvis-prime setup-tools --install --confirm-install "INSTALL OPTIONAL TOOLS"

The installer asks for an exact confirmation phrase and uses the detected package manager. Then run jarvis-prime external-tools again. Supported adapters:

- Nmap: conservative TCP service inventory of one host; requires explicit authorization.
- WHOIS: bounded public registration lookup; RDAP remains the preferred source.
- ExifTool: metadata extraction from local files.
- jq / OpenSSL: detected as optional system utilities.

The installer does not silently install OS packages or use sudo. No credential brute-force, exploit automation, stealth scanning, or traffic-interception frameworks are included.


## Unified Rich terminal edition (jarvis)

The repository includes a unified terminal entrypoint named jarvis. It installs Python dependencies from requirements.txt and provides network diagnostics, web posture checks, OSINT adapters, threat-intelligence API lookups, file/PCAP forensics, SQLite session history, and JSON/Markdown/HTML exports.

For the full system package installation on Debian/Ubuntu/Kali or Termux:

    chmod +x scripts/install_full_packages.sh main.py
    bash scripts/install_full_packages.sh

After installation:

    jarvis
    jarvis --check
    jarvis --install-all
    jarvis scan YOUR_AUTHORIZED_HOST --authorized --confirm "I OWN OR AM AUTHORIZED"
    jarvis osint username_to_check
    jarvis web-audit https://your-authorized-site.example
    jarvis forensics ./sample.bin
    jarvis cve "Apache HTTP Server"

Optional VirusTotal and Shodan lookups require API keys. Copy .env.example to .env and populate the keys locally. Do not commit .env or share its contents.

Some system tools are not packaged for every Termux/macOS repository. Their status is reported as MISSING; a Python adapter may provide a fallback for selected functions. The installer is best-effort across package repositories and cannot guarantee every optional upstream binary is available on every operating system.
