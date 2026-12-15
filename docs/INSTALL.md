# Installation Guide

JARVIS PRIME supports Termux (Android), Linux, macOS, Windows PowerShell, and GitHub Codespaces. Python 3.10 or newer is required.

## Termux (recommended for Android)

1. Install Termux from a trusted source.
2. Update packages and install curl:

    pkg update -y && pkg install -y curl

3. Run the installer:

    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

4. Start the dashboard:

    jarvis-prime serve

5. Open http://127.0.0.1:8000 in the Android browser.

## Manual Termux install

    pkg update -y && pkg install -y git python
    git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
    cd Jarvis-prime
    python -m pip install -e ".[web,intel]"
    jarvis-prime init
    jarvis-prime doctor
    jarvis-prime serve

## Linux / macOS

    git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
    cd Jarvis-prime
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -e ".[web,intel]"
    jarvis-prime init
    jarvis-prime doctor
    jarvis-prime serve

## Windows PowerShell

    git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
    cd Jarvis-prime
    py -m venv .venv
    .venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    python -m pip install -e ".[web,intel]"
    jarvis-prime init
    jarvis-prime doctor
    jarvis-prime serve

## GitHub Codespaces

1. Open the repository on GitHub.
2. Select **Code → Codespaces → Create codespace**.
3. Wait for the devcontainer to finish installing dependencies.
4. Run:

    jarvis-prime init
    jarvis-prime serve --host 0.0.0.0 --port 8000

5. Open port 8000 from the **Ports** tab. Keep its visibility private. The development dashboard does not provide authentication.

## Start, stop, update

Start: **jarvis-prime serve**

Stop: press Ctrl+C in the terminal.

Update a Git clone:

    cd ~/JARVIS-PRIME
    git pull --ff-only
    python -m pip install -e ".[web,intel]"
    jarvis-prime doctor

## Troubleshooting

- **command not found:** reopen the Termux session, then run the editable install command from the repository folder.
- **missing DNS or image support:** reinstall with python -m pip install -e ".[web,intel]".
- **port already in use:** use jarvis-prime serve --port 8080, then open http://127.0.0.1:8080.
- **dashboard says API offline:** make sure jarvis-prime serve is still running.
- **installation fails:** include sanitized error output when opening an issue.

## Package manager note

The GitHub installer is available now. A native pkg install jarvis-prime package is not published in the official Termux package repositories. Do not use that command until a maintained Termux package repository is created and documented.
