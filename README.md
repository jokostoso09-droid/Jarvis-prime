<div align="center">

<img src="docs/assets/jarvis-prime-banner.svg" alt="JARVIS PRIME — Security Operations Center" width="100%">

# J.A.R.V.I.S. PRIME

### Modular Security Operations & Digital Investigation Toolkit

[![CI](https://github.com/jokostoso09-droid/Jarvis-prime/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jokostoso09-droid/Jarvis-prime/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-20A66A.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-Termux%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-00A6B2)](#installation)

**COLLECT • ANALYZE • VERIFY • LEARN**

[Quick Install](#quick-install) · [Features](#features) · [Commands](#commands) · [Documentation](docs/)

</div>

---

JARVIS PRIME is an open-source toolkit for **cybersecurity learning, authorized website configuration reviews, passive OSINT, and local digital forensics**. Its primary interface is a native interactive terminal HUD (Termux-first), backed by a modular capability registry and a local SQLite case database. An optional localhost API/dashboard is available, but it is not required to use the tools.

> [!IMPORTANT]
> Use active website checks only on systems you own or are explicitly authorized to assess. JARVIS PRIME is designed for bounded defensive checks—not exploitation, brute force, stealth, or unauthorized access.

## Features

| Module | What it does | Interface |
|---|---|---|
| IP & Network Intelligence | Public-IP classification and approximate IP network location/ASN | CLI + dashboard |
| Domain & DNS | A, AAAA, MX, NS, TXT, CNAME, CAA, DS and DNSKEY lookups | CLI + dashboard |
| DNSSEC Posture | Public DS/DNSKEY record presence; not cryptographic validation | CLI + dashboard |
| RDAP Registration | Public domain/IP registration data with source attribution | CLI + dashboard |
| SPF & DMARC Posture | Public email authentication policy presence and enforcement summary | CLI + dashboard |
| Reverse DNS | PTR lookup for globally routable IP addresses | CLI + dashboard |
| TLS Inspector | One TLS handshake, certificate issuer/expiry, protocol and cipher | CLI + dashboard |
| Website Security Audit | HTTPS, security headers, cookie flags, CORS and disclosure review | CLI + dashboard |
| Email Domain Check | Email syntax and domain MX configuration; no mailbox probing | CLI + dashboard |
| Image Metadata | Local EXIF/GPS metadata extraction | CLI |
| Digital Forensics | SHA-256 evidence registration and integrity verification | CLI + database |
| IOC Triage | IP/domain/URL/SHA-256 normalization; no invented reputation verdict | CLI + dashboard |
| Case Management | SQLite cases, records and audit events | CLI + dashboard |
| GEOINT Map | Map coordinates explicitly supplied by the operator | Dashboard |

**Honest results are a core feature.** A module reports missing dependencies, unavailable providers, or unsupported operations instead of fabricating a successful result. Geolocation is an estimate for an IP network—not a person's live location. EXIF can be absent or altered. A hash match verifies content consistency against a known digest; it does not prove provenance.

## Quick install

### Termux (Android)

    pkg update -y && pkg install -y curl
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

### Debian / Ubuntu / Kali Linux

    sudo apt update && sudo apt install -y git python3 python3-venv python3-pip
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

### Fedora / RHEL

    sudo dnf install -y git python3
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

### Arch Linux / Manjaro

    sudo pacman -S --needed git python
    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

### macOS

Install Python 3.10+ and Git (for example, `brew install python`), then run:

    curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash

The installer creates an isolated virtual environment and a `jarvis-prime` launcher. See the [Installation Guide](docs/INSTALL.md) for details.

## Run JARVIS PRIME in the terminal

After installation, run:

    jarvis-prime

The interactive SEC-OPS menu opens automatically. You can also start it explicitly:

    jarvis-prime menu

Choose a numbered tool, enter the requested domain/IP/path, and the result is printed directly in the terminal. To see the registered modules:

    jarvis-prime tools

The optional browser dashboard is separate and is not the main interface.

## Commands

    # System health and capabilities
    jarvis-prime doctor
    jarvis-prime modules

    # Passive intelligence
    jarvis-prime dns example.org
    jarvis-prime dns-records example.org
    jarvis-prime domain-posture example.org
    jarvis-prime reverse-dns 8.8.8.8
    jarvis-prime dnssec-check example.org
    jarvis-prime rdap example.org
    jarvis-prime rdap 8.8.8.8
    jarvis-prime ip-info 8.8.8.8
    jarvis-prime tls-check example.org
    jarvis-prime email-check analyst@example.org
    jarvis-prime ioc-triage 8.8.8.8

    # Authorized, low-impact website configuration review
    jarvis-prime web-audit https://your-authorized-domain.example --output reports/website-audit.json

    # Local files and investigation records
    jarvis-prime metadata ./photo.jpg
    jarvis-prime case-create --title "Authorized review" --notes "Approved scope"
    jarvis-prime case-list
    jarvis-prime evidence-add ./evidence/sample.bin --case-id 1
    jarvis-prime evidence-verify ./evidence/sample.bin --sha256 YOUR_SHA256

## Dashboard and API

- Dashboard: http://127.0.0.1:8000
- API health: /api/status
- Module registry: /api/modules
- Interactive API documentation: /docs

The dashboard uses the local API and displays actual results or explicit errors. Local image metadata and evidence-file operations remain CLI-based because a browser dashboard cannot directly read arbitrary paths from your Android device.

## Architecture

    JARVIS PRIME
    ├── Core Engine       Module registry and dependency readiness
    ├── CLI               Reproducible terminal commands
    ├── SEC-OPS Dashboard Responsive web interface
    ├── API Layer         Local FastAPI endpoints
    ├── Intelligence      DNS, TLS, IP, email and IOC helpers
    ├── Web Audit         Bounded HTTP configuration checks
    ├── Case Database     SQLite cases, records and audit events
    └── Evidence Vault    Local SHA-256 registration/verification

More detail: [Architecture](docs/ARCHITECTURE.md) · [Project status](docs/PROJECT_STATUS.md) · [Security policy](docs/SECURITY.md).

## Update

From the cloned repository directory:

    cd ~/JARVIS-PRIME
    git pull --ff-only
    python -m pip install -e ".[web,intel]"
    jarvis-prime doctor

## Development and tests

    python -m pip install -e ".[web,intel,test]"
    python -m compileall -q src tests
    python -m pytest -q

Every push and pull request runs the test matrix on Python 3.10, 3.11, and 3.12. See [GitHub Actions](https://github.com/jokostoso09-droid/Jarvis-prime/actions).

## Security and responsible use

- Website audit is intentionally limited to one bounded HTTP request, does not crawl, does not follow redirects, and does not exploit the target.
- TLS inspection performs one handshake against publicly routable addresses.
- Passive lookups can contact third-party DNS or geolocation providers; review their privacy policies before use.
- The development dashboard has no authentication. Bind it to localhost and do not expose it publicly.
- No credential theft, password spraying, brute force, stealth scanning, exploit automation, malware, or unauthorized data extraction.

Read [SECURITY.md](docs/SECURITY.md) before reporting a vulnerability.

## Contributing

Issues and pull requests are welcome. Include reproducible steps, expected behavior, actual behavior, and sanitized logs. Never upload private evidence, credentials, tokens, or personal data.

## License

MIT — see [LICENSE](LICENSE).

<div align="center">

**JARVIS PRIME · Open-source defensive security & digital investigation**

</div>
