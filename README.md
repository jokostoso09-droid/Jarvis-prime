# JARVIS PRIME

**JARVIS PRIME 0.6.0 — Modular Security Operations & Digital Investigation Core**

JARVIS PRIME is an open-source, modular toolkit for cybersecurity learning, authorized website configuration reviews, passive OSINT, and local digital forensics. It combines a terminal-style dashboard, command-line tools, a SQLite case database, and a JSON API.

> Use active website checks only on systems you own or are explicitly authorized to assess. The website audit is intentionally limited to one HTTP request, does not crawl, does not follow redirects, and does not exploit the target.

## Core architecture

- **Core Engine:** central module registry, dependency readiness discovery, and engine status.
- **Command Line:** predictable commands for scripts and terminal workflows.
- **SEC-OPS Dashboard:** responsive neon terminal-style UI with numbered modules.
- **API Layer:** local FastAPI endpoints for dashboard and integrations.
- **Case Database:** SQLite investigations, sourced records, and audit events.
- **Evidence Utilities:** local SHA-256 registration and integrity verification.

Show the module registry and readiness:

```bash
jarvis-prime modules
jarvis-prime doctor
```

## Modules

| Module | Current capability | Interface |
|---|---|---|
| IP & Geolocation | Public IP classification; approximate IP network location/ASN | CLI + dashboard |
| Domain & DNS | A, AAAA, MX, NS, TXT, CNAME lookups | CLI + dashboard |
| TLS Inspector | One TLS handshake, certificate issuer/expiry, protocol and cipher | CLI + dashboard |
| Website Audit | HTTPS, security headers, cookie flags, disclosure checks | CLI + dashboard |
| Email Domain | Email syntax and domain MX configuration; no mailbox probing | CLI + dashboard |
| Image Metadata | Local EXIF/GPS metadata extraction | CLI |
| Digital Forensics | SHA-256 evidence registration and verification | CLI + database |
| IOC Triage | IP/domain/URL/hash normalization; no reputation verdict without provider | CLI + dashboard |
| Case Management | Investigation cases, records, audit trail | CLI + dashboard |
| GEOINT Map | Map coordinates supplied by the operator | Dashboard |

Geolocation is an estimate for a public IP network, not a person's live or precise location. EXIF can be absent or altered. A SHA-256 match confirms file-content consistency against a known hash, not who created the file.

## Quick install — Termux (Android)

Open Termux and paste this one-line installer:

```bash
curl -fsSL https://raw.githubusercontent.com/jokostoso09-droid/Jarvis-prime/main/install.sh | bash
```

If curl is not installed yet:

```bash
pkg update -y && pkg install -y curl
```

The installer installs required Termux packages, downloads/updates the repository, installs JARVIS PRIME and its runtime dependencies, and initializes the local database.

Start JARVIS PRIME:

```bash
jarvis-prime serve
```

Open this address in the Android browser:

`http://127.0.0.1:8000`

Health and module checks:

```bash
jarvis-prime doctor
jarvis-prime modules
```

## Manual installation

### Termux

```bash
pkg update -y && pkg install -y git python
git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
cd Jarvis-prime
python -m pip install -e ".[web,intel]"
jarvis-prime init
jarvis-prime serve
```

### Linux / macOS

```bash
git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
cd Jarvis-prime
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[web,intel]"
jarvis-prime init
jarvis-prime serve
```

### Windows PowerShell

```powershell
git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
cd Jarvis-prime
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[web,intel]"
jarvis-prime init
jarvis-prime serve
```

### GitHub Codespaces

Open the repository, choose **Code → Codespaces → Create codespace**, then run:

```bash
jarvis-prime init
jarvis-prime serve --host 0.0.0.0 --port 8000
```

Open port 8000 from the Codespaces Ports tab. Keep the forwarded port private: the development dashboard does not include user authentication.

## Command examples

```bash
jarvis-prime modules
jarvis-prime doctor
jarvis-prime dns example.org
jarvis-prime dns-records example.org
jarvis-prime ip-info 8.8.8.8
jarvis-prime tls-check example.org
jarvis-prime email-check analyst@example.org
jarvis-prime metadata ./photo.jpg
jarvis-prime ioc-triage 8.8.8.8
jarvis-prime web-audit https://your-authorized-domain.example --output reports/website-audit.json
jarvis-prime case-create --title "Authorized review" --notes "Approved scope"
jarvis-prime case-list
jarvis-prime record-add --kind domain --value example.org --source "Analyst note" --case-id 1
jarvis-prime record-list
jarvis-prime evidence-add ./evidence/sample.bin --case-id 1
jarvis-prime evidence-verify ./evidence/sample.bin --sha256 YOUR_SHA256
```

## Dashboard and API

- Dashboard: `http://127.0.0.1:8000`
- API health: `/api/status`
- Module registry: `/api/modules`
- Interactive API docs: `/docs`

Website audit results can be exported as JSON with `--output reports/website-audit.json`. The audit checks HTTPS, security headers, individual cookie flags, CORS response policy, and server disclosure.\n\nThe dashboard includes module guidance and displays real API results or explicit errors. It does not invent reputation verdicts or claim that local device files have been processed when they have not.

## Update

From the cloned repository directory:

```bash
git pull --ff-only
python -m pip install -e ".[web,intel]"
```

## Tests and development

```bash
python -m pip install -e ".[web,intel,test]"
python -m compileall -q src tests
python -m pytest -q
```

## Safety boundaries

JARVIS PRIME is for defensive learning and authorized investigations. It does not provide credential theft, password spraying, brute force, stealth scanning, exploit automation, malware, or unauthorized data extraction. The website audit uses a single bounded request, does not follow redirects, and rejects hostnames that resolve to non-public addresses. Do not expose the unauthenticated development dashboard to the public internet.

## Project

- Repository: https://github.com/jokostoso09-droid/Jarvis-prime
- One-command installer: `install.sh`
- License: MIT
