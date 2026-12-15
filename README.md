# JARVIS PRIME

**Open-source defensive website security and digital investigation toolkit.** JARVIS PRIME is designed for learning, authorized website configuration checks, passive OSINT, and local digital-evidence integrity.

> Only test websites you own or have explicit permission to assess. The website audit currently makes one bounded HTTP GET request and does not crawl or exploit the target.

## Features

### Website security review
- HTTPS usage check.
- HTTP security headers: HSTS, Content-Security-Policy, X-Content-Type-Options, clickjacking protection, Referrer-Policy, and Permissions-Policy.
- Cookie attribute review: Secure, HttpOnly, and SameSite.
- Server and X-Powered-By information disclosure review.
- Evidence-oriented JSON output with timestamp, response status, and remediation suggestions.
- Conservative limits: one page request, 10-second timeout, maximum 1 MiB response read, and no automatic redirect following.
- Dashboard integration through the **Domain & Website** menu.

### Passive OSINT and investigation
- IPv4/IPv6 classification and passive DNS lookup.\n- Public-IP approximate geolocation and ASN/ISP metadata via ipwho.is (not precise device tracking).\n- DNS A, AAAA, MX, NS, TXT, and CNAME lookups.\n- Single-host TLS handshake and certificate expiry inspection with public-IP resolution checks.\n- Email syntax and domain MX configuration checks; no mailbox probing.\n- Local image EXIF metadata extraction using Pillow.\n- IOC format normalization for IP, domain, URL, and SHA-256; reputation remains NOT_CHECKED without a provider.
- Local URL structure parser (does not visit the URL).
- Investigation cases, source-attributed intelligence records, and append-only audit events.
- Digital evidence registration and SHA-256 integrity verification.

### Terminal-style dashboard
- Neon cyan/green SEC-OPS interface inspired by a terminal command center.
- Nine numbered menu modules with input guidance and a result console.
- Live API status, case count, and intelligence-record count.
- IP classification/geolocation, DNS records, TLS inspection, email-domain checks, IOC normalization, and low-impact website audit are connected to API routes.\n- Local image metadata and evidence hashing are exposed through CLI commands; files are not uploaded by the dashboard.
- Modules that still need external providers or local file access are clearly marked as guidance/manual-only; they do not fabricate results.

### Interfaces
- CLI for Termux, Linux, macOS, Windows, and Codespaces.
- Optional local web dashboard and JSON API.
- Interactive API documentation at `/docs`.
- GitHub Actions test workflow.

## Installation

### Termux (Android)
Open Termux and run:

```bash
pkg update -y && pkg install -y git python
git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
cd Jarvis-prime
python -m pip install -e ".[web,intel,test]"
jarvis-prime init
```

To use the dashboard:

```bash
jarvis-prime serve
```

Open `http://127.0.0.1:8000` in your Android browser.

Alternative installer after downloading the repository:

```bash
bash scripts/install-termux.sh
```

### GitHub Codespaces
1. Open the repository and choose **Code → Codespaces → Create codespace on main**.
2. Wait for the devcontainer to install dependencies.
3. In the terminal, run:

```bash
jarvis-prime init
jarvis-prime serve --host 0.0.0.0 --port 8000
```

4. Open port 8000 from the Codespaces **Ports** tab. Keep the forwarded port private; the development dashboard has no login system.

### Linux / macOS
```bash
git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
cd Jarvis-prime
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[web,test]"
jarvis-prime init
```

### Windows PowerShell
```powershell
git clone https://github.com/jokostoso09-droid/Jarvis-prime.git
cd Jarvis-prime
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[web,test]"
jarvis-prime init
```

## Website audit examples

Review a website only with permission:

```bash
jarvis-prime web-audit https://your-authorized-domain.example
```

The command prints JSON with each finding marked PASS, REVIEW, RISK, INFO, or ERROR. It is a lightweight configuration review, not a full penetration test. A missing header alone does not prove an exploitable vulnerability.

Dashboard mode:

```bash
jarvis-prime serve
```

Then visit `http://127.0.0.1:8000`. Select **[2] Domain & Website**, enter an authorized domain or URL, and press **JALANKAN**. The dashboard displays DNS results and the website-audit JSON report. The same dashboard also provides IP classification, case/record counters, and clearly labeled guidance for modules that are not yet automated.

## Other commands

```bash
jarvis-prime doctor
jarvis-prime dns example.org\njarvis-prime dns-records example.org\njarvis-prime ip-info 8.8.8.8\njarvis-prime tls-check example.org\njarvis-prime email-check analyst@example.org\njarvis-prime metadata ./photo.jpg\njarvis-prime ioc-triage 8.8.8.8
jarvis-prime case-create --title "Authorized review" --notes "Approved scope"
jarvis-prime case-list
jarvis-prime record-add --kind domain --value example.org --source "Analyst note" --case-id 1
jarvis-prime record-list
jarvis-prime evidence-add ./evidence/sample.bin --case-id 1
jarvis-prime evidence-verify ./evidence/sample.bin --sha256 YOUR_SHA256
```

## Development and tests

```bash
python -m pip install -e ".[web,test]"
python -m compileall -q src tests
python -m pytest -q
```

## Roadmap

- [x] Investigation database, provenance, and audit events
- [x] SHA-256 evidence registration and verification
- [x] Passive DNS and IP classification
- [x] Initial single-page website configuration audit
- [x] Local dashboard and JSON API
- [x] Terminal-style responsive dashboard and website-audit API integration
- [x] Single-host TLS certificate expiry and protocol inspection\n- [x] Email syntax and MX configuration check\n- [x] Local EXIF metadata extraction\n- [x] IOC format triage (reputation provider remains a future integration)
- [ ] robots.txt and security.txt review
- [ ] Exportable HTML/JSON/PDF assessment reports
- [ ] External threat-intelligence provider integration
- [ ] Automated metadata/EXIF upload and local processing workflow
- [ ] Expanded unit and integration tests across platforms
- [ ] Release packages and signed checksums

## Safety boundaries

JARVIS PRIME does not include credential theft, password spraying, brute force, stealth scanning, exploit automation, malware, or unauthorized data extraction. The website audit rejects hostnames resolving to non-public IP addresses, does not follow redirects, and performs only a single bounded request. Do not expose the unauthenticated development dashboard to the public internet.

## License

MIT. See [LICENSE](LICENSE).
