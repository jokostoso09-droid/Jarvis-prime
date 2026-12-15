# JARVIS PRIME — Project Status

Last reviewed: 2026-12-15

Current development version: 0.7.0

## Product direction

JARVIS PRIME is a terminal-only security operations and digital investigation toolkit. The interactive SEC-OPS HUD is the primary interface for Termux, Kali Linux, other Linux distributions, macOS, and GitHub Codespaces. The web dashboard, FastAPI server, and browser UI have been removed from the product.

## Implemented capabilities

| Capability | CLI command | Notes |
|---|---|---|
| Interactive terminal HUD | `jarvis-prime`, `jarvis-prime menu` | Numbered menu, ANSI colors, compact header |
| Command documentation | `jarvis-prime guide` | Lists functions and copyable examples |
| Per-command help | `jarvis-prime <command> --help` | Argparse options and parameters |
| DNS intelligence | `dns`, `dns-records` | Public DNS records |
| IP intelligence | `ip-info` | Approximate network geolocation/ASN, not person tracking |
| RDAP | `rdap` | Public domain/IP registration data |
| DNSSEC posture | `dnssec-check` | DS/DNSKEY presence only, not cryptographic validation |
| SPF/DMARC | `domain-posture` | Public TXT policy observations |
| TLS | `tls-check` | One TLS handshake and certificate details |
| Reverse DNS | `reverse-dns` | PTR lookup for public IPs |
| Website configuration audit | `web-audit` | Bounded single-page check on authorized targets |
| Email domain | `email-check` | Syntax and MX only; no mailbox probing |
| IOC triage | `ioc-triage` | Normalization; no unsupported reputation verdict |
| Image metadata | `metadata` | Local EXIF extraction |
| Evidence integrity | `evidence-add`, `evidence-verify` | Local SHA-256 |
| Case management | `case-create`, `case-list` | Local SQLite |
| Records | `record-add`, `record-list` | Provenance and local audit trail |
| Diagnostics | `doctor`, `modules` | Dependency readiness and external binary discovery |
| Domain workflow | `assess-domain` | DNS, RDAP, DNSSEC, SPF/DMARC, TLS in one report |
| IP workflow | `assess-ip` | IP intelligence, RDAP and reverse DNS in one report |
| External tools | `external-tools`, `setup-tools`, `nmap-audit`, `whois`, `exiftool` | Optional system utility discovery and bounded adapters |

## Verification status

The terminal HUD, command guides, multi-module workflows, external utility discovery, and bounded Nmap/WHOIS/ExifTool adapters have been committed. GitHub Actions must complete on the latest commit before this revision is described as fully CI-verified. A real Termux device smoke test is still required.

## External tools and workflows

- `assess-domain`: DNS, RDAP, DNSSEC record presence, SPF/DMARC observations, and TLS in one combined report.
- `assess-ip`: IP intelligence, RDAP, and reverse DNS in one combined report.
- `external-tools` and `setup-tools`: detect optional Nmap, WHOIS, ExifTool, jq, and OpenSSL and show platform-specific install guidance.
- `nmap-audit`: one-host conservative TCP inventory requiring an explicit authorization flag and exact confirmation phrase.
- `whois` and `exiftool`: bounded external adapters for public registration text and local file metadata.

Optional operating-system tools are not silently installed by the Python installer. The user reviews and runs the command from `jarvis-prime setup-tools`.

## Installation

Use the GitHub installer documented in README.md and docs/INSTALL.md. The installer creates a virtual environment and a `jarvis-prime` terminal launcher. A native Termux/Kali/Homebrew package has not been published.

## Safety and limitations

- Use active website checks only on systems you own or are explicitly authorized to assess.
- Website audit is bounded and is not an exploit scanner.
- IP geolocation is approximate network metadata, not a person's live location.
- DNSSEC record presence is not proof of signature validity.
- RDAP may be redacted, delayed, or inaccurate.
- Evidence hashes verify byte consistency, not provenance.
