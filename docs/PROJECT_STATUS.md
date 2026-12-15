# JARVIS PRIME — Project Status

Last reviewed: 2026-12-15

## Repository

- Public repository: https://github.com/jokostoso09-droid/Jarvis-prime
- Default branch: main
- Primary installation route: GitHub installer (install.sh)
- Native Termux package repository entry: not published

## Implemented capabilities

| Capability | Implementation | Verification notes |
|---|---|---|
| Core module registry | Dependency-aware registry and status endpoint | Covered by unit tests and CI |
| CLI | init, doctor, modules, DNS, TLS, IP, email, metadata, IOC, website audit, cases and evidence | CI tests; device-specific runtime still needs user verification |
| Local dashboard | Responsive SEC-OPS UI and local FastAPI API | Source committed; dashboard routes depend on optional web extra |
| DNSSEC posture | Public DS/DNSKEY record presence only; no cryptographic chain validation | Unit-tested with mocked DNS data |
| RDAP registration | Public domain/IP registration data via rdap.org | Unit-tested with mocked provider response; network availability varies |
| DNS intelligence | A/AAAA/MX/NS/TXT/CNAME/CAA/DS/DNSKEY via dnspython | Requires optional intel dependencies and network DNS |
| TLS inspection | Public-address validation, one TLS inspection per resolved candidate, certificate details | Covered by tests for private-address rejection |
| Website audit | Bounded single-page configuration review, cookies, headers, CORS and JSON export | CI passed for the last audited source commit |
| IP geolocation | Approximate public IP network metadata via ipwho.is | External provider; may be unavailable or rate-limited |
| Email domain check | Syntax and MX configuration only | Does not prove mailbox existence or ownership |
| Image metadata | Local EXIF/GPS extraction | Requires Pillow; metadata may be absent or altered |
| IOC triage | IP/domain/URL/SHA-256 normalization | Reputation verdict deliberately NOT_CHECKED without provider |
| Evidence utilities | SHA-256 registration and verification | Hash consistency does not prove provenance |
| Case management | SQLite cases, records and audit trail | Local database |

## Latest verified CI

The source changes through commit 8e9ee1e79705c36de84f0bb9f7abc1ef0005719b completed the GitHub Actions test matrix successfully on Python 3.10, 3.11 and 3.12.

Documentation and repository-branding commits are newer than that tested source commit. Their CI runs must complete before treating the current HEAD as CI-verified.

CI history: https://github.com/jokostoso09-droid/Jarvis-prime/actions

## Remaining validation

- Confirm the latest documentation commits complete CI.
- Perform a real installation and dashboard smoke test on Termux/Android ARM64.
- Add automated API integration tests for all dashboard endpoints.
- Continue improving report formats and case/evidence linkage.
- Add DNSSEC posture checks with reliable resolver semantics and tests.
- Add provider-backed RDAP/WHOIS lookups with attribution, rate limits and clear privacy limits.
- Add threat-intelligence provider integrations only with explicit source attribution, API-key handling and clear coverage limits.
- Consider a native Termux package only after a maintained package recipe/repository and update process exist.

## New tools added in current development batch

- `jarvis-prime domain-posture example.org`: reads public TXT records at the domain and `_dmarc` name, summarizes SPF/DMARC presence and parsed DMARC policy. It does not send email or prove policy correctness.
- `jarvis-prime reverse-dns 8.8.8.8`: looks up PTR for a public IP. PTR is not proof of ownership or identity.
- Dashboard Domain module now includes SPF/DMARC posture; Network module accepts `ptr:8.8.8.8` for reverse lookup.

CAA records are included in `dns-records`; the SPF/DMARC and reverse-DNS tools are covered by the automated test suite. Current CI verification: 32 tests passed on Python 3.10, 3.11 and 3.12.

## Honest status policy

A module is not described as complete merely because it appears in the menu. Mark it ready only when its implementation exists, dependencies are detected, errors are handled, and tests cover its behavior. Provider-backed information must identify its source and timestamp. Unsupported operations must say so explicitly.


## Current development batch — DNSSEC and RDAP

- `jarvis-prime dnssec-check example.org`: observes public DS and DNSKEY records. It does not perform cryptographic DNSSEC validation.
- `jarvis-prime rdap example.org` and `jarvis-prime rdap 8.8.8.8`: queries public registration data through rdap.org with a bounded 1 MiB response limit.
- API endpoints: `/api/osint/dnssec?hostname=example.org` and `/api/osint/rdap?value=example.org`.
- Automated tests cover valid data, malformed input, private IP rejection, and oversized provider responses. Awaiting CI for this commit batch.
