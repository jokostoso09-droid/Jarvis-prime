# Security Policy

## Supported use

JARVIS PRIME is intended for defensive cybersecurity education, passive public-data research, local digital forensics, and explicitly authorized website configuration reviews.

## Scope and safety controls

- Website audit performs one bounded HTTP GET, does not crawl, does not follow redirects, does not submit forms, and does not attempt exploitation.
- TLS inspection performs one handshake and only accepts hostnames resolving to globally routable addresses.
- IP geolocation is approximate network registration data, not precise person/device tracking.
- Email checks validate syntax and public MX configuration only; they do not probe mailboxes.
- IOC triage normalizes indicators. Unless a threat-intelligence provider is explicitly configured, reputation is marked NOT_CHECKED.
- Local evidence hashing records content digests; a digest does not establish chain of custody or provenance by itself.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting feature if it is enabled for this repository. Otherwise, open a minimal issue asking for a private contact route before sharing sensitive details.

Do not include live credentials, access tokens, private evidence, personal data, or exploitable payloads in public issues.

## Out of scope

Credential theft, password spraying, brute force, stealth scanning, exploit automation, malware, persistence, evasion, and unauthorized data extraction are outside the project's purpose.

- The unified CLI runs locally in the terminal; API keys are loaded from a local .env file and must never be committed.
- Nmap is restricted to a single explicitly authorized host and a conservative top-100 TCP service inventory.
- Directory discovery is separately gated by an explicit authorization confirmation.
- Malware samples are never executed by the forensics module; YARA rules must be supplied by the operator.
