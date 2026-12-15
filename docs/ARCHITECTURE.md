# JARVIS PRIME Architecture

## Runtime
- Python 3.10+
- FastAPI and Uvicorn for the optional local dashboard/API
- SQLite for local case records, provenance, and audit events
- Standard-library IP parsing, DNS resolver, and SHA-256 evidence hashing

## Modules
- Core/database: local persistence and audit trail
- OSINT: passive DNS resolution and IPv4/IPv6 classification
- URL analysis: local URL parsing only; no remote fetch is performed
- Evidence: streaming SHA-256 registration and verification
- Web: local dashboard and JSON API

## Data integrity
Every intelligence record stores kind, value, source label, collection timestamp, and optional case link. Audit events are recorded for write operations. Evidence registration stores path, byte count, and SHA-256 digest.

## Security boundaries
The dashboard binds to 127.0.0.1 by default. Set JARVIS_PRIME_HOST=0.0.0.0 only in an appropriately protected environment. Do not expose the unauthenticated development dashboard directly to the public internet. No exploit, credential attack, stealth collection, or malware execution feature is included.

## API
- GET /api/status
- GET and POST /api/cases
- GET and POST /api/records
- GET /api/osint/dns?hostname=example.org
- GET /api/osint/ip?address=8.8.8.8
- GET /api/osint/url?url=https%3A%2F%2Fexample.org
- GET /api/audit
- Interactive API schema: /docs
