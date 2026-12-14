# JARVIS PRIME

Modular toolkit for **authorized defensive investigations**, passive OSINT, and digital-evidence integrity.

## Current capabilities

- SQLite investigation cases with source provenance and audit events.
- Intelligence records linked to investigation cases.
- Evidence registration using streaming SHA-256 hashing and later integrity verification.
- Passive IP classification (IPv4/IPv6) and DNS address lookup.
- CLI commands for case management, records, evidence, and health checks.
- GitHub Actions CI for Python 3.10, 3.11, and 3.12.

The project does not perform port scanning, password attacks, authentication attempts, exploitation, or covert collection.

## Requirements

- Python 3.10 or newer
- Internet access for DNS lookups and installing packages

## Install from source

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

On Windows PowerShell, activate with `.venv\\Scripts\\Activate.ps1`.

## Quick start

Initialize and check the local database:

```bash
jarvis-prime init
jarvis-prime doctor
```

Create an investigation case and attach an intelligence record:

```bash
jarvis-prime case-create --title "Authorized review" --notes "Approved scope"
jarvis-prime record-add --kind domain --value example.org --source analyst-note --case-id 1
jarvis-prime case-list
jarvis-prime record-list
```

Register a local evidence file and verify its integrity:

```bash
jarvis-prime evidence-add ./evidence/sample.bin --case-id 1
jarvis-prime evidence-verify ./evidence/sample.bin --sha256 YOUR_SHA256
```

Run a passive DNS address lookup:

```bash
jarvis-prime dns example.org
```

Run tests:

```bash
python -m pytest -q
```

## Python API example

```python
from jarvis_prime.database import Database
from jarvis_prime.evidence import register_evidence, verify_evidence

db = Database("data/case.db")
case_id = db.create_investigation("Authorized review", "Scope approved")
record_id = db.add_record(
    "domain", "example.org", "analyst-note", investigation_id=case_id
)
evidence = register_evidence(db, "evidence/sample.bin", case_id)
assert verify_evidence("evidence/sample.bin", evidence["sha256"])
print({"case_id": case_id, "record_id": record_id, "evidence": evidence})
```

## CI

Every push to `main`, pull request to `main`, or manual workflow dispatch runs:

1. Python environment setup.
2. Package installation.
3. Source compilation.
4. Pytest suite.
5. CLI database health check.

See the [Actions page](https://github.com/jokostoso09-droid/Jarvis-prime/actions) for actual run results. A workflow being present does not mean its tests have passed; check the run status.

## Responsible use

Use only on systems, data, and evidence you own or are explicitly authorized to examine. Respect privacy, applicable law, and the defined investigation scope.
