"""Command line interface for JARVIS PRIME."""
from __future__ import annotations

import argparse
import json

from . import __version__
from .database import Database
from .evidence import register_evidence, verify_evidence
from .osint import dns_lookup


def _database_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default="data/jarvis_prime.db", help="SQLite database path")


def main() -> None:
    parser = argparse.ArgumentParser(prog="jarvis-prime")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="initialize local database")
    _database_argument(init)

    doctor = sub.add_parser("doctor", help="check local core")
    _database_argument(doctor)

    dns = sub.add_parser("dns", help="passive DNS address lookup")
    dns.add_argument("hostname")

    case_create = sub.add_parser("case-create", help="create an investigation case")
    case_create.add_argument("--title", required=True)
    case_create.add_argument("--notes", default="")
    _database_argument(case_create)

    case_list = sub.add_parser("case-list", help="list investigation cases")
    case_list.add_argument("--limit", type=int, default=100)
    _database_argument(case_list)

    record_add = sub.add_parser("record-add", help="add an intelligence record")
    record_add.add_argument("--kind", required=True)
    record_add.add_argument("--value", required=True)
    record_add.add_argument("--source", required=True)
    record_add.add_argument("--case-id", type=int)
    _database_argument(record_add)

    record_list = sub.add_parser("record-list", help="list intelligence records")
    record_list.add_argument("--limit", type=int, default=100)
    _database_argument(record_list)

    evidence_add = sub.add_parser("evidence-add", help="register a file by SHA-256")
    evidence_add.add_argument("path")
    evidence_add.add_argument("--case-id", type=int)
    _database_argument(evidence_add)

    evidence_verify = sub.add_parser("evidence-verify", help="verify a file against SHA-256")
    evidence_verify.add_argument("path")
    evidence_verify.add_argument("--sha256", required=True)

    args = parser.parse_args()

    try:
        if args.command == "dns":
            print(json.dumps(dns_lookup(args.hostname), indent=2))
            return
        if args.command == "evidence-verify":
            valid = verify_evidence(args.path, args.sha256)
            print(json.dumps({"valid": valid, "path": args.path}))
            if not valid:
                raise SystemExit(1)
            return

        db = Database(args.db)
        if args.command == "init":
            print(f"Database initialized: {args.db}")
        elif args.command == "doctor":
            print(json.dumps({"status": "ok", "database": args.db, "version": __version__}))
        elif args.command == "case-create":
            case_id = db.create_investigation(args.title, args.notes)
            print(json.dumps({"case_id": case_id, "title": args.title}))
        elif args.command == "case-list":
            print(json.dumps(db.list_investigations(args.limit), indent=2))
        elif args.command == "record-add":
            record_id = db.add_record(
                args.kind, args.value, args.source, investigation_id=args.case_id
            )
            print(json.dumps({"record_id": record_id}))
        elif args.command == "record-list":
            print(json.dumps(db.list_records(args.limit), indent=2))
        elif args.command == "evidence-add":
            item = register_evidence(db, args.path, args.case_id)
            print(json.dumps(item, indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
