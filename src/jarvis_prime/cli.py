"""Command line interface."""
from __future__ import annotations
import argparse
import json
from .database import Database
from .osint import dns_lookup

def main():
    parser = argparse.ArgumentParser(prog="jarvis-prime")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="initialize local database")
    init.add_argument("--db", default="data/jarvis_prime.db")
    doctor = sub.add_parser("doctor", help="check local core")
    doctor.add_argument("--db", default="data/jarvis_prime.db")
    dns = sub.add_parser("dns", help="passive DNS lookup")
    dns.add_argument("hostname")
    args = parser.parse_args()

    if args.command == "init":
        Database(args.db)
        print(f"Database initialized: {args.db}")
    elif args.command == "doctor":
        Database(args.db)
        print(json.dumps({"status": "ok", "database": args.db, "version": "0.3.0"}))
    elif args.command == "dns":
        try:
            print(json.dumps(dns_lookup(args.hostname), indent=2))
        except Exception as exc:
            parser.error(str(exc))

if __name__ == "__main__":
    main()
