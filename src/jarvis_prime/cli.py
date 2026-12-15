"""Command line interface for JARVIS PRIME."""
from __future__ import annotations
import argparse, json, os, sys
from pathlib import Path
from . import __version__
from .database import Database
from .evidence import register_evidence, verify_evidence
from .osint import dns_lookup
from .web_audit import audit_website
from .intelligence import dns_records, email_domain_check, image_metadata, ip_intelligence, tls_inspect, triage_indicator, reverse_dns_lookup, domain_mail_posture, dnssec_posture, rdap_lookup
from .engine import engine_status

def _dbarg(parser):
    parser.add_argument("--db", default="data/jarvis_prime.db", help="SQLite database path")

def _optional_status():
    status = {}
    for package in ("dns.resolver", "PIL"):
        try:
            __import__(package); status[package] = "available"
        except ImportError:
            status[package] = "not installed (install jarvis-prime[intel])"
    return status

def _banner():
    cyan, green, reset = "\033[96m", "\033[92m", "\033[0m"
    print(cyan + r"""
     ██╗ █████╗ ██████╗ ██╗   ██╗██╗███████╗
     ██║██╔══██╗██╔══██╗██║   ██║██║██╔════╝
     ██║███████║██████╔╝██║   ██║██║███████╗
██   ██║██╔══██║██╔══██╗╚██╗ ██╔╝██║╚════██║
╚█████╔╝██║  ██║██║  ██║ ╚████╔╝ ██║███████║
 ╚════╝ ╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝╚══════╝
                 P R I M E
""" + reset)
    print(cyan + " J.A.R.V.I.S. | SEC-OPS TERMINAL" + reset)
    print(green + " CORE: ONLINE | MODE: DEFENSIVE / PASSIVE-FIRST" + reset)
    print(cyan + " DNS | RDAP | TLS | WEB AUDIT | FORENSICS | CASES" + reset)
    print("─" * 64)


def interactive_menu():
    """Native terminal menu; dispatches only registered JARVIS commands."""
    actions = {
        "1": ("dns-records", "Domain"),
        "2": ("ip-info", "Public IP"),
        "3": ("rdap", "Domain or public IP"),
        "4": ("dnssec-check", "Domain"),
        "5": ("tls-check", "Hostname"),
        "6": ("reverse-dns", "Public IP"),
        "7": ("web-audit", "Authorized URL"),
        "8": ("email-check", "Email address"),
        "9": ("ioc-triage", "IP, domain, URL or SHA-256"),
        "10": ("metadata", "Local image path"),
        "11": ("case-list", None),
        "12": ("case-create", "Case title"),
        "13": ("record-list", None),
        "14": ("doctor", None),
        "15": ("modules", None),
        "16": ("serve", None),
    }
    while True:
        _banner()
        print(" [1] DNS & DOMAIN       [2] IP INTELLIGENCE")
        print(" [3] RDAP               [4] DNSSEC")
        print(" [5] TLS                [6] REVERSE DNS")
        print(" [7] WEBSITE AUDIT      [8] EMAIL CHECK")
        print(" [9] IOC TRIAGE         [10] IMAGE METADATA")
        print(" [11] CASE LIST         [12] CREATE CASE")
        print(" [13] RECORDS           [14] SYSTEM DOCTOR")
        print(" [15] TOOL MODULES      [16] LOCAL API (OPTIONAL)")
        print(" [0] EXIT")
        try:
            choice = input("\nJARVIS@SEC-OPS > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nJARVIS PRIME closed.")
            return
        if choice in ("0", "q", "quit", "exit"):
            print("JARVIS PRIME closed.")
            return
        if choice not in actions:
            print("Pilihan tidak dikenal.")
            continue
        command, prompt = actions[choice]
        args = [command]
        if prompt:
            try:
                value = input(f"{prompt}: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nDibatalkan.")
                continue
            if not value:
                print("Input kosong; dibatalkan.")
                continue
            if command == "case-create":
                args.extend(["--title", value, "--notes", input("Catatan (opsional): ").strip()])
            else:
                args.append(value)
        try:
            main(args)
        except (KeyboardInterrupt, EOFError):
            print("\nOperasi dibatalkan.")
        except SystemExit as exc:
            if exc.code not in (0, None):
                print(f"Perintah selesai dengan kode {exc.code}.")
        if choice == "16":
            return
        try:
            input("\nTekan Enter untuk kembali ke menu...")
        except (EOFError, KeyboardInterrupt):
            return


def main(argv=None):
    if argv is None and len(sys.argv) == 1:
        interactive_menu()
        return
    parser = argparse.ArgumentParser(prog="jarvis-prime")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="initialize local database"); _dbarg(init)
    doctor = sub.add_parser("doctor", help="check local core and optional modules"); _dbarg(doctor)
    sub.add_parser("modules", help="show registered core modules and readiness")
    sub.add_parser("menu", help="open interactive terminal menu")
    sub.add_parser("tools", help="list tools in the unified suite")
    dns = sub.add_parser("dns", help="passive A/AAAA lookup"); dns.add_argument("hostname")
    dnsx = sub.add_parser("dns-records", help="query A/AAAA/MX/NS/TXT/CNAME records"); dnsx.add_argument("hostname")
    ipinfo = sub.add_parser("ip-info", help="approximate public IP location and ASN"); ipinfo.add_argument("address")
    tls = sub.add_parser("tls-check", help="inspect one TLS certificate and handshake"); tls.add_argument("hostname"); tls.add_argument("--port", type=int, default=443)
    email = sub.add_parser("email-check", help="validate email syntax and domain MX only"); email.add_argument("address")
    posture = sub.add_parser("domain-posture", help="review public SPF and DMARC DNS policy"); posture.add_argument("hostname")
    ptr = sub.add_parser("reverse-dns", help="look up PTR for a public IP"); ptr.add_argument("address")
    dnssec = sub.add_parser("dnssec-check", help="check public DS/DNSKEY record presence"); dnssec.add_argument("hostname")
    rdap = sub.add_parser("rdap", help="look up public domain/IP registration data"); rdap.add_argument("value")
    metadata = sub.add_parser("metadata", help="read EXIF metadata from a local image"); metadata.add_argument("path")
    ioc = sub.add_parser("ioc-triage", help="normalize IP/domain/URL/SHA256 indicator"); ioc.add_argument("indicator")
    web = sub.add_parser("web-audit", help="low-impact authorized website configuration review"); web.add_argument("url"); web.add_argument("--output", help="write JSON report to this file")
    serve = sub.add_parser("serve", help="start local dashboard and API"); serve.add_argument("--host", default="127.0.0.1"); serve.add_argument("--port", type=int, default=8000)
    cc = sub.add_parser("case-create", help="create an investigation case"); cc.add_argument("--title", required=True); cc.add_argument("--notes", default=""); _dbarg(cc)
    cl = sub.add_parser("case-list", help="list investigation cases"); cl.add_argument("--limit", type=int, default=100); _dbarg(cl)
    ra = sub.add_parser("record-add", help="add an intelligence record"); ra.add_argument("--kind", required=True); ra.add_argument("--value", required=True); ra.add_argument("--source", required=True); ra.add_argument("--case-id", type=int); _dbarg(ra)
    rl = sub.add_parser("record-list", help="list intelligence records"); rl.add_argument("--limit", type=int, default=100); _dbarg(rl)
    ea = sub.add_parser("evidence-add", help="register a file by SHA-256"); ea.add_argument("path"); ea.add_argument("--case-id", type=int); _dbarg(ea)
    ev = sub.add_parser("evidence-verify", help="verify a file against SHA-256"); ev.add_argument("path"); ev.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    if args.command == "menu":
        interactive_menu(); return
    try:
        if args.command in ("modules", "tools"): result = engine_status()
        elif args.command == "dns": result = dns_lookup(args.hostname)
        elif args.command == "dns-records": result = dns_records(args.hostname)
        elif args.command == "ip-info": result = ip_intelligence(args.address)
        elif args.command == "tls-check": result = tls_inspect(args.hostname, args.port)
        elif args.command == "email-check": result = email_domain_check(args.address)
        elif args.command == "domain-posture": result = domain_mail_posture(args.hostname)
        elif args.command == "reverse-dns": result = reverse_dns_lookup(args.address)
        elif args.command == "dnssec-check": result = dnssec_posture(args.hostname)
        elif args.command == "rdap": result = rdap_lookup(args.value)
        elif args.command == "metadata": result = image_metadata(args.path)
        elif args.command == "ioc-triage": result = triage_indicator(args.indicator)
        elif args.command == "web-audit":
            result = audit_website(args.url)
            if args.output:
                output_path = Path(args.output).expanduser()
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
                result["report_saved_to"] = str(output_path.resolve())
        elif args.command == "serve":
            os.environ["JARVIS_PRIME_HOST"] = args.host; os.environ["JARVIS_PRIME_PORT"] = str(args.port)
            from .server import run
            run(); return
        elif args.command == "evidence-verify":
            valid = verify_evidence(args.path, args.sha256); print(json.dumps({"valid": valid, "path": args.path}))
            if not valid: raise SystemExit(1)
            return
        else:
            db = Database(args.db)
            if args.command == "init": print(f"Database initialized: {args.db}"); return
            if args.command == "doctor":
                print(json.dumps({"status":"ok","database":args.db,"version":__version__,"optional_modules":_optional_status()}, indent=2)); return
            if args.command == "case-create":
                case_id = db.create_investigation(args.title, args.notes); result = {"case_id":case_id,"title":args.title}
            elif args.command == "case-list": result = db.list_investigations(args.limit)
            elif args.command == "record-add": result = {"record_id":db.add_record(args.kind,args.value,args.source,investigation_id=args.case_id)}
            elif args.command == "record-list": result = db.list_records(args.limit)
            elif args.command == "evidence-add": result = register_evidence(db,args.path,args.case_id)
            else: return
        print(json.dumps(result, indent=2, default=str))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

if __name__ == "__main__":
    main()
