"""Command line interface for JARVIS PRIME."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from . import __version__
from .database import Database
from .evidence import register_evidence, verify_evidence
from .osint import dns_lookup
from .web_audit import audit_website
from .intelligence import dns_records, email_domain_check, image_metadata, ip_intelligence, tls_inspect, triage_indicator, reverse_dns_lookup, domain_mail_posture, dnssec_posture, rdap_lookup
from .engine import engine_status
from .integrations import tool_catalog, install_hints, install_optional_tools, nmap_single_host_audit, whois_lookup, exiftool_metadata
from .workflows import assess_domain, assess_ip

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

GUIDES = {
    "dns": ("Lookup DNS dasar A/AAAA.", "jarvis-prime dns example.org"),
    "dns-records": ("Lookup A, AAAA, MX, NS, TXT, CNAME, CAA, DS, DNSKEY.", "jarvis-prime dns-records example.org"),
    "ip-info": ("Informasi jaringan IP publik dan perkiraan lokasi/ASN; bukan lokasi orang.", "jarvis-prime ip-info 8.8.8.8"),
    "rdap": ("Data registrasi domain atau IP publik dari RDAP.", "jarvis-prime rdap example.org"),
    "dnssec-check": ("Melihat keberadaan DS/DNSKEY; bukan validasi kriptografi DNSSEC.", "jarvis-prime dnssec-check example.org"),
    "domain-posture": ("Melihat indikasi konfigurasi SPF dan DMARC dari DNS TXT.", "jarvis-prime domain-posture example.org"),
    "tls-check": ("Memeriksa sertifikat dan satu TLS handshake.", "jarvis-prime tls-check example.org"),
    "reverse-dns": ("Lookup PTR untuk IP publik.", "jarvis-prime reverse-dns 8.8.8.8"),
    "web-audit": ("Audit konfigurasi dasar satu halaman pada website yang diizinkan; satu GET terbatas, tanpa crawl/eksploit.", "jarvis-prime web-audit https://example.org --output reports/audit.json"),
    "email-check": ("Memeriksa sintaks email dan MX domain; tidak memeriksa mailbox.", "jarvis-prime email-check analyst@example.org"),
    "ioc-triage": ("Normalisasi IP, domain, URL, atau SHA-256; tidak memberi verdict reputasi.", "jarvis-prime ioc-triage 8.8.8.8"),
    "metadata": ("Membaca EXIF metadata file gambar lokal.", "jarvis-prime metadata ./foto.jpg"),
    "case-create": ("Membuat kasus investigasi lokal.", 'jarvis-prime case-create --title "Audit Lab" --notes "Scope berizin"'),
    "case-list": ("Menampilkan daftar kasus lokal.", "jarvis-prime case-list"),
    "record-add": ("Menyimpan catatan intelijen dan sumbernya.", "jarvis-prime record-add --kind domain --value example.org --source manual --case-id 1"),
    "record-list": ("Menampilkan catatan intelijen tersimpan.", "jarvis-prime record-list"),
    "evidence-add": ("Mendaftarkan file bukti lokal dengan hash SHA-256.", "jarvis-prime evidence-add ./evidence.bin --case-id 1"),
    "evidence-verify": ("Membandingkan file dengan hash SHA-256 yang diharapkan.", "jarvis-prime evidence-verify ./evidence.bin --sha256 HASH"),
    "doctor": ("Memeriksa database dan dependensi opsional.", "jarvis-prime doctor"),
    "modules": ("Menampilkan katalog modul internal dan kesiapan dependensinya.", "jarvis-prime modules"),
    "assess-domain": ("Menjalankan DNS, RDAP, DNSSEC, SPF/DMARC dan TLS dalam satu workflow.", "jarvis-prime assess-domain example.org"),
    "assess-ip": ("Menggabungkan IP intelligence, RDAP dan reverse DNS.", "jarvis-prime assess-ip 8.8.8.8"),
    "external-tools": ("Memeriksa program eksternal yang terdeteksi di sistem.", "jarvis-prime external-tools"),
    "setup-tools": ("Menampilkan perintah instalasi utilitas eksternal opsional.", "jarvis-prime setup-tools"),
    "setup-tools-install": ("Memasang paket opsional setelah konfirmasi eksplisit.", 'jarvis-prime setup-tools --install --confirm-install "INSTALL OPTIONAL TOOLS"'),
    "nmap-audit": ("Inventaris satu host dengan profil Nmap konservatif dan izin eksplisit.", 'jarvis-prime nmap-audit 192.0.2.10 --authorized --confirm "I OWN OR AM AUTHORIZED"'),
    "whois": ("Lookup WHOIS domain/IP publik menggunakan utilitas sistem.", "jarvis-prime whois example.org"),
    "exiftool": ("Ekstraksi metadata file lokal menggunakan ExifTool.", "jarvis-prime exiftool ./photo.jpg"),
}

def print_guide(tool=None):
    if tool:
        key = tool.strip().lower()
        if key not in GUIDES:
            print(f"Tool tidak dikenal: {tool}")
            print("Gunakan: jarvis-prime guide")
            return
        description, example = GUIDES[key]
        print(f"\nJARVIS PRIME // PANDUAN {key.upper()}")
        print(f"FUNGSI : {description}")
        print(f"CONTOH : {example}")
        print(f"BANTUAN: jarvis-prime {key} --help\n")
        return
    print("\nJARVIS PRIME // QUICK COMMAND GUIDE")
    print("Gunakan 'jarvis-prime <perintah> --help' untuk opsi lengkap.")
    for key, (description, example) in GUIDES.items():
        print(f"\n{key}\n  {description}\n  $ {example}")
    print("\nGunakan hanya target dan sistem yang Anda miliki atau diizinkan.\n")

def _banner():
    cyan, green, reset = "\033[96m", "\033[92m", "\033[0m"
    print(cyan + r"""
╔══════════════════════════════════════════════════════════════╗
║  ██╗ █████╗ ██████╗ ██╗   ██╗██╗███████╗                    ║
║  ██║██╔══██╗██╔══██╗██║   ██║██║██╔════╝                    ║
║  ██║███████║██████╔╝██║   ██║██║███████╗                    ║
║  ██   ██║██╔══██║██╔══██╗╚██╗ ██╔╝██║╚════██║               ║
║  ╚█████╔╝██║  ██║██║  ██║ ╚████╔╝ ██║███████║               ║
║   ╚════╝ ╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝╚══════╝               ║
║                    P R I M E                                 ║
╚══════════════════════════════════════════════════════════════╝
""" + reset)
    print(cyan + "  SEC-OPS TERMINAL  " + green + "● CORE READY" + reset)
    print("  OSINT | NETWORK | WEB AUDIT | FORENSICS | CASEWORK")
    print("─" * 64)

def interactive_menu():
    """Native terminal interface; each action maps to a real CLI command."""
    actions = {
        "1": ("dns-records", "Domain", "example.org"),
        "2": ("ip-info", "Public IP", "8.8.8.8"),
        "3": ("rdap", "Domain or public IP", "example.org"),
        "4": ("dnssec-check", "Domain", "example.org"),
        "5": ("tls-check", "Hostname", "example.org"),
        "6": ("reverse-dns", "Public IP", "8.8.8.8"),
        "7": ("web-audit", "Authorized website URL", "https://example.org"),
        "8": ("email-check", "Email address", "analyst@example.org"),
        "9": ("ioc-triage", "IP, domain, URL or SHA-256", "8.8.8.8"),
        "10": ("metadata", "Local image path", "./photo.jpg"),
        "11": ("case-list", None, None),
        "12": ("case-create", "Case title", "Authorized lab review"),
        "13": ("record-list", None, None),
        "14": ("doctor", None, None),
        "15": ("modules", None, None),
        "16": ("domain-posture", "Domain", "example.org"),
        "17": ("evidence-add", "Local evidence file path", "./evidence.bin"),
        "18": ("evidence-verify", "Local file path", "./evidence.bin"),
        "19": ("record-add", "Record kind", "domain"),
        "20": ("assess-domain", "Domain", "example.org"),
        "21": ("assess-ip", "IP address", "8.8.8.8"),
        "22": ("external-tools", None, None),
        "23": ("setup-tools", None, None),
        "24": ("nmap-audit", "Authorized single host", "192.0.2.10"),
        "25": ("whois", "Public domain or IP", "example.org"),
        "26": ("exiftool", "Local file path", "./photo.jpg"),
        "27": ("setup-tools-install", None, None),
    }
    while True:
        _banner()
        print("  [01] DNS RECORDS       [02] IP INTELLIGENCE")
        print("  [03] RDAP              [04] DNSSEC POSTURE")
        print("  [05] TLS INSPECTOR     [06] REVERSE DNS")
        print("  [07] WEBSITE AUDIT     [08] EMAIL CHECK")
        print("  [09] IOC TRIAGE        [10] IMAGE METADATA")
        print("  [11] CASE LIST         [12] CREATE CASE")
        print("  [13] RECORD LIST       [14] SYSTEM DOCTOR")
        print("  [15] MODULE CATALOG    [16] SPF / DMARC")
        print("  [17] REGISTER EVIDENCE [18] VERIFY HASH")
        print("  [19] ADD INTEL RECORD   [20] DOMAIN WORKFLOW")
        print("  [21] IP WORKFLOW        [22] EXTERNAL TOOLS")
        print("  [23] TOOL INSTALL HINTS [24] NMAP (AUTHORIZED)")
        print("  [25] WHOIS LOOKUP       [26] EXIFTOOL METADATA")
        print("  [27] INSTALL OPTIONAL TOOLS (CONFIRM)")
        print("  [H] COMMAND GUIDE")
        print("  [0] EXIT")
        try:
            choice = input("\nJARVIS@SEC-OPS > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nJARVIS PRIME closed.")
            return
        if choice in ("0", "q", "quit", "exit"):
            print("JARVIS PRIME closed.")
            return
        if choice in ("h", "help", "?"):
            print_guide()
            try: input("Tekan Enter untuk kembali...")
            except (EOFError, KeyboardInterrupt): return
            continue
        if choice not in actions:
            print("Pilihan tidak dikenal. Ketik H untuk panduan.")
            continue
        command, prompt, example = actions[choice]
        print_guide(command)
        args = [command]
        if command == "setup-tools-install":
            try:
                approval = input("Type INSTALL OPTIONAL TOOLS: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nDibatalkan.")
                continue
            args = ["setup-tools", "--install", "--confirm-install", approval]
        elif command == "nmap-audit":
            try:
                value = input(f"{prompt} [{example}]: ").strip() or example
                approval = input('Ketik "I OWN OR AM AUTHORIZED" untuk lanjut: ').strip()
            except (EOFError, KeyboardInterrupt):
                print("\nDibatalkan.")
                continue
            args.extend([value, "--authorized", "--confirm", approval])
        elif command == "evidence-verify":
            try:
                path = input("Local file path [./evidence.bin]: ").strip() or "./evidence.bin"
                digest = input("Expected SHA-256: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nDibatalkan.")
                continue
            if not digest:
                print("SHA-256 wajib diisi.")
                continue
            args.extend([path, "--sha256", digest])
        elif command == "record-add":
            try:
                kind = input("Record kind [domain]: ").strip() or "domain"
                value = input("Value: ").strip()
                source = input("Source/provenance [manual]: ").strip() or "manual"
                case_id = input("Case ID (opsional): ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nDibatalkan.")
                continue
            if not value:
                print("Value wajib diisi.")
                continue
            args.extend(["--kind", kind, "--value", value, "--source", source])
            if case_id:
                args.extend(["--case-id", case_id])
        elif prompt:
            try:
                value = input(f"{prompt} [{example}]: ").strip() or example
            except (EOFError, KeyboardInterrupt):
                print("\nDibatalkan.")
                continue
            if command == "case-create":
                notes = input("Catatan kasus (opsional): ").strip()
                args.extend(["--title", value, "--notes", notes])
            else:
                args.append(value)
        try:
            main(args)
        except (KeyboardInterrupt, EOFError):
            print("\nOperasi dibatalkan.")
        except SystemExit as exc:
            if exc.code not in (0, None):
                print(f"Perintah selesai dengan kode {exc.code}.")
        try:
            input("\nTekan Enter untuk kembali ke menu...")
        except (EOFError, KeyboardInterrupt):
            return


def _print_result(result):
    """Render concise workflow/tool summaries before the full structured data."""
    cyan, green, yellow, reset = "\033[96m", "\033[92m", "\033[93m", "\033[0m"
    if isinstance(result, dict) and "external_tools" in result and "modules" not in result:
        print(cyan + "\nJARVIS PRIME // EXTERNAL TOOL STATUS" + reset)
        for tool in result["external_tools"]:
            state = green + "READY" + reset if tool["installed"] else yellow + "NOT INSTALLED" + reset
            print(f"  {tool['key']:<12} {state:<22} {tool['purpose']}")
        return
    if isinstance(result, dict) and "install_command" in result:
        print(cyan + "\nJARVIS PRIME // OPTIONAL TOOL INSTALLER" + reset)
        for tool in result["tools"]:
            print(f"  [{'x' if tool['installed'] else ' '}] {tool['key']}")
        print("\nPerintah untuk platform ini:\n" + green + result["install_command"] + reset)
        print("\nJalankan perintah tersebut sendiri setelah memeriksa paket yang akan dipasang.")
        return
    if isinstance(result, dict) and "workflow" in result:
        state = green + result["status"] + reset if result["status"] == "COMPLETED" else yellow + result["status"] + reset
        print(cyan + f"\nJARVIS PRIME // {result['workflow'].upper()}" + reset)
        print(f"  TARGET : {result['target']}")
        print(f"  STATUS : {state}")
        print("  MODULES:")
        for name in result.get("modules_run", []):
            if name in result.get("errors", {}):
                print(f"    [WARN] {name}: {result['errors'][name].get('error', 'unavailable')}")
            else:
                print(f"    [ OK ] {name}")
        print("\n  RINGKASAN DETAIL")
    print(cyan + "\nJARVIS PRIME // RESULT" + reset)
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))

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
    guide = sub.add_parser("guide", help="show command usage and examples")
    guide.add_argument("tool", nargs="?", help="optional command name")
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
    cc = sub.add_parser("case-create", help="create an investigation case"); cc.add_argument("--title", required=True); cc.add_argument("--notes", default=""); _dbarg(cc)
    cl = sub.add_parser("case-list", help="list investigation cases"); cl.add_argument("--limit", type=int, default=100); _dbarg(cl)
    ra = sub.add_parser("record-add", help="add an intelligence record"); ra.add_argument("--kind", required=True); ra.add_argument("--value", required=True); ra.add_argument("--source", required=True); ra.add_argument("--case-id", type=int); _dbarg(ra)
    rl = sub.add_parser("record-list", help="list intelligence records"); rl.add_argument("--limit", type=int, default=100); _dbarg(rl)
    ea = sub.add_parser("evidence-add", help="register a file by SHA-256"); ea.add_argument("path"); ea.add_argument("--case-id", type=int); _dbarg(ea)
    ev = sub.add_parser("evidence-verify", help="verify a file against SHA-256"); ev.add_argument("path"); ev.add_argument("--sha256", required=True)
    ad = sub.add_parser("assess-domain", help="run DNS, RDAP, DNSSEC, mail and TLS modules together"); ad.add_argument("domain")
    ai = sub.add_parser("assess-ip", help="run IP intelligence, RDAP and reverse DNS together"); ai.add_argument("address")
    sub.add_parser("external-tools", help="show detected optional external utilities")
    setup = sub.add_parser("setup-tools", help="show or install optional external utilities")
    setup.add_argument("--install", action="store_true", help="install optional packages using the system package manager")
    setup.add_argument("--confirm-install", default="", help="must equal INSTALL OPTIONAL TOOLS")
    na = sub.add_parser("nmap-audit", help="conservative single-host Nmap inventory; authorized targets only"); na.add_argument("target"); na.add_argument("--authorized", action="store_true", help="confirm you have permission"); na.add_argument("--confirm", default="", help="must equal I OWN OR AM AUTHORIZED")
    wh = sub.add_parser("whois", help="bounded WHOIS lookup for a public domain or IP"); wh.add_argument("value")
    ex = sub.add_parser("exiftool", help="extract metadata from one local file using ExifTool"); ex.add_argument("path")
    args = parser.parse_args(argv)
    if args.command == "menu":
        interactive_menu(); return
    if args.command == "guide":
        print_guide(args.tool); return
    try:
        if args.command in ("modules", "tools"): result = engine_status()
        elif args.command == "external-tools": result = {"external_tools": tool_catalog()}
        elif args.command == "setup-tools": result = install_optional_tools(args.confirm_install) if args.install else install_hints()
        elif args.command == "assess-domain": result = assess_domain(args.domain)
        elif args.command == "assess-ip": result = assess_ip(args.address)
        elif args.command == "nmap-audit": result = nmap_single_host_audit(args.target, args.authorized, args.confirm)
        elif args.command == "whois": result = whois_lookup(args.value)
        elif args.command == "exiftool": result = exiftool_metadata(args.path)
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
        _print_result(result)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

if __name__ == "__main__":
    main()
