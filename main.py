#!/usr/bin/env python3
"""JARVIS PRIME unified terminal application."""
from __future__ import annotations
import argparse, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if str(ROOT) not in sys.path: sys.path.insert(0,str(ROOT))
SRC=ROOT/"src"
if str(SRC) not in sys.path: sys.path.insert(0,str(SRC))
def dependencies():
    missing=[]
    for module,package in (("rich","rich"),("requests","requests"),("psutil","psutil")):
        try: __import__(module)
        except ImportError: missing.append(package)
    return missing
def _imports():
    from rich.prompt import Prompt,Confirm
    from core.ui import console,header,menu,tool_matrix
    from core.database import Database
    from core.installer import scan_tools,install_missing_tool
    from core.exporter import export_sessions
    from modules.network_recon import dns_lookup,nmap_service_scan,whois_lookup,traceroute
    from modules.web_audit import header_audit,tls_inspect,whatweb,directory_check
    from modules.osint_engine import username_search,email_check,image_metadata
    from modules.threat_intel import nvd_cve_search,cisa_kev_check,virustotal_lookup,shodan_ip_lookup
    from modules.forensics import analyze_file,pcap_summary
    return locals()
def health_check():
    missing=dependencies()
    if missing:
        print("DEPENDENCY MISSING: "+", ".join(missing))
        print("Run: python3 -m pip install -r requirements.txt"); return 2
    from core.database import Database
    from core.installer import scan_tools
    db=Database(); status=scan_tools(db)
    print("JARVIS PRIME SYSTEM CHECK")
    print("Database: READY (SQLite WAL)")
    print(f"Binary tools ready: {sum(x['status']=='READY' for x in status['binaries'].values())}/{len(status['binaries'])}")
    print(f"Python libraries ready: {sum(x['status']=='READY' for x in status['python'].values())}/{len(status['python'])}")
    print(f"Database: {db.path}"); return 0
def run_menu():
    d=_imports()
    from core.ui import console,header,menu,tool_matrix
    from core.database import Database
    from core.installer import scan_tools,install_missing_tool
    from core.exporter import export_sessions
    from rich.prompt import Prompt,Confirm
    db=Database()
    while True:
        try:
            header(); choice=menu()
            if choice=="0":
                console.print("[cyan]JARVIS PRIME offline. Sampai jumpa.[/cyan]"); return 0
            if choice=="6":
                status=scan_tools(db); tool_matrix(status)
                if Confirm.ask("Pasang salah satu tool yang MISSING?",default=False):
                    name=Prompt.ask("Nama tool persis sesuai matriks")
                    console.print_json(data=install_missing_tool(name)); scan_tools(db)
            elif choice=="7":
                paths=export_sessions(db)
                console.print("[green]Export dibuat:[/green] "+", ".join(str(p) for p in paths))
            elif choice=="1":
                target=Prompt.ask("Hostname/IP")
                action=Prompt.ask("Aksi",choices=["dns","whois","traceroute","nmap"],default="dns")
                if action=="dns": d["dns_lookup"](target)
                elif action=="whois": d["whois_lookup"](target)
                elif action=="traceroute": d["traceroute"](target)
                elif Confirm.ask("Saya memiliki izin tertulis untuk memeriksa SATU host ini?",default=False):
                    d["nmap_service_scan"](target,True,"I OWN OR AM AUTHORIZED")
            elif choice=="2":
                url=Prompt.ask("URL website")
                action=Prompt.ask("Aksi",choices=["headers","tls","whatweb","directory"],default="headers")
                if action=="headers": d["header_audit"](url)
                elif action=="tls": d["tls_inspect"](url)
                elif action=="whatweb": d["whatweb"](url)
                elif Confirm.ask("Saya memiliki izin menguji endpoint website ini?",default=False):
                    wordlist=Prompt.ask("Path wordlist lokal")
                    tool=Prompt.ask("Tool",choices=["gobuster","ffuf"],default="gobuster")
                    d["directory_check"](url,wordlist,tool,True,"I OWN OR AM AUTHORIZED")
            elif choice=="3":
                action=Prompt.ask("OSINT action",choices=["username","email","metadata"],default="username")
                value=Prompt.ask({"username":"Username","email":"Email","metadata":"Local image path"}[action])
                if action=="username": d["username_search"](value,Prompt.ask("Engine",choices=["sherlock","maigret"],default="sherlock"))
                elif action=="email": d["email_check"](value)
                else: d["image_metadata"](value)
            elif choice=="4":
                action=Prompt.ask("Threat intel",choices=["nvd","kev","virustotal","shodan"],default="nvd")
                value=Prompt.ask("CVE, keyword, public IP, or file hash")
                if action=="nvd": d["nvd_cve_search"](value)
                elif action=="kev": d["cisa_kev_check"](value)
                elif action=="virustotal": d["virustotal_lookup"](value)
                else: d["shodan_ip_lookup"](value)
            elif choice=="5":
                action=Prompt.ask("Forensics",choices=["file","pcap"],default="file")
                path=Prompt.ask("Path file lokal")
                if action=="file": d["analyze_file"](path,Prompt.ask("Path YARA rules (kosong jika tidak ada)",default="") or None)
                else: d["pcap_summary"](path)
        except KeyboardInterrupt: console.print("\n[yellow]Operasi dibatalkan.[/yellow]")
        except EOFError: console.print("\n[cyan]JARVIS PRIME closed.[/cyan]"); return 0
        except Exception as exc: console.print(f"[bold red]ERROR[/bold red] {type(exc).__name__}: {exc}")
        try: Prompt.ask("Enter untuk kembali",default="")
        except (KeyboardInterrupt,EOFError): return 0
def build_parser():
    parser=argparse.ArgumentParser(prog="jarvis",description="JARVIS PRIME — unified security and forensics CLI")
    parser.add_argument("--check",action="store_true",help="check dependencies, tools and SQLite database")
    parser.add_argument("--install-all",action="store_true",help="run cross-platform full package installer")
    sub=parser.add_subparsers(dest="command")
    scan=sub.add_parser("scan",help="Nmap service inventory of one authorized host")
    scan.add_argument("target"); scan.add_argument("--authorized",action="store_true"); scan.add_argument("--confirm",default="")
    osint=sub.add_parser("osint",help="search public username profiles")
    osint.add_argument("username"); osint.add_argument("--engine",choices=["sherlock","maigret"],default="sherlock")
    web=sub.add_parser("web-audit",help="single-page HTTP headers and TLS checks"); web.add_argument("url")
    forensic=sub.add_parser("forensics",help="hash and scan a local file"); forensic.add_argument("path"); forensic.add_argument("--yara-rules")
    cve=sub.add_parser("cve",help="search NIST NVD CVE database"); cve.add_argument("keyword")
    domain=sub.add_parser("assess-domain",help="combine passive DNS, RDAP, DNSSEC, mail posture and TLS")
    domain.add_argument("target")
    ip=sub.add_parser("assess-ip",help="combine public IP intelligence, RDAP and reverse DNS")
    ip.add_argument("target")
    export=sub.add_parser("export",help="export saved scan sessions to JSON, Markdown and HTML")
    export.add_argument("--directory",default="exports")
    return parser
def main(argv=None):
    args=build_parser().parse_args(argv)
    if args.check: return health_check()
    if args.install_all: return subprocess.run(["bash",str(ROOT/"scripts"/"install_full_packages.sh")],check=False).returncode
    if args.command is None: return run_menu()
    if dependencies():
        print("Missing Python dependencies: "+", ".join(dependencies()),file=sys.stderr); return 2
    d=_imports()
    try:
        from rich.console import Console
        from core.database import Database
        from core.exporter import export_sessions
        if args.command=="scan":
            result=d["nmap_service_scan"](args.target,args.authorized,args.confirm)
        elif args.command=="osint":
            result=d["username_search"](args.username,args.engine)
        elif args.command=="web-audit":
            result={"headers":d["header_audit"](args.url),"tls":d["tls_inspect"](args.url)}
        elif args.command=="forensics":
            result=d["analyze_file"](args.path,args.yara_rules)
        elif args.command=="cve":
            result=d["nvd_cve_search"](args.keyword)
        elif args.command in ("assess-domain","assess-ip"):
            from jarvis_prime.workflows import assess_domain, assess_ip
            result=assess_domain(args.target) if args.command=="assess-domain" else assess_ip(args.target)
        elif args.command=="export":
            paths=export_sessions(Database(),args.directory)
            print("Export dibuat: "+", ".join(str(path) for path in paths))
            return 0
        else:
            return 2
        db=Database()
        target=getattr(args,"target",None) or getattr(args,"url",None) or getattr(args,"path",None) or getattr(args,"keyword",None) or getattr(args,"username",None) or "unknown"
        db.save_session(args.command,target,"SUCCESS",__import__("json").dumps(result,ensure_ascii=False,default=str),result)
        Console().print_json(data=result)
        return 0
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}",file=sys.stderr)
        return 1
if __name__=="__main__": raise SystemExit(main())
