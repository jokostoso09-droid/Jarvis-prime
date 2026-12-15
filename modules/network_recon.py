"""Network diagnostics: bounded single-host Nmap, DNS, WHOIS and traceroute."""
from __future__ import annotations
import ipaddress, json, re, shutil, socket, subprocess, xml.etree.ElementTree as ET
from pathlib import Path
from core.database import Database
from core.ui import console, Table

def _host(value: str) -> str:
    value=value.strip().rstrip(".")
    if not value or len(value)>253 or any(c in value for c in "/ @"):
        raise ValueError("Target harus satu hostname/IP, bukan URL atau daftar target.")
    try: return ipaddress.ip_address(value).compressed
    except ValueError:
        try: host=value.encode("idna").decode("ascii").lower()
        except UnicodeError as exc: raise ValueError("Hostname tidak valid.") from exc
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",host):
            raise ValueError("Hostname tidak valid.")
        return host

def _run(module,target,cmd,timeout=90):
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout)
    raw=(p.stdout or "")+("\n"+p.stderr if p.stderr else "")
    parsed={"command":cmd,"returncode":p.returncode}
    sid=Database().save_session(module,target,"SUCCESS" if p.returncode==0 else "FAILED",raw,parsed)
    console.print(f"[cyan]Session #{sid}[/cyan] [green]exit={p.returncode}[/green]" if p.returncode==0 else f"[red]Command gagal ({p.returncode})[/red]")
    if raw: console.print(raw[-12000:])
    return {"session_id":sid,**parsed,"raw_output":raw}

def dns_lookup(target: str, record_types=("A","AAAA","MX","NS","TXT","CAA")):
    host=_host(target); result={}
    try:
        import dns.resolver
        for kind in record_types:
            try: result[kind]=[r.to_text() for r in dns.resolver.resolve(host,kind,lifetime=4)]
            except Exception as exc: result[kind]={"error":str(exc)}
    except ImportError:
        result["A"]=[]
        try: result["A"]=[x[4][0] for x in socket.getaddrinfo(host,None)]
        except OSError as exc: result["A"]={"error":str(exc)}
    raw=json.dumps(result,ensure_ascii=False,indent=2)
    sid=Database().save_session("dns",host,"COMPLETED",raw,result)
    table=Table(title=f"DNS {host}"); table.add_column("Record"); table.add_column("Values")
    for k,v in result.items(): table.add_row(k,json.dumps(v,ensure_ascii=False))
    console.print(table)
    return {"session_id":sid,"target":host,"records":result}

def nmap_service_scan(target: str, authorized: bool=False, confirmation: str=""):
    host=_host(target)
    if not authorized or confirmation!="I OWN OR AM AUTHORIZED":
        raise PermissionError('Nmap membutuhkan --authorized dan --confirm "I OWN OR AM AUTHORIZED".')
    binary=shutil.which("nmap")
    if not binary: raise FileNotFoundError("nmap belum terpasang.")
    cmd=[binary,"-sV","-T3","--top-ports","100","--max-retries","1","--host-timeout","90s","--reason","-oX","-",host]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=100)
    raw=(p.stdout or "")+("\n"+p.stderr if p.stderr else "")
    parsed={"command":cmd,"returncode":p.returncode,"hosts":[]}
    if p.stdout.strip():
        try:
            root=ET.fromstring(p.stdout)
            for node in root.findall("host"):
                addresses=[x.attrib for x in node.findall("address")]
                ports=[]
                for port in node.findall(".//port"):
                    state=port.find("state"); service=port.find("service")
                    ports.append({"protocol":port.get("protocol"),"port":port.get("portid"),
                      "state":state.get("state") if state is not None else None,
                      "service":service.attrib if service is not None else {}})
                parsed["hosts"].append({"addresses":addresses,"ports":ports})
        except ET.ParseError:
            parsed["parse_error"]="Nmap XML output could not be parsed."
    sid=Database().save_session("nmap-service-scan",host,"SUCCESS" if p.returncode==0 else "FAILED",raw,parsed)
    table=Table(title=f"Nmap service inventory · {host}")
    table.add_column("PORT"); table.add_column("STATE"); table.add_column("SERVICE"); table.add_column("VERSION")
    for item in parsed["hosts"]:
        for port in item["ports"]:
            service=port["service"]
            table.add_row(f"{port['port']}/{port['protocol']}",str(port["state"]),
              str(service.get("name","")), " ".join(str(service.get(k,"")) for k in ("product","version","extrainfo")).strip())
    console.print(table)
    console.print(f"[cyan]Session #{sid}[/cyan] [green]exit={p.returncode}[/green]")
    return {"session_id":sid,**parsed,"raw_output":raw}

def whois_lookup(target: str):
    host=_host(target); binary=shutil.which("whois")
    if not binary:
        try:
            import whois
            data=whois.whois(host); raw=json.dumps(data,default=str,indent=2)
            sid=Database().save_session("whois",host,"COMPLETED",raw,data)
            console.print(raw[:12000]); return {"session_id":sid,"data":data}
        except ImportError as exc: raise FileNotFoundError("Pasang whois atau python-whois.") from exc
    return _run("whois",host,[binary,"-H",host],30)

def traceroute(target: str):
    host=_host(target); binary=shutil.which("traceroute")
    if not binary: raise FileNotFoundError("traceroute belum terpasang.")
    return _run("traceroute",host,[binary,"-m","12","-w","1",host],20)
