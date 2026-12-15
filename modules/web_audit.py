"""Bounded HTTP/TLS posture checks and explicitly authorized content discovery."""
from __future__ import annotations
import json, shutil, socket, ssl, subprocess
from urllib.parse import urlparse
import requests
from core.database import Database
from core.ui import console, Table

def _url(value):
    p=urlparse(value)
    if p.scheme not in ("http","https") or not p.hostname or p.username or p.password:
        raise ValueError("Masukkan URL http(s) valid tanpa kredensial.")
    return value

def header_audit(url: str):
    url=_url(url)
    response=requests.get(url,timeout=(4,8),allow_redirects=False,stream=True,
                          headers={"User-Agent":"JARVIS-PRIME-Defensive-Audit/1.0"})
    try:
        headers=dict(response.headers)
        wanted=("strict-transport-security","content-security-policy","x-content-type-options",
                "x-frame-options","referrer-policy","permissions-policy")
        result={"url":url,"status_code":response.status_code,"headers":headers,
                "missing_security_headers":[h for h in wanted if h not in {x.lower() for x in headers}],
                "redirect_not_followed":response.is_redirect}
        raw=json.dumps(result,indent=2,ensure_ascii=False)
        sid=Database().save_session("http-header-audit",url,"COMPLETED",raw,result)
        console.print(Table(title=f"HTTP posture {url}"))
        console.print(raw)
        return {"session_id":sid,**result}
    finally: response.close()

def tls_inspect(host: str, port: int=443):
    parsed=urlparse(host if "://" in host else "https://"+host)
    hostname=parsed.hostname
    if not hostname or not 1<=int(port)<=65535: raise ValueError("Hostname/port tidak valid.")
    context=ssl.create_default_context()
    with socket.create_connection((hostname,int(port)),timeout=6) as sock:
        with context.wrap_socket(sock,server_hostname=hostname) as tls:
            cert=tls.getpeercert()
            result={"hostname":hostname,"port":int(port),"tls_version":tls.version(),
                    "cipher":tls.cipher(),"certificate_subject":cert.get("subject"),
                    "issuer":cert.get("issuer"),"not_after":cert.get("notAfter"),
                    "verified":True}
    raw=json.dumps(result,default=str,indent=2)
    sid=Database().save_session("tls-inspect",hostname,"COMPLETED",raw,result)
    console.print(raw); return {"session_id":sid,**result}

def whatweb(url: str):
    url=_url(url); binary=shutil.which("whatweb")
    if not binary: raise FileNotFoundError("whatweb belum terpasang.")
    cmd=[binary,"--no-errors","--color=never","--log-json=-",url]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=35)
    raw=(p.stdout or "")+(p.stderr or "")
    sid=Database().save_session("whatweb",url,"SUCCESS" if p.returncode==0 else "FAILED",raw,{"command":cmd,"returncode":p.returncode})
    console.print(raw[:12000]); return {"session_id":sid,"returncode":p.returncode,"raw_output":raw}

def directory_check(url: str, wordlist: str, tool: str="gobuster",
                    authorized: bool=False, confirmation: str=""):
    url=_url(url)
    if not authorized or confirmation!="I OWN OR AM AUTHORIZED":
        raise PermissionError('Directory discovery requires --authorized and explicit confirmation.')
    path=__import__("pathlib").Path(wordlist).expanduser()
    if not path.is_file(): raise FileNotFoundError(f"Wordlist tidak ditemukan: {path}")
    if path.stat().st_size>20_000_000: raise ValueError("Wordlist maksimum 20 MB.")
    if tool=="gobuster":
        binary=shutil.which("gobuster")
        if not binary: raise FileNotFoundError("gobuster belum terpasang.")
        cmd=[binary,"dir","-u",url,"-w",str(path),"-t","2","--timeout","5s","--no-error"]
    elif tool=="ffuf":
        binary=shutil.which("ffuf")
        if not binary: raise FileNotFoundError("ffuf belum terpasang.")
        cmd=[binary,"-u",url.rstrip("/")+"/FUZZ","-w",str(path),"-t","2","-rate","2","-maxtime","60","-noninteractive"]
    else: raise ValueError("Pilih gobuster atau ffuf.")
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
    raw=(p.stdout or "")+(p.stderr or "")
    sid=Database().save_session(f"{tool}-directory-check",url,"SUCCESS" if p.returncode==0 else "FAILED",raw,{"command":cmd,"returncode":p.returncode})
    console.print(raw[-12000:]); return {"session_id":sid,"returncode":p.returncode,"raw_output":raw}
