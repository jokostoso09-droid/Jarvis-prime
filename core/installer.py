"""Cross-platform dependency discovery and explicit package installation."""
from __future__ import annotations
import importlib.util, os, platform, shutil, subprocess, sys
from pathlib import Path
from .database import Database
BINARIES={
 "nmap":("Network","nmap"),"nc":("Network","netcat-openbsd"),"traceroute":("Network","traceroute"),
 "dig":("DNS","dnsutils"),"whois":("OSINT","whois"),"tshark":("Network","tshark"),
 "whatweb":("Web audit","whatweb"),"nikto":("Web audit","nikto"),"gobuster":("Web audit","gobuster"),
 "ffuf":("Web audit","ffuf"),"exiftool":("Forensics","libimage-exiftool-perl"),
 "yara":("Forensics","yara"),"binwalk":("Forensics","binwalk"),"foremost":("Forensics","foremost"),
 "clamscan":("Forensics","clamav"),"fls":("Forensics","sleuthkit")}
PYTHON_MODULES={"rich":"rich","requests":"requests","dns":"dnspython","whois":"python-whois",
 "dotenv":"python-dotenv","pydantic":"pydantic","scapy":"scapy","yara":"yara-python",
 "aiosqlite":"aiosqlite","psutil":"psutil"}
PIP_TOOLS={"sherlock-project":"sherlock","maigret":"maigret","holehe":"holehe","theHarvester":"theHarvester","volatility3":"vol"}
def _version(binary):
    try:
        p=subprocess.run([binary,"--version"],capture_output=True,text=True,timeout=5)
        lines=(p.stdout or p.stderr).strip().splitlines()
        return lines[0][:180] if lines else "installed; version unavailable"
    except (OSError,subprocess.TimeoutExpired): return "installed; version unavailable"
def scan_tools(db=None):
    result={"binaries":{},"python":{},"platform":platform.platform()}
    for name,(category,_) in BINARIES.items():
        path=shutil.which(name); version=_version(path) if path else None
        result["binaries"][name]={"category":category,"path":path,"version":version,"status":"READY" if path else "MISSING"}
        if db: db.upsert_tool(name,category,path,version,bool(path))
    for module,package in PYTHON_MODULES.items():
        try: spec=importlib.util.find_spec(module)
        except (ImportError,ValueError): spec=None
        result["python"][package]={"module":module,"status":"READY" if spec else "MISSING"}
        if db: db.upsert_tool(package,"Python",None,"module available" if spec else None,bool(spec))
    for package,binary in PIP_TOOLS.items():
        path=shutil.which(binary); version=_version(path) if path else None
        result["binaries"][binary]={"category":"OSINT/Forensics","path":path,"version":version,"status":"READY" if path else "MISSING"}
        if db: db.upsert_tool(binary,"OSINT/Forensics",path,version,bool(path))
    return result
def install_missing_tool(tool_name):
    name=tool_name.strip().lower()
    if name in PYTHON_MODULES or name in PYTHON_MODULES.values():
        package=PYTHON_MODULES.get(name,name)
        command=[sys.executable,"-m","pip","install",package]
    elif name in {x.lower() for x in PIP_TOOLS} or name in {x.lower() for x in PIP_TOOLS.values()}:
        package=next((pkg for pkg,binary in PIP_TOOLS.items() if name in (pkg.lower(),binary.lower())))
        command=[sys.executable,"-m","pip","install",package]
    elif name in BINARIES:
        package=BINARIES[name][1]
        if os.environ.get("PREFIX","").endswith("com.termux"):
            termux_names={"libimage-exiftool-perl":"exiftool","dnsutils":"dnsutils"}
            command=["pkg","install","-y",termux_names.get(package,package)]
        elif shutil.which("apt-get"): command=["apt-get","install","-y",package]
        elif shutil.which("brew"): command=["brew","install",{"libimage-exiftool-perl":"exiftool","dnsutils":"bind"}.get(package,package)]
        else: return {"status":"UNSUPPORTED","message":"Package manager tidak didukung."}
    else: return {"status":"UNKNOWN","message":f"Tool tidak ada di allowlist: {tool_name}"}
    if command[0]=="apt-get" and os.geteuid()!=0: command=["sudo",*command]
    try:
        p=subprocess.run(command,capture_output=True,text=True,timeout=900)
        return {"status":"INSTALLED" if p.returncode==0 else "FAILED","command":command,
                "returncode":p.returncode,"stdout":p.stdout[-6000:],"stderr":p.stderr[-6000:]}
    except (OSError,subprocess.TimeoutExpired) as exc: return {"status":"FAILED","command":command,"error":str(exc)}
def install_all_python_requirements(root=None):
    base=root or Path(__file__).resolve().parents[1]; req=base/"requirements.txt"
    if not req.is_file(): raise FileNotFoundError(req)
    return subprocess.run([sys.executable,"-m","pip","install","-r",str(req)],check=False).returncode
