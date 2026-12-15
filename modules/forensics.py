"""Local-file integrity and malware triage; never executes analyzed samples."""
from __future__ import annotations
import hashlib, json, shutil, subprocess
from pathlib import Path
from core.database import Database
from core.ui import console
def _run(cmd,timeout=120):
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout)
    return {"command":cmd,"returncode":p.returncode,"stdout":p.stdout,"stderr":p.stderr}
def analyze_file(path: str, yara_rules: str | None=None):
    file=Path(path).expanduser()
    if not file.is_file(): raise FileNotFoundError(file)
    if file.stat().st_size>2_000_000_000: raise ValueError("File >2 GB; gunakan salinan/alat forensik khusus.")
    hashes={"sha256":hashlib.sha256(),"md5":hashlib.md5(usedforsecurity=False)}
    with file.open("rb") as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b""):
            for h in hashes.values(): h.update(chunk)
    result={"file":str(file.resolve()),"size_bytes":file.stat().st_size,
            "hashes":{k:v.hexdigest() for k,v in hashes.items()},"tools":{}}
    if shutil.which("binwalk"): result["tools"]["binwalk"]=_run([shutil.which("binwalk"),str(file)],45)
    if yara_rules:
        rules=Path(yara_rules).expanduser()
        if not rules.is_file(): raise FileNotFoundError(rules)
        try:
            import yara
            compiled=yara.compile(filepath=str(rules))
            matches=[{"rule":m.rule,"namespace":m.namespace,"tags":list(m.tags)} for m in compiled.match(str(file),timeout=30)]
            result["tools"]["yara"]={"matches":matches,"rules_file":str(rules)}
        except ImportError: result["tools"]["yara"]={"error":"yara-python missing"}
        except Exception as exc: result["tools"]["yara"]={"error":str(exc)}
    elif shutil.which("yara"):
        result["tools"]["yara"]={"status":"SKIPPED","reason":"Sediakan file rules YARA tepercaya melalui opsi yara-rules."}
    if shutil.which("clamscan"): result["tools"]["clamav"]=_run([shutil.which("clamscan"),"--no-summary",str(file)],180)
    raw=json.dumps(result,indent=2,ensure_ascii=False,default=str)
    sid=Database().save_session("file-forensics",str(file),"COMPLETED",raw,result)
    console.print(raw[:15000]); return {"session_id":sid,**result}
def pcap_summary(path: str):
    file=Path(path).expanduser()
    if not file.is_file(): raise FileNotFoundError(file)
    tshark=shutil.which("tshark")
    if tshark:
        data=_run([tshark,"-r",str(file),"-q","-z","io,phs"],90)
        raw=data["stdout"] or data["stderr"]; result={"source":"tshark","summary":data}
    else:
        try:
            from scapy.utils import PcapReader
            from scapy.layers.inet import IP
            count=0; protocols={}; endpoints={}
            with PcapReader(str(file)) as reader:
                for packet in reader:
                    count+=1
                    if IP in packet:
                        proto=packet[IP].proto; protocols[str(proto)]=protocols.get(str(proto),0)+1
                        pair=f"{packet[IP].src} -> {packet[IP].dst}"
                        endpoints[pair]=endpoints.get(pair,0)+1
            result={"source":"scapy","packets":count,"ip_protocols":protocols,
                    "top_endpoints":sorted(endpoints.items(),key=lambda x:x[1],reverse=True)[:30]}
            raw=json.dumps(result,indent=2)
        except ImportError as exc: raise RuntimeError("Install tshark atau scapy untuk membaca PCAP.") from exc
    sid=Database().save_session("pcap-summary",str(file),"COMPLETED",raw,result)
    console.print(raw[:15000]); return {"session_id":sid,**result}
