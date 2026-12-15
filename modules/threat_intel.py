"""Threat-intelligence lookups using official public APIs and optional API keys."""
from __future__ import annotations
import ipaddress, json, os
import requests
from core.database import Database
from core.ui import console
NVD="https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
VT="https://www.virustotal.com/api/v3"
SHODAN="https://api.shodan.io"
def _save(module,target,data):
    raw=json.dumps(data,indent=2,ensure_ascii=False,default=str)
    sid=Database().save_session(module,target,"COMPLETED",raw,data)
    console.print(raw[:15000])
    return {"session_id":sid,"data":data}
def nvd_cve_search(keyword: str, limit: int=10):
    if not keyword.strip() or len(keyword)>200: raise ValueError("Kata kunci CVE tidak valid.")
    response=requests.get(NVD,params={"keywordSearch":keyword,"resultsPerPage":max(1,min(limit,50))},timeout=20)
    response.raise_for_status(); payload=response.json(); entries=[]
    for item in payload.get("vulnerabilities",[]):
        cve=item.get("cve",{}); descriptions=cve.get("descriptions",[])
        entries.append({"id":cve.get("id"),"published":cve.get("published"),"lastModified":cve.get("lastModified"),
          "description":next((d.get("value") for d in descriptions if d.get("lang")=="en"),""),
          "references":[r.get("url") for r in cve.get("references",[])[:8]]})
    return _save("nvd-cve-search",keyword,{"totalResults":payload.get("totalResults"),"results":entries})
def cisa_kev_check(cve_id: str):
    if not cve_id.upper().startswith("CVE-"): raise ValueError("Masukkan ID CVE, misalnya CVE-2021-44228.")
    response=requests.get(KEV,timeout=20); response.raise_for_status(); payload=response.json()
    found=next((x for x in payload.get("vulnerabilities",[]) if x.get("cveID","").upper()==cve_id.upper()),None)
    return _save("cisa-kev-check",cve_id,{"listed":bool(found),"entry":found,"catalog_version":payload.get("catalogVersion")})
def _load_env():
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError: return
def virustotal_lookup(value: str):
    _load_env(); key=os.getenv("VIRUSTOTAL_API_KEY")
    if not key: raise RuntimeError("VIRUSTOTAL_API_KEY belum diatur di .env.")
    try: ipaddress.ip_address(value); endpoint=f"/ip_addresses/{value}"
    except ValueError:
        if len(value) not in (32,40,64) or any(c not in "0123456789abcdefABCDEF" for c in value):
            raise ValueError("VirusTotal menerima IP atau hash MD5/SHA1/SHA256.")
        endpoint=f"/files/{value}"
    response=requests.get(VT+endpoint,headers={"x-apikey":key},timeout=20); response.raise_for_status()
    data=response.json().get("data",{}); attrs=data.get("attributes",{})
    return _save("virustotal-lookup",value,{"id":data.get("id"),"type":data.get("type"),
      "reputation":attrs.get("reputation"),"last_analysis_stats":attrs.get("last_analysis_stats"),
      "meaningful_name":attrs.get("meaningful_name"),"tags":attrs.get("tags",[])[:30]})
def shodan_ip_lookup(value: str):
    _load_env(); key=os.getenv("SHODAN_API_KEY")
    if not key: raise RuntimeError("SHODAN_API_KEY belum diatur di .env.")
    address=ipaddress.ip_address(value)
    if not address.is_global: raise ValueError("Shodan lookup hanya untuk IP publik.")
    response=requests.get(f"{SHODAN}/shodan/host/{address}",params={"key":key},timeout=20); response.raise_for_status()
    data=response.json()
    safe={k:data.get(k) for k in ("ip_str","hostnames","domains","country_name","org","isp","os","ports","last_update","tags")}
    return _save("shodan-ip-lookup",str(address),safe)
