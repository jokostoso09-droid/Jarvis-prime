"""Local web dashboard and JSON API for JARVIS PRIME."""
from __future__ import annotations
import json, os
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from . import __version__
from .database import Database
from .osint import classify_ip, dns_lookup
from .web_audit import audit_website
from .intelligence import dns_records, email_domain_check, ip_intelligence, tls_inspect, triage_indicator, reverse_dns_lookup, domain_mail_posture, dnssec_posture, rdap_lookup
from .engine import engine_status

WEB = Path(__file__).resolve().parent / "web"
db = Database(os.environ.get("JARVIS_PRIME_DB", "data/jarvis_prime.db"))
app = FastAPI(title="JARVIS PRIME API", version=__version__, description="Authorized defensive investigations and passive public-data OSINT.")
class CaseInput(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    notes: str = Field(default="", max_length=4000)
class RecordInput(BaseModel):
    kind: str = Field(min_length=1, max_length=40)
    value: str = Field(min_length=1, max_length=2048)
    source: str = Field(min_length=1, max_length=512)
    case_id: int | None = Field(default=None, ge=1)
class WebsiteAuditInput(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
class IndicatorInput(BaseModel):
    indicator: str = Field(min_length=1, max_length=2048)

@app.get("/", include_in_schema=False)
def dashboard(): return FileResponse(WEB / "index.html")
@app.get("/api/status")
def status():
    return {"status":"ok","name":"JARVIS PRIME","version":__version__,"database":str(db.path),"modules":engine_status()["modules"],"engine":engine_status()["engine"]}
@app.get("/api/modules")
def modules(): return engine_status()

@app.get("/api/cases")
def cases(): return {"items":db.list_investigations(200)}
@app.post("/api/cases", status_code=201)
def create_case(payload: CaseInput):
    try: case_id=db.create_investigation(payload.title,payload.notes)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    return {"id":case_id,"title":payload.title.strip()}
@app.get("/api/records")
def records():
    items=db.list_records(200)
    for item in items: item["metadata"]=json.loads(item.pop("metadata_json","{}"))
    return {"items":items}
@app.post("/api/records", status_code=201)
def create_record(payload: RecordInput):
    try: record_id=db.add_record(payload.kind,payload.value,payload.source,investigation_id=payload.case_id)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    except Exception as exc: raise HTTPException(400,"Invalid case reference or record could not be saved") from exc
    return {"id":record_id}
@app.get("/api/osint/dns")
def osint_dns(hostname: str):
    try: return dns_lookup(hostname)
    except (ValueError,OSError) as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/ip")
def osint_ip(address: str):
    try: return classify_ip(address)
    except ValueError as exc: raise HTTPException(400,"Invalid IPv4 or IPv6 address") from exc
@app.get("/api/osint/ip-info")
def osint_ip_info(address: str):
    try: return ip_intelligence(address)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/dns-records")
def osint_dns_records(hostname: str):
    try: return dns_records(hostname)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/reverse-dns")
def osint_reverse_dns(address: str):
    try: return reverse_dns_lookup(address)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/domain-posture")
def osint_domain_posture(hostname: str):
    try: return domain_mail_posture(hostname)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/dnssec")
def osint_dnssec(hostname: str):
    try: return dnssec_posture(hostname)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/rdap")
def osint_rdap(value: str):
    try: return rdap_lookup(value)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/tls")
def osint_tls(hostname: str, port: int = 443):
    try: return tls_inspect(hostname,port)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.post("/api/osint/email-check")
def osint_email(payload: IndicatorInput):
    try: return email_domain_check(payload.indicator)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.post("/api/osint/ioc-triage")
def osint_ioc(payload: IndicatorInput):
    try: return triage_indicator(payload.indicator)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
@app.post("/api/web-audit")
def web_audit(payload: WebsiteAuditInput):
    try: return audit_website(payload.url)
    except (ValueError,OSError) as exc: raise HTTPException(400,str(exc)) from exc
@app.get("/api/osint/url")
def osint_url(url: str):
    if len(url)>2048: raise HTTPException(400,"URL is too long")
    parsed=urlsplit(url.strip())
    if parsed.scheme not in {"http","https"} or not parsed.hostname: raise HTTPException(400,"Provide a complete http:// or https:// URL")
    if parsed.username or parsed.password: raise HTTPException(400,"Embedded URL credentials are not accepted")
    try: port=parsed.port
    except ValueError as exc: raise HTTPException(400,"Invalid URL port") from exc
    return {"input":url,"scheme":parsed.scheme.lower(),"hostname":parsed.hostname.encode("idna").decode("ascii").lower(),"port":port or (443 if parsed.scheme=="https" else 80),"path_present":bool(parsed.path and parsed.path!="/"),"query_present":bool(parsed.query),"fragment_present":bool(parsed.fragment),"note":"Parsed locally. No request was sent to the target."}
@app.get("/api/audit")
def audit_events():
    with db.connect() as conn:
        rows=conn.execute("SELECT id,action,detail_json,created_at FROM audit_events ORDER BY id DESC LIMIT 100").fetchall()
    return {"items":[{"id":r["id"],"action":r["action"],"detail":json.loads(r["detail_json"]),"created_at":r["created_at"]} for r in rows]}
def run():
    import uvicorn
    uvicorn.run("jarvis_prime.server:app",host=os.environ.get("JARVIS_PRIME_HOST","127.0.0.1"),port=int(os.environ.get("JARVIS_PRIME_PORT","8000")),reload=False)
