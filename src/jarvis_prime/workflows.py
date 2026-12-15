"""Multi-module workflows that combine existing JARVIS intelligence adapters."""
from __future__ import annotations
import ipaddress, re
from datetime import datetime, timezone
from .intelligence import dns_records, dnssec_posture, domain_mail_posture, ip_intelligence, rdap_lookup, reverse_dns_lookup, tls_inspect
def _domain(value: str) -> str:
    host = value.strip().rstrip(".")
    if not host or "://" in host or "/" in host or "@" in host: raise ValueError("Masukkan domain saja, bukan URL/email.")
    try: host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc: raise ValueError("Domain tidak valid.") from exc
    label = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if len(host) > 253 or len(host.split(".")) < 2 or any(not label.fullmatch(x) for x in host.split(".")): raise ValueError("Domain tidak valid.")
    return host
def assess_domain(value: str) -> dict:
    host = _domain(value)
    tasks = (("dns", lambda: dns_records(host)), ("rdap", lambda: rdap_lookup(host)),
             ("dnssec", lambda: dnssec_posture(host)), ("mail_posture", lambda: domain_mail_posture(host)),
             ("tls", lambda: tls_inspect(host)))
    results, errors = {}, {}
    for name, operation in tasks:
        try: results[name] = operation()
        except Exception as exc: errors[name] = {"error": str(exc), "status": "UNAVAILABLE_OR_FAILED"}
    return {"workflow": "domain-assessment", "target": host, "status": "COMPLETED" if not errors else "PARTIAL",
            "completed_at": datetime.now(timezone.utc).isoformat(), "modules_run": [name for name, _ in tasks],
            "results": results, "errors": errors,
            "note": "Modules run independently. DNSSEC record presence is not cryptographic validation; SPF/DMARC presence is not proof of policy correctness; TLS is a point-in-time observation."}
def assess_ip(value: str) -> dict:
    try: address = ipaddress.ip_address(value.strip()).compressed
    except ValueError as exc: raise ValueError("Masukkan satu alamat IPv4 atau IPv6.") from exc
    tasks = (("ip_intelligence", lambda: ip_intelligence(address)), ("rdap", lambda: rdap_lookup(address)),
             ("reverse_dns", lambda: reverse_dns_lookup(address)))
    results, errors = {}, {}
    for name, operation in tasks:
        try: results[name] = operation()
        except Exception as exc: errors[name] = {"error": str(exc), "status": "UNAVAILABLE_OR_FAILED"}
    return {"workflow": "ip-assessment", "target": address, "status": "COMPLETED" if not errors else "PARTIAL",
            "completed_at": datetime.now(timezone.utc).isoformat(), "modules_run": [name for name, _ in tasks],
            "results": results, "errors": errors,
            "note": "IP geolocation and registration describe network allocation, not a person's live location or identity."}
