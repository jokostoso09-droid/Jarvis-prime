"""Validated defensive intelligence helpers used by CLI and dashboard.

External lookups are explicit, bounded, and documented with their data source.
No mailbox probing, port scanning, crawling, or exploit traffic is performed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, quote
from urllib.request import Request, urlopen

from .osint import classify_ip

TIMEOUT = 8
USER_AGENT = "JARVIS-PRIME/0.5 defensive-intel"


def _public_addresses(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed: {exc}") from exc
    addresses = sorted({item[4][0] for item in infos})
    if not addresses:
        raise ValueError("Hostname did not resolve")
    for value in addresses:
        if not ipaddress.ip_address(value).is_global:
            raise ValueError("Only publicly routable targets are accepted")
    return addresses


def ip_intelligence(address: str) -> dict:
    """Query ipwho.is for approximate public-IP location and ASN metadata."""
    ip = ipaddress.ip_address(address.strip())
    if not ip.is_global:
        raise ValueError("Geolocation lookup requires a globally routable IP address")
    url = "https://ipwho.is/" + ip.compressed
    request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urlopen(request, timeout=TIMEOUT) as response:
            if response.status != 200:
                raise ValueError(f"Geolocation provider returned HTTP {response.status}")
            payload = json.loads(response.read(256 * 1024))
    except (OSError, TimeoutError, json.JSONDecodeError) as exc:
        raise ValueError(f"Geolocation provider unavailable: {exc}") from exc
    if not payload.get("success", False):
        raise ValueError(str(payload.get("message", "Provider did not return a result")))
    connection = payload.get("connection") or {}
    timezone_data = payload.get("timezone") or {}
    return {
        "ip": ip.compressed,
        "source": "ipwho.is",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "location": {
            "city": payload.get("city"),
            "region": payload.get("region"),
            "country": payload.get("country"),
            "country_code": payload.get("country_code"),
            "latitude": payload.get("latitude"),
            "longitude": payload.get("longitude"),
            "timezone": timezone_data.get("id"),
        },
        "network": {
            "asn": connection.get("asn"),
            "org": connection.get("org"),
            "isp": connection.get("isp"),
            "domain": connection.get("domain"),
        },
        "accuracy_note": "Approximate IP registration/network location; not a person's live or precise device location.",
    }


def dns_records(hostname: str) -> dict:
    """Retrieve common DNS record types using dnspython."""
    host = hostname.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if not host or len(host) > 253 or "/" in host or " " in host:
        raise ValueError("Provide a valid hostname, not a URL or path")
    try:
        import dns.resolver
    except ImportError as exc:
        raise ValueError("DNS record module missing. Install optional dependency dnspython.") from exc
    resolver = dns.resolver.Resolver()
    resolver.lifetime = TIMEOUT
    output = {"hostname": host, "source": "DNS resolver", "checked_at": datetime.now(timezone.utc).isoformat(), "records": {}}
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA", "DS", "DNSKEY"):
        try:
            answers = resolver.resolve(host, record_type, raise_on_no_answer=False)
            output["records"][record_type] = [item.to_text() for item in answers] if answers.rrset else []
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            output["records"][record_type] = []
        except dns.resolver.NoNameservers as exc:
            output["records"][record_type] = []
            output.setdefault("warnings", []).append(f"{record_type}: no nameservers answered ({exc})")
        except dns.resolver.LifetimeTimeout:
            output["records"][record_type] = []
            output.setdefault("warnings", []).append(f"{record_type}: query timed out")
    return output


def tls_inspect(hostname: str, port: int = 443) -> dict:
    """Inspect one TLS handshake, pinning the socket to a resolved public IP."""
    host = hostname.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if not host or len(host) > 253 or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid hostname or port")
    addresses = _public_addresses(host, int(port))
    context = ssl.create_default_context()
    last_error = None
    for address in addresses:
        raw = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(TIMEOUT)
        try:
            raw.connect((address, int(port)))
            with context.wrap_socket(raw, server_hostname=host) as stream:
                cert = stream.getpeercert()
                expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                remaining = (expiry - datetime.now(timezone.utc)).total_seconds()
                subject = {key: value for group in cert.get("subject", ()) for key, value in group}
                issuer = {key: value for group in cert.get("issuer", ()) for key, value in group}
                return {
                    "hostname": host, "port": int(port), "connected_ip": address,
                    "tls_version": stream.version(), "cipher": stream.cipher()[0] if stream.cipher() else None,
                    "certificate": {"subject": subject, "issuer": issuer, "not_after": expiry.isoformat(),
                                    "days_remaining": int(remaining // 86400),
                                    "subject_alt_names": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]},
                    "status": "VALID" if remaining > 0 else "EXPIRED",
                    "checked_at": datetime.now(timezone.utc).isoformat(),
                }
        except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
            last_error = str(exc)
        finally:
            try:
                raw.close()
            except OSError:
                pass
    raise ValueError(f"TLS inspection failed: {last_error or 'connection unavailable'}")


_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def email_domain_check(address: str) -> dict:
    """Validate syntax and public MX configuration; never probes a mailbox."""
    value = address.strip()
    if len(value) > 254 or not _EMAIL_RE.fullmatch(value):
        raise ValueError("Email format is invalid")
    domain = value.rsplit("@", 1)[1].encode("idna").decode("ascii").lower()
    records = dns_records(domain)["records"]
    mx = records.get("MX", [])
    return {
        "email": value, "syntax_valid": True, "domain": domain,
        "mx_records": mx, "mail_routing_configured": bool(mx),
        "note": "DNS configuration only. This does not verify mailbox existence, ownership, or deliverability.",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def image_metadata(path: str | Path) -> dict:
    """Read EXIF from a local image; no upload or network request."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(target)
    try:
        from PIL import Image, ExifTags
    except ImportError as exc:
        raise ValueError("Image metadata module missing. Install optional dependency Pillow.") from exc
    with Image.open(target) as image:
        exif = image.getexif()
        tags = {ExifTags.TAGS.get(key, str(key)): value for key, value in exif.items()}
        gps = {}
        gps_raw = exif.get_ifd(ExifTags.IFD.GPSInfo) if hasattr(ExifTags, "IFD") and exif else {}
        for key, value in gps_raw.items():
            gps[ExifTags.GPSTAGS.get(key, str(key))] = value
        safe_tags = {}
        for key, value in tags.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                safe_tags[key] = value
            else:
                safe_tags[key] = str(value)
        return {
            "file": target.name, "format": image.format, "dimensions": list(image.size),
            "mode": image.mode, "exif": safe_tags, "gps_metadata_present": bool(gps),
            "gps": {str(k): str(v) for k, v in gps.items()},
            "note": "Metadata can be absent, edited, or forged; EXIF alone does not prove where or when an image was captured.",
        }


def triage_indicator(value: str) -> dict:
    """Normalize common IOC formats without claiming a reputation verdict."""
    item = value.strip()
    if not item or len(item) > 2048:
        raise ValueError("Indicator is empty or too long")
    result = {"input": item, "checked_at": datetime.now(timezone.utc).isoformat(),
              "reputation": "NOT_CHECKED", "note": "No threat-intelligence provider is configured; no malicious/benign verdict is inferred."}
    try:
        ip = ipaddress.ip_address(item)
        result.update({"type": "ip", "normalized": ip.compressed, "classification": classify_ip(item)})
        return result
    except ValueError:
        pass
    if re.fullmatch(r"[A-Fa-f0-9]{64}", item):
        result.update({"type": "sha256", "normalized": item.lower()})
        return result
    is_url = "://" in item
    if is_url:
        parsed = urlsplit(item)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("IOC URL must use http:// or https:// and contain a hostname")
        if parsed.username or parsed.password:
            raise ValueError("IOC URLs with embedded credentials are not accepted")
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError("IOC URL contains an invalid port") from exc
        host_value = parsed.hostname
    else:
        host_value = item

    try:
        host = host_value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid domain name") from exc
    labels = host.split(".")
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if (len(host) > 253 or len(labels) < 2
            or any(not label_re.fullmatch(label) for label in labels)
            or not labels[-1].isalpha() and not labels[-1].startswith("xn--")):
        raise ValueError("Indicator must be a valid public-style domain, URL, IP, or 64-character SHA-256")
    result.update({"type": "url" if is_url else "domain", "normalized": item, "hostname": host})
    return result


def reverse_dns_lookup(address: str) -> dict:
    """Resolve the PTR name for a globally routable IP address."""
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError as exc:
        raise ValueError("Provide a valid IPv4 or IPv6 address") from exc
    if not ip.is_global:
        raise ValueError("Reverse DNS lookup accepts globally routable IP addresses only")
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip.compressed)
    except (OSError, socket.herror) as exc:
        return {
            "ip": ip.compressed,
            "ptr": None,
            "aliases": [],
            "status": "NO_PTR_OR_LOOKUP_FAILED",
            "detail": str(exc),
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "note": "PTR records are optional and do not prove ownership or identity.",
        }
    return {
        "ip": ip.compressed,
        "ptr": hostname.rstrip("."),
        "aliases": aliases,
        "status": "PTR_FOUND",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "note": "PTR records are operator-controlled DNS data; they do not prove ownership or identity.",
    }


def domain_mail_posture(hostname: str) -> dict:
    """Review public SPF and DMARC TXT policy presence without sending email."""
    host = hostname.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if not host or len(host) > 253 or "/" in host or " " in host or "." not in host:
        raise ValueError("Provide a valid domain name, not a URL or path")
    apex = dns_records(host)["records"].get("TXT", [])
    dmarc = dns_records("_dmarc." + host)["records"].get("TXT", [])
    spf_records = [record for record in apex if "v=spf1" in record.lower()]
    dmarc_records = [record for record in dmarc if "v=dmarc1" in record.lower()]
    policies = []
    for record in dmarc_records:
        match = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)(?:;|$)", record, re.I)
        policies.append(match.group(1).lower() if match else "UNPARSED")
    return {
        "domain": host,
        "source": "Public DNS TXT records via configured resolver",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "spf": {"present": bool(spf_records), "records": spf_records},
        "dmarc": {"present": bool(dmarc_records), "records": dmarc_records, "policies": policies},
        "assessment": {
            "spf": "FOUND" if spf_records else "NOT_FOUND",
            "dmarc": "FOUND" if dmarc_records else "NOT_FOUND",
            "dmarc_enforcement": "ENFORCEMENT_POLICY_PRESENT" if any(p in {"quarantine", "reject"} for p in policies) else "MONITORING_OR_UNPARSED" if dmarc_records else "NOT_CONFIGURED",
        },
        "limitations": [
            "DNS presence does not prove the policy is correct or fully covers all senders.",
            "No email was sent and no mailbox was tested.",
            "DNS results can be cached and may change after this check.",
        ],
    }



def dnssec_posture(hostname: str) -> dict:
    """Check public DS/DNSKEY record presence; this is not cryptographic validation."""
    host = hostname.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if (not host or len(host) > 253 or "." not in host or "/" in host
            or " " in host or any(not label or len(label) > 63 for label in host.split("."))):
        raise ValueError("Provide a valid domain name, not a URL or path")
    records = dns_records(host)["records"]
    ds = records.get("DS", [])
    dnskey = records.get("DNSKEY", [])
    if ds and dnskey:
        status = "RECORDS_PRESENT"
    elif ds or dnskey:
        status = "PARTIAL_CONFIGURATION"
    else:
        status = "NO_DNSSEC_RECORDS_OBSERVED"
    return {
        "domain": host,
        "status": status,
        "ds_records": ds,
        "dnskey_records": dnskey,
        "source": "Public DNS resolver via dnspython",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "limitations": [
            "Record presence is not proof that DNSSEC signatures validate.",
            "This check does not perform a chain-of-trust or cryptographic validation.",
            "Resolver behavior, delegation, and DNS caching can affect observations.",
        ],
    }


def _rdap_lookup(path: str) -> dict:
    """Query the fixed rdap.org bootstrap service with bounded response handling."""
    url = "https://rdap.org/" + path
    request = Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/rdap+json, application/json",
    })
    try:
        with urlopen(request, timeout=TIMEOUT) as response:
            if response.status != 200:
                raise ValueError(f"RDAP provider returned HTTP {response.status}")
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError("RDAP response exceeded the 1 MiB safety limit")
            payload = json.loads(raw)
    except Exception as exc:
        from urllib.error import HTTPError
        if isinstance(exc, HTTPError) and exc.code == 404:
            return {
                "status": "NOT_FOUND",
                "source": "rdap.org",
                "checked_at": datetime.now(timezone.utc).isoformat(),
                "note": "The RDAP service did not return a registration object for this query.",
            }
        if isinstance(exc, ValueError):
            raise
        raise ValueError(f"RDAP lookup unavailable: {exc}") from exc
    if not isinstance(payload, dict) or not payload.get("objectClassName"):
        raise ValueError("RDAP provider returned an unexpected response")
    events = []
    for event in payload.get("events", []):
        if isinstance(event, dict) and event.get("eventAction"):
            events.append({"action": event.get("eventAction"), "date": event.get("eventDate")})
    entities = []
    for entity in payload.get("entities", []):
        if isinstance(entity, dict):
            roles, handle = entity.get("roles", []), entity.get("handle")
            if roles or handle:
                entities.append({"handle": handle, "roles": roles})
    return {
        "status": "FOUND",
        "object_class": payload.get("objectClassName"),
        "handle": payload.get("handle"),
        "ldh_name": payload.get("ldhName"),
        "name": payload.get("name"),
        "country": payload.get("country"),
        "start_address": payload.get("startAddress"),
        "end_address": payload.get("endAddress"),
        "ip_version": payload.get("ipVersion"),
        "port43": payload.get("port43"),
        "events": events,
        "entities": entities,
        "nameservers": [
            item.get("ldhName") for item in payload.get("nameservers", [])
            if isinstance(item, dict) and item.get("ldhName")
        ],
        "source": "rdap.org (RDAP bootstrap/registry response)",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "note": "Registration data may be redacted, delayed, or inaccurate; it does not identify the current user of a domain or IP.",
    }


def rdap_lookup(value: str) -> dict:
    """Look up public RDAP registration data for an IP address or domain."""
    item = value.strip()
    if not item or len(item) > 253 or "://" in item or "/" in item or "@" in item:
        raise ValueError("Provide a public IP address or domain name, not a URL")
    try:
        ip = ipaddress.ip_address(item)
    except ValueError:
        try:
            host = item.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid domain name") from exc
        labels = host.split(".")
        label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        if (len(host) > 253 or len(labels) < 2
                or any(not label_re.fullmatch(label) for label in labels)
                or not labels[-1].isalpha() and not labels[-1].startswith("xn--")):
            raise ValueError("Provide a valid public domain name or IP address")
        result = _rdap_lookup("domain/" + quote(host, safe="."))
        result["query"] = host
        result["query_type"] = "domain"
        return result
    if not ip.is_global:
        raise ValueError("RDAP IP lookup accepts globally routable IP addresses only")
    result = _rdap_lookup("ip/" + quote(ip.compressed, safe=":."))
    result["query"] = ip.compressed
    result["query_type"] = "ip"
    return result
