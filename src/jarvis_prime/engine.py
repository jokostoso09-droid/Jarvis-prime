"""JARVIS PRIME core engine: module registry and runtime capability discovery."""
from __future__ import annotations
from dataclasses import asdict, dataclass
from importlib.util import find_spec
from . import __version__

@dataclass(frozen=True)
class ModuleSpec:
    key: str
    title: str
    category: str
    description: str
    interface: str
    dependencies: tuple[str, ...] = ()
    safety: str = "passive"

MODULES = (
    ModuleSpec("ip-intel", "IP & Geolocation", "OSINT", "Public IP classification and approximate network geolocation/ASN.", "cli+dashboard"),
    ModuleSpec("domain-dns", "Domain & DNS", "OSINT", "A, AAAA, MX, NS, TXT, CNAME and CAA lookups.", "cli+dashboard", ("dns",)),
    ModuleSpec("dnssec-posture", "DNSSEC Posture", "OSINT", "Public DS/DNSKEY record presence; not cryptographic validation.", "cli+dashboard", ("dns",)),
    ModuleSpec("rdap-registration", "RDAP Registration", "OSINT", "Public domain/IP registration data from RDAP.", "cli+dashboard"),
    ModuleSpec("mail-posture", "SPF & DMARC Posture", "OSINT", "Review public SPF and DMARC TXT policy presence.", "cli+dashboard", ("dns",)),
    ModuleSpec("reverse-dns", "Reverse DNS", "OSINT", "PTR lookup for a globally routable IP address.", "cli+dashboard"),
    ModuleSpec("tls-inspector", "TLS Inspector", "WEB_SECURITY", "One TLS handshake and certificate expiry inspection.", "cli+dashboard"),
    ModuleSpec("website-audit", "Website Security Audit", "WEB_SECURITY", "Bounded single-page HTTP security-header and cookie review.", "cli+dashboard", safety="authorized-active"),
    ModuleSpec("email-domain", "Email Domain Check", "OSINT", "Email syntax and public MX configuration; no mailbox probing.", "cli+dashboard", ("dns",)),
    ModuleSpec("image-metadata", "Image Metadata", "FORENSICS", "Local EXIF/GPS metadata extraction.", "cli", ("PIL",)),
    ModuleSpec("evidence-vault", "Digital Evidence", "FORENSICS", "Local SHA-256 evidence registration and verification.", "cli+database"),
    ModuleSpec("ioc-triage", "IOC Triage", "THREAT_INTEL", "IP/domain/URL/SHA-256 normalization; reputation not checked.", "cli+dashboard"),
    ModuleSpec("case-management", "Case Management", "CASEWORK", "SQLite investigation cases, records and audit events.", "cli+dashboard"),
    ModuleSpec("geo-map", "Coordinate Map", "GEOINT", "Map user-provided coordinates; no device/person tracking.", "dashboard"),
)

def module_catalog() -> list[dict]:
    """Return registry metadata plus dependency availability."""
    rows = []
    for module in MODULES:
        data = asdict(module)
        missing = [name for name in module.dependencies if find_spec(name) is None]
        data["status"] = "READY" if not missing else "DEPENDENCY_MISSING"
        data["missing_dependencies"] = missing
        rows.append(data)
    return rows

def engine_status() -> dict:
    rows = module_catalog()
    return {
        "name": "JARVIS PRIME",
        "engine": "CORE",
        "version": __version__,
        "modules_total": len(rows),
        "modules_ready": sum(row["status"] == "READY" for row in rows),
        "modules": rows,
    }
