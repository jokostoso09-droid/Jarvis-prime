"""Low-impact single-page website security configuration checks.

Only one bounded HTTP GET is sent. No crawling, fuzzing, brute force, exploit
attempts, form submission, or authentication is performed.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_BYTES = 1024 * 1024
TIMEOUT = 10
USER_AGENT = "JARVIS-PRIME-Defensive-Audit/0.4 (+authorized single-page check)"


def _validate_target(url: str) -> tuple[str, str]:
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("URL is missing or too long")
    parsed = urlsplit(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Use a complete http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials are not accepted")
    if parsed.port not in (None, 80, 443) and not 1 <= parsed.port <= 65535:
        raise ValueError("Invalid port")
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    try:
        answers = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                     type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed: {exc}") from exc
    ips = {item[4][0] for item in answers}
    if not ips:
        raise ValueError("Hostname did not resolve")
    for address in ips:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise ValueError("Target resolves to a non-public IP; local/private targets are not accepted by this public audit")
    return parsed.geturl(), host


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _finding(check: str, status: str, detail: str, recommendation: str = "") -> dict:
    return {"check": check, "status": status, "detail": detail,
            "recommendation": recommendation}


def audit_website(url: str) -> dict:
    """Perform one low-impact GET and evaluate common defensive headers/cookies."""
    target, hostname = _validate_target(url)
    request = Request(target, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"},
                      method="GET")
    opener = build_opener(_NoRedirect())
    response_headers = {}
    cookie_headers = []
    status_code = None
    body_bytes = 0
    final_url = target
    transport_error = None
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            status_code = response.status
            response_headers = {k.lower(): v for k, v in response.headers.items()}
            cookie_headers = response.headers.get_all("Set-Cookie", []) or []
            final_url = response.geturl()
            body_bytes = len(response.read(MAX_BYTES))
    except HTTPError as exc:
        status_code = exc.code
        response_headers = {k.lower(): v for k, v in exc.headers.items()}
        cookie_headers = exc.headers.get_all("Set-Cookie", []) or []
        final_url = exc.geturl()
    except (URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        transport_error = str(exc)

    findings = []
    if transport_error:
        findings.append(_finding("HTTP reachability", "ERROR", transport_error,
                                 "Check DNS, network access, and whether the authorized website is online."))
        return {"target": target, "hostname": hostname, "checked_at": datetime.now(timezone.utc).isoformat(),
                "http_status": None, "bytes_read": 0, "findings": findings,
                "limitations": ["No crawl or intrusive tests were performed."]}

    secure = target.startswith("https://")
    findings.append(_finding("HTTPS", "PASS" if secure else "RISK",
        "Target uses HTTPS." if secure else "Target URL uses plain HTTP.",
        "" if secure else "Serve the site over HTTPS and redirect HTTP to HTTPS."))

    headers = response_headers
    checks = [
        ("Strict-Transport-Security", "HSTS", secure,
         "Present" if "strict-transport-security" in headers else "Missing",
         "Add HSTS after confirming HTTPS works across the whole site."),
        ("Content-Security-Policy", "CSP", True,
         "Present" if "content-security-policy" in headers else "Missing",
         "Define a restrictive Content-Security-Policy and test it before enforcement."),
        ("X-Content-Type-Options", "MIME sniffing protection", True,
         "Present" if headers.get("x-content-type-options", "").lower() == "nosniff" else "Missing or not nosniff",
         "Set X-Content-Type-Options: nosniff."),
        ("X-Frame-Options", "Clickjacking defense", True,
         "Present" if "x-frame-options" in headers or "frame-ancestors" in headers.get("content-security-policy", "") else "Missing",
         "Set frame-ancestors in CSP or an appropriate X-Frame-Options policy."),
        ("Referrer-Policy", "Referrer privacy", True,
         "Present" if "referrer-policy" in headers else "Missing",
         "Set a policy such as strict-origin-when-cross-origin."),
        ("Permissions-Policy", "Browser feature policy", True,
         "Present" if "permissions-policy" in headers else "Missing",
         "Disable browser features the site does not need."),
    ]
    for header, label, applicable, detail, recommendation in checks:
        if not applicable:
            continue
        present = detail == "Present"
        findings.append(_finding(label, "PASS" if present else "REVIEW", detail,
                                 "" if present else recommendation))

    if not cookie_headers:
        findings.append(_finding("Cookie flags", "INFO", "No Set-Cookie header was observed in this response."))
    else:
        for index, cookie in enumerate(cookie_headers, 1):
            lower = cookie.lower()
            missing = []
            if "secure" not in lower: missing.append("Secure")
            if "httponly" not in lower: missing.append("HttpOnly")
            if "samesite=" not in lower: missing.append("SameSite")
            findings.append(_finding(f"Cookie #{index}", "REVIEW" if missing else "PASS",
                "Missing attributes: " + ", ".join(missing) if missing else "Secure, HttpOnly, and SameSite attributes observed.",
                "Set appropriate Secure, HttpOnly, and SameSite attributes." if missing else ""))

    cors_origin = headers.get("access-control-allow-origin")
    cors_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if cors_origin == "*" and cors_credentials:
        findings.append(_finding(
            "CORS policy", "RISK",
            "Wildcard origin is combined with credential allowance.",
            "Use an explicit trusted-origin allowlist and review credentialed cross-origin access."
        ))
    elif cors_origin == "*":
        findings.append(_finding(
            "CORS policy", "REVIEW",
            "Wildcard Access-Control-Allow-Origin was observed.",
            "Restrict allowed origins if the resource is not intentionally public."
        ))
    elif cors_origin:
        findings.append(_finding(
            "CORS policy", "INFO",
            f"Access-Control-Allow-Origin observed: {cors_origin}",
            "Verify the origin is intentionally trusted."
        ))
    else:
        findings.append(_finding("CORS policy", "INFO", "No CORS allow-origin header observed on this response."))

    server = headers.get("server")
    powered = headers.get("x-powered-by")
    for name, value in (("Server banner", server), ("X-Powered-By", powered)):
        findings.append(_finding(name, "INFO" if value else "PASS",
            f"Header disclosed: {value}" if value else "No disclosure observed.",
            "Consider minimizing unnecessary version/product disclosure." if value else ""))

    return {
        "target": target, "hostname": hostname,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "http_status": status_code, "bytes_read": body_bytes,
        "response_headers": headers, "cookie_headers_observed": len(cookie_headers), "findings": findings,
        "limitations": [
            "One page request only; no crawling, form submission, authentication, fuzzing, or exploit attempts.",
            "A missing header is a review item, not proof of a vulnerability.",
            "This is a configuration review, not a full penetration test."
        ]
    }
