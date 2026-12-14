"""Passive OSINT helpers. No scanning or authentication attempts are performed."""
from __future__ import annotations
import ipaddress
import socket

def classify_ip(address: str) -> dict:
    ip = ipaddress.ip_address(address)
    return {
        "address": str(ip),
        "version": ip.version,
        "is_global": ip.is_global,
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback,
        "is_reserved": ip.is_reserved,
        "is_multicast": ip.is_multicast,
    }

def dns_lookup(hostname: str) -> dict:
    host = hostname.strip().rstrip(".")
    if not host or "/" in host or " " in host:
        raise ValueError("Provide a hostname, not a URL or path")
    results = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    addresses = sorted({item[4][0] for item in results})
    return {"hostname": host, "addresses": [
        classify_ip(address) for address in addresses
    ]}
