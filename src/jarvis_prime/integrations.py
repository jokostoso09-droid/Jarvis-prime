"""Safe external tool discovery and bounded adapters."""
from __future__ import annotations
import ipaddress, os, platform, re, shutil, subprocess
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
@dataclass(frozen=True)
class ExternalTool:
    key: str
    binary: str
    purpose: str
    install_hint: str
    safety: str = "local/passive"
TOOLS = (
    ExternalTool("nmap", "nmap", "Single-host service inventory with conservative TCP settings.", "Install nmap with the OS package manager.", "authorized-active"),
    ExternalTool("whois", "whois", "Legacy registration lookup; RDAP is preferred.", "Install whois with the OS package manager."),
    ExternalTool("exiftool", "exiftool", "Extended local-file metadata extraction.", "Install exiftool with the OS package manager."),
    ExternalTool("jq", "jq", "Local JSON inspection utility.", "Install jq with the OS package manager."),
    ExternalTool("openssl", "openssl", "Local cryptographic utility and certificate diagnostics.", "Install openssl with the OS package manager."),
)
def tool_catalog() -> list[dict]:
    rows = []
    for tool in TOOLS:
        row = asdict(tool); row["installed"] = shutil.which(tool.binary) is not None
        row["path"] = shutil.which(tool.binary); rows.append(row)
    return rows
def _validate_single_host(value: str) -> str:
    host = value.strip()
    if not host or len(host) > 253 or any(char in host for char in "/\\ \t\r\n"):
        raise ValueError("Masukkan satu hostname atau IP saja; CIDR dan URL tidak diterima.")
    try: return ipaddress.ip_address(host).compressed
    except ValueError:
        try: normalized = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc: raise ValueError("Hostname tidak valid.") from exc
        label = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        if len(normalized) > 253 or len(normalized.split(".")) < 2 or any(not label.fullmatch(x) for x in normalized.split(".")):
            raise ValueError("Masukkan hostname publik yang valid atau alamat IP tunggal.")
        return normalized
def nmap_single_host_audit(target: str, authorized: bool = False, confirmation: str = "") -> dict:
    if not authorized or confirmation != "I OWN OR AM AUTHORIZED":
        raise ValueError('Wajib --authorized dan konfirmasi persis: "I OWN OR AM AUTHORIZED".')
    binary = shutil.which("nmap")
    if not binary: raise ValueError("Nmap belum terpasang. Lihat perintah setup-tools.")
    host = _validate_single_host(target)
    command = [binary, "-sT", "-sV", "--version-light", "--top-ports", "100", "-T2",
               "--max-retries", "1", "--host-timeout", "5m", "--reason", "-oX", "-", host]
    try: completed = subprocess.run(command, capture_output=True, text=True, timeout=330, check=False)
    except subprocess.TimeoutExpired as exc: raise ValueError("Nmap mencapai batas waktu 330 detik.") from exc
    if completed.returncode not in (0, 1): raise ValueError((completed.stderr or "Nmap gagal").strip()[:1000])
    try: root = ET.fromstring(completed.stdout)
    except ET.ParseError as exc: raise ValueError("Nmap tidak menghasilkan XML yang valid.") from exc
    hosts = []
    for node in root.findall("host"):
        ports = []
        for port in node.findall("./ports/port"):
            state, service = port.find("state"), port.find("service")
            ports.append({"protocol": port.attrib.get("protocol"), "port": int(port.attrib.get("portid", "0")),
                          "state": state.attrib.get("state") if state is not None else "unknown",
                          "service": service.attrib.get("name") if service is not None else None,
                          "product": service.attrib.get("product") if service is not None else None,
                          "version": service.attrib.get("version") if service is not None else None})
        hosts.append({"addresses": [x.attrib.get("addr") for x in node.findall("address")], "ports": ports})
    return {"tool": "nmap", "target": host, "status": "COMPLETED" if completed.returncode == 0 else "COMPLETED_WITH_WARNINGS",
            "hosts": hosts, "command_profile": "TCP connect, top 100 ports, light version detection, T2, one host only; no NSE scripts, UDP, evasion, or brute force.",
            "limitations": ["Only assess systems you own or are explicitly authorized to test.", "Filtered/closed ports do not prove a service is absent.", "Inventory only; not a vulnerability assessment."]}
def install_hints() -> dict:
    system = platform.system().lower()
    if "com.termux" in os.environ.get("PREFIX", ""): command = "pkg update && pkg install nmap whois exiftool jq openssl"
    elif system == "darwin": command = "brew install nmap whois exiftool jq openssl"
    elif system == "linux":
        try:
            with open("/etc/os-release", encoding="utf-8") as stream: release = stream.read().lower()
        except OSError: release = ""
        if "id=arch" in release or "id=manjaro" in release: command = "sudo pacman -S --needed nmap whois perl-image-exiftool jq openssl"
        elif any(x in release for x in ("fedora", "rhel", "centos")): command = "sudo dnf install -y nmap whois perl-Image-ExifTool jq openssl"
        else: command = "sudo apt update && sudo apt install -y nmap whois libimage-exiftool-perl jq openssl"
    else: command = "Install Nmap, WHOIS, ExifTool, jq and OpenSSL with your OS package manager."
    return {"tools": tool_catalog(), "install_command": command,
            "note": "JARVIS core runs without optional binaries. No exploit, credential-attack, or traffic-interception frameworks are installed."}
