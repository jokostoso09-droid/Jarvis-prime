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


def whois_lookup(value: str) -> dict:
    """Run a bounded WHOIS lookup for one public domain or globally routable IP."""
    item = value.strip()
    if not item or len(item) > 253 or any(ch in item for ch in "/\\ \t\r\n@"):
        raise ValueError("Masukkan satu domain atau IP publik, bukan URL/email.")
    try:
        address = ipaddress.ip_address(item)
        if not address.is_global:
            raise ValueError("WHOIS IP lookup hanya menerima IP global.")
        query = address.compressed
    except ValueError as ip_error:
        if "hanya menerima" in str(ip_error):
            raise
        query = _validate_single_host(item)
    binary = shutil.which("whois")
    if not binary:
        raise ValueError("WHOIS belum terpasang. Lihat setup-tools.")
    try:
        completed = subprocess.run([binary, query], capture_output=True, text=True, timeout=25, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("WHOIS lookup melewati batas waktu 25 detik.") from exc
    output = (completed.stdout or completed.stderr or "").strip()
    if not output:
        raise ValueError("WHOIS provider tidak mengembalikan data.")
    return {"tool": "whois", "query": query, "status": "COMPLETED" if completed.returncode == 0 else "COMPLETED_WITH_WARNINGS",
            "output": output[:64000], "truncated": len(output) > 64000,
            "note": "WHOIS text is registry-provided and may be redacted, stale, or inaccurate; it does not prove identity or current control."}


def exiftool_metadata(path: str) -> dict:
    """Extract metadata from a local file only, using ExifTool JSON output."""
    from pathlib import Path
    target = Path(path).expanduser()
    if not target.is_file():
        raise ValueError("File lokal tidak ditemukan.")
    binary = shutil.which("exiftool")
    if not binary:
        raise ValueError("ExifTool belum terpasang. Gunakan metadata bawaan dengan Pillow atau lihat setup-tools.")
    try:
        completed = subprocess.run([binary, "-json", "--", str(target)], capture_output=True, text=True, timeout=20, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("ExifTool melewati batas waktu 20 detik.") from exc
    if completed.returncode != 0:
        raise ValueError((completed.stderr or "ExifTool gagal").strip()[:1000])
    import json
    try:
        rows = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError("ExifTool menghasilkan JSON tidak valid.") from exc
    if not isinstance(rows, list) or not rows:
        raise ValueError("ExifTool tidak mengembalikan metadata.")
    metadata = rows[0]
    gps = any(key.startswith("GPS") for key in metadata)
    return {"file": target.name, "tool": "exiftool", "metadata": metadata, "gps_metadata_present": gps,
            "note": "Metadata dapat dihapus atau dimanipulasi; EXIF bukan bukti tunggal lokasi/waktu pengambilan."}


def install_optional_tools(confirmation: str = "") -> dict:
    """Install the optional utility set only after an explicit confirmation phrase."""
    if confirmation != "INSTALL OPTIONAL TOOLS":
        raise ValueError('Wajib konfirmasi persis: "INSTALL OPTIONAL TOOLS".')
    system = platform.system().lower()
    if "com.termux" in os.environ.get("PREFIX", ""):
        commands = [["pkg", "update", "-y"], ["pkg", "install", "-y", "nmap", "whois", "exiftool", "jq", "openssl"]]
    elif system == "darwin":
        if not shutil.which("brew"):
            raise ValueError("Homebrew tidak ditemukan. Instal Homebrew terlebih dahulu.")
        commands = [["brew", "install", "nmap", "whois", "exiftool", "jq", "openssl"]]
    elif system == "linux":
        try:
            with open("/etc/os-release", encoding="utf-8") as stream: release = stream.read().lower()
        except OSError:
            release = ""
        if "id=arch" in release or "id=manjaro" in release:
            commands = [["sudo", "pacman", "-S", "--needed", "--noconfirm", "nmap", "whois", "perl-image-exiftool", "jq", "openssl"]]
        elif any(x in release for x in ("fedora", "rhel", "centos")):
            commands = [["sudo", "dnf", "install", "-y", "nmap", "whois", "perl-Image-ExifTool", "jq", "openssl"]]
        else:
            commands = [["sudo", "apt-get", "update"], ["sudo", "apt-get", "install", "-y", "nmap", "whois", "libimage-exiftool-perl", "jq", "openssl"]]
    else:
        raise ValueError("Platform ini belum memiliki installer otomatis; gunakan petunjuk package manager.")
    results = []
    for command in commands:
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=1800, check=False)
        except subprocess.TimeoutExpired as exc:
            raise ValueError("Instalasi paket melewati batas waktu 30 menit.") from exc
        results.append({"command": command, "returncode": completed.returncode,
                        "output": (completed.stdout or completed.stderr or "")[-4000:]})
        if completed.returncode != 0:
            raise ValueError(f"Package manager gagal ({completed.returncode}): {results[-1]['output']}")
    return {"status": "INSTALL_COMMANDS_COMPLETED", "commands": results, "tools_after_install": tool_catalog(),
            "note": "Sebagian paket mungkin tidak tersedia pada semua mirror atau repository. Periksa status tools di atas."}
