import subprocess
import pytest
from jarvis_prime import integrations


def test_nmap_requires_explicit_authorization():
    with pytest.raises(ValueError, match="Wajib"):
        integrations.nmap_single_host_audit("example.org")


def test_nmap_rejects_url_and_cidr_before_running(monkeypatch):
    monkeypatch.setattr(integrations.shutil, "which", lambda _name: "/usr/bin/nmap")
    with pytest.raises(ValueError):
        integrations.nmap_single_host_audit("https://example.org", True, "I OWN OR AM AUTHORIZED")
    with pytest.raises(ValueError):
        integrations.nmap_single_host_audit("192.0.2.0/24", True, "I OWN OR AM AUTHORIZED")


def test_nmap_parses_xml_with_bounded_command(monkeypatch):
    monkeypatch.setattr(integrations.shutil, "which", lambda _name: "/usr/bin/nmap")
    captured = {}
    xml = '<nmaprun><host><address addr="192.0.2.10"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="test" version="1"/></port></ports></host></nmaprun>'
    def fake_run(command, **kwargs):
        captured["command"] = command
        captured.update(kwargs)
        return subprocess.CompletedProcess(command, 0, xml, "")
    monkeypatch.setattr(integrations.subprocess, "run", fake_run)
    result = integrations.nmap_single_host_audit("192.0.2.10", True, "I OWN OR AM AUTHORIZED")
    assert result["status"] == "COMPLETED"
    assert result["hosts"][0]["ports"][0]["port"] == 443
    assert "--top-ports" in captured["command"]
    assert "100" in captured["command"]
    assert "-oX" in captured["command"]
    assert captured["timeout"] == 330
    assert "-sU" not in captured["command"]


def test_whois_uses_single_argument_and_caps_output(monkeypatch):
    monkeypatch.setattr(integrations.shutil, "which", lambda _name: "/usr/bin/whois")
    captured = {}
    def fake_run(command, **kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, "WHOIS DATA", "")
    monkeypatch.setattr(integrations.subprocess, "run", fake_run)
    result = integrations.whois_lookup("example.org")
    assert result["query"] == "example.org"
    assert captured["command"] == ["/usr/bin/whois", "example.org"]


def test_exiftool_reads_only_existing_local_file(monkeypatch, tmp_path):
    path = tmp_path / "photo.jpg"
    path.write_bytes(b"not-a-real-image")
    monkeypatch.setattr(integrations.shutil, "which", lambda _name: "/usr/bin/exiftool")
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, '[{"SourceFile":"photo.jpg","GPSLatitude":"1.2"}]', "")
    monkeypatch.setattr(integrations.subprocess, "run", fake_run)
    result = integrations.exiftool_metadata(str(path))
    assert result["gps_metadata_present"] is True
    assert result["metadata"]["SourceFile"] == "photo.jpg"


def test_install_hints_returns_detected_tools_and_command(monkeypatch):
    monkeypatch.setattr(integrations.platform, "system", lambda: "Darwin")
    result = integrations.install_hints()
    assert "brew install" in result["install_command"]
    assert {item["key"] for item in result["tools"]} >= {"nmap", "whois", "exiftool"}


def test_optional_install_requires_exact_confirmation(monkeypatch):
    called = []
    monkeypatch.setattr(integrations.subprocess, "run", lambda *a, **k: called.append(a))
    with pytest.raises(ValueError, match="konfirmasi"):
        integrations.install_optional_tools("yes")
    assert called == []


def test_optional_install_termux_executes_package_manager(monkeypatch):
    monkeypatch.setenv("PREFIX", "/data/data/com.termux/files/usr")
    commands = []
    def fake_run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "ok", "")
    monkeypatch.setattr(integrations.subprocess, "run", fake_run)
    result = integrations.install_optional_tools("INSTALL OPTIONAL TOOLS")
    assert result["status"] == "INSTALL_COMMANDS_COMPLETED"
    assert commands[0][:3] == ["pkg", "update", "-y"]
    assert commands[1][:3] == ["pkg", "install", "-y"]
