import pytest
from jarvis_prime.web_audit import _validate_target, audit_website


def test_target_rejects_non_http_scheme():
    with pytest.raises(ValueError):
        _validate_target("file:///etc/passwd")


def test_target_rejects_embedded_credentials():
    with pytest.raises(ValueError):
        _validate_target("https://user:pass@example.org")


def test_audit_rejects_private_resolution(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [(None, None, None, None, ("127.0.0.1", 443))]
    monkeypatch.setattr("jarvis_prime.web_audit.socket.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="non-public"):
        audit_website("https://example.org")
