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


def test_audit_checks_each_set_cookie_header(monkeypatch):
    from email.message import Message
    from types import SimpleNamespace

    class FakeResponse:
        status = 200
        def __init__(self):
            self.headers = Message()
            self.headers.add_header("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Lax")
            self.headers.add_header("Set-Cookie", "prefs=dark")
            self.headers.add_header("Access-Control-Allow-Origin", "*")
            self.headers.add_header("Access-Control-Allow-Credentials", "true")
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, limit): return b"ok"
        def geturl(self): return "https://example.org/"

    class FakeOpener:
        def open(self, request, timeout): return FakeResponse()

    monkeypatch.setattr("jarvis_prime.web_audit._validate_target", lambda url: (url, "example.org"))
    monkeypatch.setattr("jarvis_prime.web_audit.build_opener", lambda handler: FakeOpener())
    result = audit_website("https://example.org/")
    cookies = [item for item in result["findings"] if item["check"].startswith("Cookie #")]
    assert result["cookie_headers_observed"] == 2
    assert len(cookies) == 2
    assert cookies[0]["status"] == "PASS"
    assert cookies[1]["status"] == "REVIEW"
    cors = next(item for item in result["findings"] if item["check"] == "CORS policy")
    assert cors["status"] == "RISK"
