import pytest
from jarvis_prime.intelligence import email_domain_check, tls_inspect, triage_indicator


def test_ioc_triage_recognizes_ip_and_does_not_claim_reputation():
    result = triage_indicator("8.8.8.8")
    assert result["type"] == "ip"
    assert result["normalized"] == "8.8.8.8"
    assert result["reputation"] == "NOT_CHECKED"


def test_ioc_triage_recognizes_sha256():
    digest = "A" * 64
    result = triage_indicator(digest)
    assert result["type"] == "sha256"
    assert result["normalized"] == digest.lower()


@pytest.mark.parametrize("value", ["not an indicator", "localhost", "https://", "ftp://example.com", "https://user:pass@example.com", "bad..example.com"])
def test_ioc_triage_rejects_invalid_indicator(value):
    with pytest.raises(ValueError):
        triage_indicator(value)


def test_ioc_triage_recognizes_domain_and_url():
    assert triage_indicator("example.org")["type"] == "domain"
    result = triage_indicator("https://example.org/path")
    assert result["type"] == "url"
    assert result["hostname"] == "example.org"


def test_email_check_rejects_invalid_syntax_before_dns():
    with pytest.raises(ValueError, match="Email format"):
        email_domain_check("not-an-email")


def test_tls_inspection_rejects_private_resolution(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [(None, None, None, None, ("127.0.0.1", 443))]
    monkeypatch.setattr("jarvis_prime.intelligence.socket.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="publicly routable"):
        tls_inspect("example.org")


def test_ip_geolocation_rejects_private_ip_without_network():
    from jarvis_prime.intelligence import ip_intelligence
    with pytest.raises(ValueError, match="globally routable"):
        ip_intelligence("192.168.1.1")
