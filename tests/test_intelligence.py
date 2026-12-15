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


def test_reverse_dns_rejects_private_ip_without_network():
    from jarvis_prime.intelligence import reverse_dns_lookup
    with pytest.raises(ValueError, match="globally routable"):
        reverse_dns_lookup("192.168.0.10")


def test_reverse_dns_returns_ptr_result(monkeypatch):
    from jarvis_prime.intelligence import reverse_dns_lookup
    monkeypatch.setattr("jarvis_prime.intelligence.socket.gethostbyaddr",
                        lambda value: ("dns.google", [], ["8.8.8.8"]))
    result = reverse_dns_lookup("8.8.8.8")
    assert result["ptr"] == "dns.google"
    assert result["status"] == "PTR_FOUND"


def test_domain_mail_posture_summarizes_spf_and_dmarc(monkeypatch):
    from jarvis_prime.intelligence import domain_mail_posture
    def fake_records(host):
        if host.startswith("_dmarc."):
            return {"records": {"TXT": ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.org"']}}
        return {"records": {"TXT": ['"v=spf1 include:_spf.example.org -all"']}}
    monkeypatch.setattr("jarvis_prime.intelligence.dns_records", fake_records)
    result = domain_mail_posture("example.org")
    assert result["spf"]["present"] is True
    assert result["dmarc"]["present"] is True
    assert result["assessment"]["dmarc_enforcement"] == "ENFORCEMENT_POLICY_PRESENT"


def test_domain_mail_posture_rejects_url():
    from jarvis_prime.intelligence import domain_mail_posture
    with pytest.raises(ValueError):
        domain_mail_posture("https://example.org")


def test_dns_records_queries_caa_records(monkeypatch):
    import dns.resolver
    from jarvis_prime.intelligence import dns_records

    queried = []

    class Answer(list):
        rrset = True

    class FakeResolver:
        lifetime = None

        def resolve(self, hostname, record_type, raise_on_no_answer=False):
            queried.append(record_type)
            return Answer([type("Record", (), {"to_text": lambda self: "0 issue \"letsencrypt.org\""})()]) if record_type == "CAA" else Answer()

    monkeypatch.setattr(dns.resolver, "Resolver", FakeResolver)
    result = dns_records("example.org")
    assert "CAA" in queried
    assert result["records"]["CAA"] == ['0 issue "letsencrypt.org"']



def test_dnssec_posture_reports_record_presence_without_claiming_validation(monkeypatch):
    from jarvis_prime.intelligence import dnssec_posture

    monkeypatch.setattr(
        "jarvis_prime.intelligence.dns_records",
        lambda host: {"records": {"DS": ["12345 13 2 ABCD"], "DNSKEY": ["257 3 13 ABCD"]}},
    )
    result = dnssec_posture("Example.org")
    assert result["domain"] == "example.org"
    assert result["status"] == "RECORDS_PRESENT"
    assert any("not proof" in item for item in result["limitations"])


def test_dnssec_posture_rejects_url():
    from jarvis_prime.intelligence import dnssec_posture
    with pytest.raises(ValueError):
        dnssec_posture("https://example.org")


def test_rdap_lookup_normalizes_domain_and_summarizes_response(monkeypatch):
    import json
    from jarvis_prime.intelligence import rdap_lookup

    payload = {
        "objectClassName": "domain",
        "ldhName": "EXAMPLE.ORG",
        "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.ORG"}],
    }

    class FakeResponse:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, size):
            return json.dumps(payload).encode()

    monkeypatch.setattr("jarvis_prime.intelligence.urlopen", lambda *args, **kwargs: FakeResponse())
    result = rdap_lookup("Example.ORG")
    assert result["query"] == "example.org"
    assert result["query_type"] == "domain"
    assert result["status"] == "FOUND"
    assert result["events"][0]["action"] == "registration"
    assert result["nameservers"] == ["NS1.EXAMPLE.ORG"]


def test_rdap_lookup_rejects_private_ip_without_network():
    from jarvis_prime.intelligence import rdap_lookup
    with pytest.raises(ValueError, match="globally routable"):
        rdap_lookup("192.168.1.10")


@pytest.mark.parametrize("value", ["https://example.org", "user@example.org", "localhost", "bad..example.org"])
def test_rdap_lookup_rejects_invalid_input(value):
    from jarvis_prime.intelligence import rdap_lookup
    with pytest.raises(ValueError):
        rdap_lookup(value)


def test_rdap_lookup_rejects_oversized_provider_response(monkeypatch):
    from jarvis_prime.intelligence import rdap_lookup

    class FakeResponse:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, size):
            return b"x" * size

    monkeypatch.setattr("jarvis_prime.intelligence.urlopen", lambda *args, **kwargs: FakeResponse())
    with pytest.raises(ValueError, match="1 MiB"):
        rdap_lookup("example.org")
