from jarvis_prime import workflows


def test_assess_domain_runs_all_modules_and_returns_partial(monkeypatch):
    monkeypatch.setattr(workflows, "dns_records", lambda host: {"hostname": host})
    monkeypatch.setattr(workflows, "rdap_lookup", lambda host: {"query": host})
    monkeypatch.setattr(workflows, "dnssec_posture", lambda host: {"status": "RECORDS_PRESENT"})
    monkeypatch.setattr(workflows, "domain_mail_posture", lambda host: {"spf": {"present": True}})
    monkeypatch.setattr(workflows, "tls_inspect", lambda host: (_ for _ in ()).throw(ValueError("TLS unavailable")))
    result = workflows.assess_domain("Example.org")
    assert result["target"] == "example.org"
    assert result["status"] == "PARTIAL"
    assert set(result["results"]) == {"dns", "rdap", "dnssec", "mail_posture"}
    assert "tls" in result["errors"]


def test_assess_ip_runs_three_modules(monkeypatch):
    monkeypatch.setattr(workflows, "ip_intelligence", lambda value: {"ip": value})
    monkeypatch.setattr(workflows, "rdap_lookup", lambda value: {"query": value})
    monkeypatch.setattr(workflows, "reverse_dns_lookup", lambda value: {"ip": value})
    result = workflows.assess_ip("8.8.8.8")
    assert result["status"] == "COMPLETED"
    assert len(result["modules_run"]) == 3


def test_assess_domain_rejects_url():
    import pytest
    with pytest.raises(ValueError):
        workflows.assess_domain("https://example.org")
