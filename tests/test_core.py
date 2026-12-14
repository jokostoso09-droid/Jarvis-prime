import hashlib
import pytest

from jarvis_prime.cli import main
from jarvis_prime.database import Database
from jarvis_prime.evidence import register_evidence, verify_evidence
from jarvis_prime.osint import classify_ip, dns_lookup


def test_record_provenance_and_audit(tmp_path):
    db = Database(tmp_path / "test.db")
    record_id = db.add_record("domain", "example.org", "manual-test")
    rows = db.list_records()
    assert rows[0]["id"] == record_id
    assert rows[0]["source"] == "manual-test"
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 1


def test_investigation_lifecycle_and_record_link(tmp_path):
    db = Database(tmp_path / "test.db")
    investigation_id = db.create_investigation("Case Alpha", "Authorized lab exercise")
    record_id = db.add_record(
        "domain", "example.org", "manual", investigation_id=investigation_id
    )
    investigation = db.list_investigations()[0]
    record = db.list_records()[0]
    assert investigation["id"] == investigation_id
    assert investigation["title"] == "Case Alpha"
    assert record["id"] == record_id
    assert record["investigation_id"] == investigation_id
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 2


def test_investigation_requires_title(tmp_path):
    db = Database(tmp_path / "test.db")
    with pytest.raises(ValueError):
        db.create_investigation("   ")


def test_record_rejects_invalid_investigation_reference(tmp_path):
    db = Database(tmp_path / "test.db")
    with pytest.raises(Exception):
        db.add_record("domain", "example.org", "manual", investigation_id=999)


def test_evidence_hash(tmp_path):
    sample = tmp_path / "evidence.bin"
    sample.write_bytes(b"JARVIS PRIME evidence")
    db = Database(tmp_path / "test.db")
    item = register_evidence(db, sample)
    assert item["sha256"] == hashlib.sha256(sample.read_bytes()).hexdigest()
    assert verify_evidence(sample, item["sha256"])
    sample.write_bytes(b"modified")
    assert not verify_evidence(sample, item["sha256"])


def test_ip_classification():
    result = classify_ip("127.0.0.1")
    assert result["is_loopback"] is True
    assert result["version"] == 4
    assert classify_ip("2001:4860:4860::8888")["version"] == 6


def test_dns_lookup_rejects_url_and_path():
    with pytest.raises(ValueError):
        dns_lookup("https://example.org/path")
    with pytest.raises(ValueError):
        dns_lookup("example.org/path")


def test_cli_case_and_record_commands(tmp_path, monkeypatch, capsys):
    db_path = str(tmp_path / "cli.db")
    monkeypatch.setattr(
        "sys.argv",
        ["jarvis-prime", "case-create", "--title", "CLI Case", "--db", db_path],
    )
    main()
    assert '"case_id": 1' in capsys.readouterr().out

    monkeypatch.setattr(
        "sys.argv",
        [
            "jarvis-prime", "record-add", "--kind", "domain",
            "--value", "example.org", "--source", "cli-test",
            "--case-id", "1", "--db", db_path,
        ],
    )
    main()
    assert '"record_id": 1' in capsys.readouterr().out

    monkeypatch.setattr(
        "sys.argv", ["jarvis-prime", "case-list", "--db", db_path]
    )
    main()
    assert "CLI Case" in capsys.readouterr().out


def test_cli_evidence_registration_and_verification(tmp_path, monkeypatch, capsys):
    sample = tmp_path / "evidence.dat"
    sample.write_bytes(b"forensic sample")
    db_path = str(tmp_path / "cli.db")

    monkeypatch.setattr(
        "sys.argv",
        ["jarvis-prime", "evidence-add", str(sample), "--db", db_path],
    )
    main()
    output = capsys.readouterr().out
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    assert digest in output

    monkeypatch.setattr(
        "sys.argv",
        ["jarvis-prime", "evidence-verify", str(sample), "--sha256", digest],
    )
    main()
    assert '"valid": true' in capsys.readouterr().out
