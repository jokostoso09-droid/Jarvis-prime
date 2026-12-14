import hashlib
from jarvis_prime.database import Database
from jarvis_prime.evidence import register_evidence, verify_evidence
from jarvis_prime.osint import classify_ip

def test_record_provenance_and_audit(tmp_path):
    db = Database(tmp_path / "test.db")
    record_id = db.add_record("domain", "example.org", "manual-test")
    rows = db.list_records()
    assert rows[0]["id"] == record_id
    assert rows[0]["source"] == "manual-test"
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 1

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
