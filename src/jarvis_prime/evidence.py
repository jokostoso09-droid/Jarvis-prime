"""Evidence hashing for authorized digital investigations."""
from __future__ import annotations
import hashlib
from pathlib import Path
from .database import Database, utcnow

def sha256_file(path: str | Path) -> tuple[str, int]:
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(target)
    digest = hashlib.sha256()
    size = 0
    with target.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size

def register_evidence(db: Database, path: str | Path,
                      investigation_id: int | None = None) -> dict:
    target = Path(path).resolve()
    digest, size = sha256_file(target)
    with db.connect() as conn:
        cur = conn.execute("""INSERT INTO evidence
            (investigation_id,path,sha256,size_bytes,recorded_at) VALUES(?,?,?,?,?)""",
            (investigation_id, str(target), digest, size, utcnow()))
        evidence_id = int(cur.lastrowid)
    db.audit("evidence.registered", {"id": evidence_id, "sha256": digest, "size": size})
    return {"id": evidence_id, "path": str(target), "sha256": digest, "size_bytes": size}

def verify_evidence(path: str | Path, expected_sha256: str) -> bool:
    actual, _ = sha256_file(path)
    return actual.lower() == expected_sha256.lower()
