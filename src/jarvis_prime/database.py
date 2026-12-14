"""SQLite persistence with provenance and append-only audit events."""
from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS investigations (
 id INTEGER PRIMARY KEY, title TEXT NOT NULL, notes TEXT DEFAULT '',
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intelligence_records (
 id INTEGER PRIMARY KEY, investigation_id INTEGER, kind TEXT NOT NULL,
 value TEXT NOT NULL, source TEXT NOT NULL, collected_at TEXT NOT NULL,
 metadata_json TEXT NOT NULL DEFAULT '{}',
 FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);
CREATE TABLE IF NOT EXISTS evidence (
 id INTEGER PRIMARY KEY, investigation_id INTEGER, path TEXT NOT NULL,
 sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL, recorded_at TEXT NOT NULL,
 FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);
CREATE TABLE IF NOT EXISTS audit_events (
 id INTEGER PRIMARY KEY, action TEXT NOT NULL, detail_json TEXT NOT NULL,
 created_at TEXT NOT NULL
);
"""

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()

class Database:
    def __init__(self, path: str | Path = "data/jarvis_prime.db"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript(SCHEMA)

    def connect(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def audit(self, action: str, detail: dict):
        with self.connect() as db:
            db.execute("INSERT INTO audit_events(action,detail_json,created_at) VALUES(?,?,?)",
                       (action, json.dumps(detail, sort_keys=True), utcnow()))

    def add_record(self, kind: str, value: str, source: str,
                   investigation_id: int | None = None, metadata: dict | None = None) -> int:
        if not kind.strip() or not value.strip() or not source.strip():
            raise ValueError("kind, value, and source are required")
        with self.connect() as db:
            cur = db.execute("""INSERT INTO intelligence_records
                (investigation_id,kind,value,source,collected_at,metadata_json)
                VALUES(?,?,?,?,?,?)""",
                (investigation_id, kind, value, source, utcnow(),
                 json.dumps(metadata or {}, sort_keys=True)))
            record_id = int(cur.lastrowid)
        self.audit("intelligence.record.added", {"id": record_id, "kind": kind, "source": source})
        return record_id

    def list_records(self, limit: int = 100):
        limit = max(1, min(int(limit), 1000))
        with self.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM intelligence_records ORDER BY id DESC LIMIT ?", (limit,))]
