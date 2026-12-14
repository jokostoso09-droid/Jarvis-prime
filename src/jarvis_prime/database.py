"""SQLite persistence with provenance and append-only audit events."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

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
    """Small SQLite repository; each operation owns and closes its connection."""

    def __init__(self, path: str | Path = "data/jarvis_prime.db"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def audit(self, action: str, detail: dict):
        with self.connect() as db:
            db.execute(
                "INSERT INTO audit_events(action,detail_json,created_at) VALUES(?,?,?)",
                (action, json.dumps(detail, sort_keys=True), utcnow()),
            )

    def create_investigation(self, title: str, notes: str = "") -> int:
        if not isinstance(title, str) or not title.strip():
            raise ValueError("investigation title is required")
        if not isinstance(notes, str):
            raise ValueError("investigation notes must be text")
        with self.connect() as db:
            cur = db.execute(
                "INSERT INTO investigations(title,notes,created_at) VALUES(?,?,?)",
                (title.strip(), notes, utcnow()),
            )
            investigation_id = int(cur.lastrowid)
        self.audit("investigation.created", {"id": investigation_id, "title": title.strip()})
        return investigation_id

    def list_investigations(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM investigations ORDER BY id DESC LIMIT ?", (limit,)
            )
            return [dict(row) for row in rows]

    def add_record(
        self,
        kind: str,
        value: str,
        source: str,
        investigation_id: int | None = None,
        metadata: dict | None = None,
    ) -> int:
        if not all(isinstance(item, str) and item.strip() for item in (kind, value, source)):
            raise ValueError("kind, value, and source are required text")
        if metadata is not None and not isinstance(metadata, dict):
            raise ValueError("metadata must be a dictionary")
        with self.connect() as db:
            cur = db.execute(
                """INSERT INTO intelligence_records
                (investigation_id,kind,value,source,collected_at,metadata_json)
                VALUES(?,?,?,?,?,?)""",
                (
                    investigation_id,
                    kind.strip(),
                    value.strip(),
                    source.strip(),
                    utcnow(),
                    json.dumps(metadata or {}, sort_keys=True),
                ),
            )
            record_id = int(cur.lastrowid)
        self.audit(
            "intelligence.record.added",
            {"id": record_id, "kind": kind.strip(), "source": source.strip()},
        )
        return record_id

    def list_records(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM intelligence_records ORDER BY id DESC LIMIT ?", (limit,)
            )
            return [dict(row) for row in rows]
