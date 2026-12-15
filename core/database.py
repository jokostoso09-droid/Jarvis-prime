"""SQLite session store and external-tool registry."""
from __future__ import annotations
import json, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS scan_sessions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
 module TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL,
 data_state TEXT NOT NULL, raw_output TEXT NOT NULL, parsed_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_registry (
 tool_name TEXT PRIMARY KEY, category TEXT NOT NULL, binary_path TEXT,
 version TEXT, is_installed INTEGER NOT NULL DEFAULT 0, last_checked TEXT NOT NULL
);
"""
def utcnow():
    return datetime.now(timezone.utc).isoformat()
class Database:
    def __init__(self,path="data/jarvis_prime.db"):
        self.path=Path(path).expanduser()
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as conn: conn.executescript(SCHEMA)
    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn=sqlite3.connect(self.path,timeout=20)
        conn.row_factory=sqlite3.Row
        conn.execute("PRAGMA busy_timeout=20000")
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    def save_session(self,module,target,status,raw_output,parsed=None,data_state="RAW_AND_PARSED"):
        with self.connect() as conn:
            cur=conn.execute("""INSERT INTO scan_sessions
              (timestamp,module,target,status,data_state,raw_output,parsed_json) VALUES(?,?,?,?,?,?,?)""",
              (utcnow(),module,target,status,data_state,
               json.dumps(parsed if parsed is not None else {},ensure_ascii=False,default=str)))
            return int(cur.lastrowid)
    def upsert_tool(self,name,category,path,version,installed):
        with self.connect() as conn:
            conn.execute("""INSERT INTO tool_registry
              (tool_name,category,binary_path,version,is_installed,last_checked) VALUES(?,?,?,?,?,?)
              ON CONFLICT(tool_name) DO UPDATE SET category=excluded.category,binary_path=excluded.binary_path,
              version=excluded.version,is_installed=excluded.is_installed,last_checked=excluded.last_checked""",
              (name,category,path,version,int(installed),utcnow()))
    def sessions(self,limit=100):
        with self.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM scan_sessions ORDER BY id DESC LIMIT ?",(max(1,min(limit,1000)),))]
    def session(self,session_id):
        with self.connect() as conn:
            row=conn.execute("SELECT * FROM scan_sessions WHERE id=?",(session_id,)).fetchone()
            return dict(row) if row else None
    def tools(self):
        with self.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM tool_registry ORDER BY category,tool_name")]
