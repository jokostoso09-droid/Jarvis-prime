import json
from pathlib import Path
from core.database import Database
from core.exporter import export_sessions
from core.installer import scan_tools
import main

def test_database_wal_and_session_roundtrip(tmp_path):
    db=Database(tmp_path/"sessions.db")
    with db.connect() as conn:
        mode=conn.execute("PRAGMA journal_mode").fetchone()[0]
        tables={r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert mode.lower()=="wal"
    assert {"scan_sessions","tool_registry"} <= tables
    sid=db.save_session("unit-test","local-file","SUCCESS","real test output",{"ok":True})
    row=db.session(sid)
    assert row["raw_output"]=="real test output"
    assert json.loads(row["parsed_json"])=={"ok":True}

def test_tool_scan_updates_registry(tmp_path):
    db=Database(tmp_path/"tools.db")
    status=scan_tools(db)
    assert "nmap" in status["binaries"]
    assert "rich" in status["python"]
    assert db.tools()

def test_cli_parser_modes():
    args=main.build_parser().parse_args(["scan","192.0.2.1","--authorized","--confirm","I OWN OR AM AUTHORIZED"])
    assert args.command=="scan" and args.authorized
    args=main.build_parser().parse_args(["osint","sample_user"])
    assert args.command=="osint" and args.username=="sample_user"

def test_export_formats(tmp_path):
    db=Database(tmp_path/"export.db")
    db.save_session("test","target","SUCCESS","actual captured output",{"x":1})
    paths=export_sessions(db,str(tmp_path/"exports"))
    assert {p.suffix for p in paths}=={".json",".md",".html"}
    assert all(p.is_file() and p.stat().st_size>0 for p in paths)
    html=(tmp_path/"exports"/"jarvis_sessions.html").read_text()
    assert "actual captured output" in html


def test_assessment_and_export_commands_are_available():
    domain = main.build_parser().parse_args(["assess-domain", "example.org"])
    assert domain.command == "assess-domain" and domain.target == "example.org"
    ip = main.build_parser().parse_args(["assess-ip", "8.8.8.8"])
    assert ip.command == "assess-ip" and ip.target == "8.8.8.8"
    export = main.build_parser().parse_args(["export", "--directory", "reports"])
    assert export.command == "export" and export.directory == "reports"
