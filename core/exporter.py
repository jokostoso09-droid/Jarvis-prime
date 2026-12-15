"""Export saved scan sessions as JSON, Markdown and standalone dark HTML."""
from __future__ import annotations
import html, json
from pathlib import Path
from core.database import Database
def export_sessions(db: Database | None=None, output_dir: str="exports", fmt: str="all"):
    store=db or Database(); rows=store.sessions(1000)
    destination=Path(output_dir); destination.mkdir(parents=True,exist_ok=True)
    payload={"product":"JARVIS PRIME","sessions":rows}; written=[]
    if fmt in ("all","json"):
        path=destination/"jarvis_sessions.json"
        path.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding="utf-8"); written.append(path)
    if fmt in ("all","md"):
        lines=["# JARVIS PRIME — Session Report","",f"Total sessions: {len(rows)}",""]
        for row in rows:
            lines += [f"## Session {row['id']} · {row['module']}",f"- Timestamp: {row['timestamp']}",
              f"- Target: {row['target']}",f"- Status: {row['status']}","",
              "    "+row["raw_output"][:12000].replace("\n","\n    ")," "]
        path=destination/"jarvis_sessions.md"; path.write_text("\n".join(lines),encoding="utf-8"); written.append(path)
    if fmt in ("all","html"):
        cards=[]
        for row in rows:
            cards.append(f"<article><h2>Session {row['id']} · {html.escape(row['module'])}</h2>"
              f"<p>{html.escape(row['timestamp'])} · {html.escape(row['target'])} · {html.escape(row['status'])}</p>"
              f"<pre>{html.escape(row['raw_output'][:12000])}</pre></article>")
        document="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>JARVIS PRIME Report</title><style>
body{background:#080d12;color:#d9f7f2;font:15px system-ui;margin:2rem;max-width:1100px}
h1,h2{color:#43e5df}article{border:1px solid #176d70;border-radius:12px;padding:1rem;margin:1rem 0}
p{color:#8da9ad}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#101a20;padding:1rem;border-radius:8px}
</style><h1>JARVIS PRIME · Session Report</h1>"""+"".join(cards)+"</html>"
        path=destination/"jarvis_sessions.html"; path.write_text(document,encoding="utf-8"); written.append(path)
    return written
