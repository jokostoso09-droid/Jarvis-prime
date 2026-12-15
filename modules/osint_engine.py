"""Public-profile OSINT adapters and local image metadata extraction."""
from __future__ import annotations
import json, shutil, subprocess
from pathlib import Path
from core.database import Database
from core.ui import console

def _run(name,target,cmd,timeout=120):
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout)
    raw=(p.stdout or "")+("\n"+p.stderr if p.stderr else "")
    sid=Database().save_session(name,target,"SUCCESS" if p.returncode==0 else "FAILED",raw,{"command":cmd,"returncode":p.returncode})
    console.print(raw[-15000:] or f"{name}: tidak ada output.")
    return {"session_id":sid,"returncode":p.returncode,"raw_output":raw}

def username_search(username: str, tool="sherlock"):
    if not username or len(username)>64 or not username.replace("_","").replace("-","").isalnum():
        raise ValueError("Username hanya boleh huruf, angka, _ dan - (maksimum 64).")
    if tool=="sherlock":
        binary=shutil.which("sherlock")
        if not binary: raise FileNotFoundError("sherlock belum terpasang.")
        cmd=[binary,username,"--timeout","8","--print-found"]
    elif tool=="maigret":
        binary=shutil.which("maigret")
        if not binary: raise FileNotFoundError("maigret belum terpasang.")
        cmd=[binary,username,"--timeout","8","--no-progressbar"]
    else: raise ValueError("Pilih sherlock atau maigret.")
    return _run(tool,username,cmd,180)

def email_check(email: str):
    if len(email)>254 or email.count("@")!=1: raise ValueError("Format email tidak valid.")
    binary=shutil.which("holehe")
    if not binary: raise FileNotFoundError("holehe belum terpasang.")
    return _run("holehe",email,[binary,email,"--only-used"],120)

def image_metadata(path: str):
    file=Path(path).expanduser()
    if not file.is_file(): raise FileNotFoundError(file)
    binary=shutil.which("exiftool")
    if binary:
        cmd=[binary,"-json","-G","-a",str(file)]
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        raw=p.stdout or p.stderr
        try: parsed=json.loads(raw)
        except json.JSONDecodeError: parsed={"raw":raw}
    else:
        try:
            from PIL import Image,ExifTags
            with Image.open(file) as image:
                exif=image.getexif()
                parsed={ExifTags.TAGS.get(k,str(k)):str(v) for k,v in exif.items()}
            raw=json.dumps(parsed,indent=2,ensure_ascii=False)
        except ImportError as exc: raise FileNotFoundError("Pasang ExifTool atau Pillow.") from exc
    sid=Database().save_session("image-metadata",str(file),"COMPLETED",raw,parsed)
    console.print(raw[:12000]); return {"session_id":sid,"metadata":parsed}
