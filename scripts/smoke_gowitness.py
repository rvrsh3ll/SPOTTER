#!/usr/bin/env python3
"""Offline contract for gowitness ingest: sqlite zip, v2 urls table, JSONL, context stamp.

    python3 scripts/smoke_gowitness.py
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import gowitness_parser as gw  # noqa: E402
import upload_router as ur  # noqa: E402

failures = 0


def check(cond, label):
    global failures
    if cond:
        print(f"  ok    {label}")
    else:
        failures += 1
        print(f"  FAIL  {label}")


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body in members.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _sqlite(table, extra_sql=""):
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    con = sqlite3.connect(path)
    try:
        con.execute(
            f"""CREATE TABLE {table} (
                id integer primary key,
                url text,
                final_url text,
                response_code int,
                response_reason text,
                protocol text,
                title text,
                perception_hash text,
                filename text,
                failed int,
                failed_reason text
            )"""
        )
        con.execute(
            f"""INSERT INTO {table}
                (id, url, final_url, response_code, response_reason, protocol,
                 title, perception_hash, filename, failed, failed_reason)
                VALUES (1, 'https://vpn.example.com/login',
                        'https://vpn.example.com/login', 200, 'OK', 'https',
                        'VPN Login', 'abc123', 'screenshots/vpn.jpg', 0, '')"""
        )
        con.execute(
            """CREATE TABLE technologies (
                id integer primary key, result_id int, url_id int, value text)"""
        )
        fk = "result_id" if table == "results" else "url_id"
        con.execute(
            f"INSERT INTO technologies (id, {fk}, value) VALUES (1, 1, 'Fortinet')"
        )
        con.execute(
            """CREATE TABLE headers (
                id integer primary key, result_id int, url_id int, key text, value text)"""
        )
        con.execute(
            f"INSERT INTO headers (id, {fk}, key, value) VALUES (1, 1, 'Server', 'xxxxxxxx-xxxxx')"
        )
        if extra_sql:
            con.executescript(extra_sql)
        con.commit()
    finally:
        con.close()
    with open(path, "rb") as fh:
        blob = fh.read()
    os.unlink(path)
    return blob


def _website(nodes):
    return next(n for n in nodes if n.get("entity_type") == "Website")


def main():
    print("gowitness ingest")
    shot = tempfile.mkdtemp(prefix="gw-shots-")
    jpeg = b"\xff\xd8\xff\xd9"
    db = _sqlite("results")
    data = _zip({
        "gowitness.sqlite3": db,
        "screenshots/vpn.jpg": jpeg,
    })
    check(ur.detect_format(data, "gw-out.zip") == "gowitness",
          "detect_format routes a sqlite zip to gowitness")
    check(ur.detect_format(_zip({
        "Requests.csv": "URL\n",
        "screens/a.png": "PNG",
    }), "ew.zip") == "eyewitness",
          "an EyeWitness zip is still eyewitness")

    res = gw.parse_bytes(data, sketch_id="sk-1", screenshots_dir=shot)
    node = _website(res.nodes)
    props = node["data"]
    check(props["url"] == "https://vpn.example.com/login", "url preserved")
    check(props["source"] == "gowitness", "source is gowitness")
    check(props["title"] == "VPN Login", "title preserved")
    check(props["technologies"] == "Fortinet", "technology joined from the child table")
    check("xxxxxxxx-xxxxx" in props["server"], "server header kept as context")
    check(props["is_high_value"] is True, "VPN login is high-value")
    check(props["screenshot_url"].endswith(".jpg"), "jpeg screenshot URL keeps its extension",)
    check(props["screenshot_url"].startswith("/screenshots/sk-1/"), "screenshot is sketch-scoped")
    check(os.path.isfile(os.path.join(shot, "sk-1", os.path.basename(props["screenshot_url"]))),
          "jpeg bytes were copied to the screenshots dir")

    ur.SCREENSHOTS_DIR = shot
    routed = ur.route_bytes(
        data, filename="gw-out.zip", ingest=False, sketch_id="sk-1",
        context="external VPN sweep, April",
    )
    stamped = _website(routed["nodes"])["data"].get("ingest_context")
    check(stamped == "external VPN sweep, April",
          "Ingest Context is stamped on the website")
    check(routed["format"] == "gowitness", "route_bytes reports gowitness")

    v2 = _zip({
        "gowitness.sqlite3": _sqlite("urls"),
        "screenshots/vpn.jpg": jpeg,
    })
    res2 = gw.parse_bytes(v2, sketch_id="sk-1", screenshots_dir=shot)
    check(_website(res2.nodes)["data"]["technologies"] == "Fortinet",
          "v2 urls table still joins technologies")

    line = json.dumps({
        "url": "https://cam.example.com/",
        "response_code": 200,
        "title": "Hikvision camera",
        "file_name": "screenshots/cam.png",
        "failed": False,
        "technologies": [{"value": "Hikvision"}],
    })
    jl = _zip({
        "gowitness.jsonl": line + "\n",
        "screenshots/cam.png": b"\x89PNG\r\n\x1a\n",
    })
    check(ur.detect_format(jl, "out.zip") == "gowitness", "jsonl zip is gowitness")
    res3 = gw.parse_bytes(jl, sketch_id="sk-1", screenshots_dir=shot)
    p3 = _website(res3.nodes)["data"]
    check(p3["technologies"] == "Hikvision", "jsonl technologies")
    check(p3["screenshot_url"].endswith(".png"), "png screenshot from jsonl")
    check(p3["is_high_value"] is True, "camera title is high-value")

    loose = line.encode()
    check(ur.detect_format(loose, "gowitness.jsonl") == "gowitness",
          "a loose gowitness jsonl is not generic JSON")

    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ingest_gowitness.py")
    proc = subprocess.run(["sh", script, "rustecdrone.ru"], capture_output=True, text=True)
    blob = (proc.stdout or "") + (proc.stderr or "")
    noisy = "command not found" in blob or "No such file" in blob
    check(proc.returncode != 0 and "does not scan a domain" in blob and not noisy,
          "sh ingest_gowitness.py <domain> refuses the domain instead of parsing the file as shell"
          + ("" if not noisy and "does not scan a domain" in blob else " :: " + blob[:400].replace("\n", " | ")))

    print(f"\ndone, failures={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
