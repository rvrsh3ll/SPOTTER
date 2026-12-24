#!/usr/bin/env python3
"""HTTP API for SPOTTER Active-tab EyeWitness scans.

POST /jobs                 start a scan (async). One scan at a time.
GET  /jobs/<id>            status. No page source.
POST /jobs/<id>/cancel     stop the browser
POST /jobs/<id>/claim-ingest
                           one status poll may import the report
POST /jobs/<id>/ingested   store the import summary
GET  /health
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(os.environ.get("SPOTTER_SCRIPTS_DIR") or "/data/scripts")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import eyewitness_scan  # noqa: E402

DATA = Path(os.environ.get("EYEWITNESS_DATA") or "/data/eyewitness")
PORT = int(os.environ.get("EYEWITNESS_PORT") or "7053")
SAFE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
JOBS: dict[str, dict[str, Any]] = {}
PROCS: dict[str, Any] = {}
LOCK = threading.Lock()


def _public(job: dict[str, Any]) -> dict[str, Any]:
    result = job.get("result") if isinstance(job.get("result"), dict) else {}
    urls = job.get("urls") if isinstance(job.get("urls"), list) else []
    return {
        "ok": True,
        "job_id": job.get("job_id"),
        "campaign_id": job.get("campaign_id"),
        "status": job.get("status"),
        "error": job.get("error") or result.get("error") or "",
        "urls": [str(u) for u in urls][:80],
        "url_count": result.get("url_count", len(urls)),
        "screenshots": result.get("screenshots", 0),
        "requests_csv": bool(result.get("requests_csv")),
        "progress": job.get("progress") or {},
        "options": job.get("options") or {},
        "via": result.get("via") or "",
        "warnings": list(result.get("warnings") or job.get("warnings") or [])[:20],
        "log_tail": result.get("log_tail") or "",
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "elapsed_seconds": result.get("elapsed_seconds"),
        "ingested": job.get("ingested") or None,
        "output_dir": "out" if result.get("requests_csv") else "",
    }


def _job_dir(campaign_id: str, job_id: str) -> Path | None:
    if not SAFE.match(campaign_id or "") or not SAFE.match(job_id or ""):
        return None
    return DATA / campaign_id / job_id


def _find_dir(job_id: str) -> Path | None:
    if not SAFE.match(job_id or "") or not DATA.is_dir():
        return None
    try:
        camps = list(DATA.iterdir())
    except OSError:
        return None
    for camp in camps:
        try:
            if not camp.is_dir() or camp.is_symlink():
                continue
            cand = camp / job_id
            if cand.is_dir() and not cand.is_symlink():
                return cand
        except OSError:
            continue
    return None


def _save(job: dict[str, Any]) -> None:
    path = _job_dir(str(job.get("campaign_id") or ""), str(job.get("job_id") or ""))
    if path is None:
        return
    try:
        path.mkdir(parents=True, exist_ok=True)
        (path / "status.json").write_text(
            json.dumps(_public(job), indent=2), encoding="utf-8",
        )
    except OSError:
        pass


def _load_disk(job_id: str) -> dict[str, Any] | None:
    folder = _find_dir(job_id)
    if folder is None:
        return None
    path = folder / "status.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    data["job_id"] = job_id
    return data


def _get(job_id: str) -> dict[str, Any] | None:
    with LOCK:
        job = JOBS.get(job_id)
        if job:
            return _public(job)
    return _load_disk(job_id)


def _running_id() -> str:
    for jid, job in JOBS.items():
        if job.get("status") in {"queued", "running"}:
            return jid
    return ""


def _run(job_id: str) -> None:
    with LOCK:
        job = JOBS.get(job_id)
    if not job:
        return
    job["status"] = "running"
    job["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    _save(job)
    dest = _job_dir(job["campaign_id"], job_id)
    if dest is None:
        job["status"] = "failed"
        job["error"] = "invalid job id"
        _save(job)
        return

    def progress(info: dict[str, Any]) -> None:
        job["progress"] = info
        _save(job)

    def on_proc(proc: Any) -> None:
        with LOCK:
            PROCS[job_id] = proc

    def cancel_check() -> bool:
        return bool(job.get("cancel"))

    try:
        result = eyewitness_scan.run_scan(
            job.get("urls") or [],
            dest,
            options=job.get("options"),
            opsec=job.get("opsec"),
            proxy=job.get("proxy"),
            kill_switch=bool(job.get("kill_switch")),
            progress_cb=progress,
            on_proc=on_proc,
            cancel_check=cancel_check,
        )
    except KeyboardInterrupt:
        result = {"ok": False, "status": "cancelled", "error": "cancelled", "url_count": len(job.get("urls") or [])}
    except Exception as exc:
        result = {
            "ok": False, "status": "failed",
            "error": "%s: %s" % (type(exc).__name__, str(exc)[:200]),
            "url_count": len(job.get("urls") or []),
        }
        traceback.print_exc()
    finally:
        with LOCK:
            PROCS.pop(job_id, None)
    job["result"] = result if isinstance(result, dict) else {}
    job["status"] = str((result or {}).get("status") or "failed")
    job["error"] = str((result or {}).get("error") or "")
    job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    _save(job)


def _start(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    campaign = str(body.get("campaign_id") or "")
    job_id = str(body.get("job_id") or "")
    if _job_dir(campaign, job_id) is None:
        return 400, {"ok": False, "error": "invalid campaign or job id"}
    urls = eyewitness_scan.normalize_targets(body.get("urls"))
    if not urls:
        return 400, {"ok": False, "error": "no http(s) URLs to scan"}
    with LOCK:
        busy = _running_id()
        if busy:
            return 409, {"ok": False, "error": "an EyeWitness scan is already running", "job_id": busy}
        if job_id in JOBS:
            return 409, {"ok": False, "error": "job id already used", "job_id": job_id}
        job = {
            "job_id": job_id,
            "campaign_id": campaign,
            "urls": urls,
            "options": eyewitness_scan.normalize_options(body.get("options")),
            "opsec": body.get("opsec") if isinstance(body.get("opsec"), dict) else {},
            "proxy": body.get("proxy") if isinstance(body.get("proxy"), dict) else {},
            "kill_switch": bool(body.get("kill_switch")),
            "status": "queued",
            "error": "",
            "progress": {},
            "result": {},
            "ingested": None,
        }
        JOBS[job_id] = job
    _save(job)
    threading.Thread(target=_run, args=(job_id,), daemon=True).start()
    return 202, {"ok": True, "job_id": job_id, "status": "queued", "url_count": len(urls)}


def _cancel(job_id: str) -> tuple[int, dict[str, Any]]:
    with LOCK:
        job = JOBS.get(job_id)
        proc = PROCS.get(job_id)
    if job:
        job["cancel"] = True
        if proc is not None and proc.poll() is None:
            try:
                os_kill(proc)
            except Exception:
                pass
        return 200, {"ok": True, "job_id": job_id, "status": "cancelled"}
    disk = _load_disk(job_id)
    if not disk:
        return 404, {"ok": False, "error": "unknown job"}
    return 200, {"ok": True, "job_id": job_id, "status": disk.get("status") or "done"}


def os_kill(proc: Any) -> None:
    import os
    import signal
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (OSError, ProcessLookupError):
        try:
            proc.terminate()
        except OSError:
            pass


def _internal_from_public(data: dict[str, Any], job_id: str) -> dict[str, Any]:
    return {
        "job_id": job_id,
        "campaign_id": str(data.get("campaign_id") or ""),
        "urls": data.get("urls") if isinstance(data.get("urls"), list) else [],
        "status": data.get("status") or "failed",
        "error": str(data.get("error") or ""),
        "options": data.get("options") if isinstance(data.get("options"), dict) else {},
        "progress": data.get("progress") if isinstance(data.get("progress"), dict) else {},
        "result": {
            "url_count": data.get("url_count"),
            "screenshots": data.get("screenshots") or 0,
            "requests_csv": bool(data.get("requests_csv")),
            "via": data.get("via") or "",
            "warnings": data.get("warnings") or [],
            "log_tail": data.get("log_tail") or "",
            "elapsed_seconds": data.get("elapsed_seconds"),
            "error": str(data.get("error") or ""),
        },
        "ingested": data.get("ingested"),
        "started_at": data.get("started_at"),
        "finished_at": data.get("finished_at"),
    }


def _claim(job_id: str) -> tuple[int, dict[str, Any]]:
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            disk = _load_disk(job_id)
            if not disk:
                return 404, {"ok": False, "error": "unknown job"}
            if disk.get("ingested") or disk.get("status") != "done":
                return 200, {"ok": False, "claimed": False, "reason": "not ready"}
            job = _internal_from_public(disk, job_id)
            JOBS[job_id] = job
        if job.get("ingested") or job.get("ingesting") or job.get("status") != "done":
            return 200, {"ok": False, "claimed": False, "reason": "not ready"}
        if not (job.get("result") or {}).get("requests_csv"):
            return 200, {"ok": False, "claimed": False, "reason": "no report"}
        job["ingesting"] = True
    _save(job)
    return 200, {
        "ok": True, "claimed": True, "job_id": job_id,
        "campaign_id": job.get("campaign_id") or "",
        "output_dir": "out",
    }


def _store_ingested(job_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    with LOCK:
        job = JOBS.get(job_id)
    if not job:
        disk = _load_disk(job_id)
        if not disk:
            return 404, {"ok": False, "error": "unknown job"}
        job = _internal_from_public(disk, job_id)
        with LOCK:
            JOBS[job_id] = job
    summary = body.get("ingested") if isinstance(body.get("ingested"), dict) else body
    keep = {
        "ok": bool(summary.get("ok")),
        "nodes": int(summary.get("nodes") or 0),
        "screenshots": int(summary.get("screenshots") or 0),
        "error": str(summary.get("error") or "")[:300],
    }
    job["ingested"] = keep
    job["ingesting"] = False
    _save(job)
    return 200, {"ok": True, "ingested": keep}


class Handler(BaseHTTPRequestHandler):
    server_version = "spotter-eyewitness"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self) -> dict[str, Any]:
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            n = 0
        if n <= 0 or n > 1_000_000:
            return {}
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except (ValueError, UnicodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/health":
            py = Path(eyewitness_scan.EYEWITNESS_PY)
            self._json(200, {"ok": True, "eyewitness": py.is_file(), "path": str(py)})
            return
        if path.startswith("/jobs/"):
            job_id = path.split("/", 2)[2].strip("/")
            if "/" in job_id:
                job_id = job_id.split("/", 1)[0]
            found = _get(job_id)
            if not found:
                self._json(404, {"ok": False, "error": "unknown job"})
                return
            found["ok"] = True
            self._json(200, found)
            return
        self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/")
        body = self._body()
        if path == "/jobs":
            code, payload = _start(body)
            self._json(code, payload)
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] == "jobs":
            job_id, action = parts[1], parts[2]
            if action == "cancel":
                code, payload = _cancel(job_id)
            elif action == "claim-ingest":
                code, payload = _claim(job_id)
            elif action == "ingested":
                code, payload = _store_ingested(job_id, body)
            else:
                code, payload = 404, {"ok": False, "error": "not found"}
            self._json(code, payload)
            return
        self._json(404, {"ok": False, "error": "not found"})


def _recover() -> None:
    """A restart abandons a scan that was still marked running."""
    if not DATA.is_dir():
        return
    try:
        camps = list(DATA.iterdir())
    except OSError:
        return
    for camp in camps:
        try:
            if not camp.is_dir() or camp.is_symlink():
                continue
            for job in camp.iterdir():
                path = job / "status.json"
                if not path.is_file() or job.is_symlink():
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(data, dict):
                    continue
                if data.get("status") in {"queued", "running"}:
                    data["status"] = "failed"
                    data["error"] = "scanner restarted before the scan finished"
                    try:
                        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
                    except OSError:
                        pass
        except OSError:
            continue


def main() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    _recover()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
