#!/usr/bin/env python3
"""HTTP API for browsing a publicly listable bucket through the operator proxy.

POST /session     open a browser session for one recon row
POST /list        one folder (a prefix) of that session
POST /preview     secret-scrubbed text preview, or an image description
POST /grant       short-lived URL for one object, after the kill switch is checked
POST /close       drop the session and its grants
GET  /raw/<grant>/<key>
                  stream one object. Inline is raster images only.
GET  /health
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

_HERE = os.path.dirname(os.path.abspath(__file__))
# First existing candidate wins. Inserting in reverse keeps that order.
for _candidate in reversed((
    os.environ.get("SPOTTER_SCRIPTS_DIR") or "",
    os.path.join(os.path.dirname(_HERE), "scripts"),
    "/data/scripts",
)):
    if _candidate and os.path.isdir(_candidate) and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

import bucket_browser as bb  # noqa: E402

SESSION_TTL = 30 * 60
GRANT_TTL = 90
MAX_SESSIONS = 64
MAX_GRANTS = 200
BODY_MAX = 64 * 1024
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,80}$")
RECORD_KEYS = (
    "provider", "service", "bucket", "endpoint", "url",
    "region", "asset", "hostname",
)

SESSIONS: dict[str, dict[str, Any]] = {}
GRANTS: dict[str, dict[str, Any]] = {}
LOCK = threading.Lock()


def _now() -> float:
    return time.time()


def _prune(now: float | None = None) -> None:
    now = _now() if now is None else now
    for token, session in list(SESSIONS.items()):
        if now - float(session.get("seen") or 0) > SESSION_TTL:
            SESSIONS.pop(token, None)
            _drop_grants(token)
    for gid, grant in list(GRANTS.items()):
        if float(grant.get("exp") or 0) < now:
            GRANTS.pop(gid, None)
    while len(SESSIONS) > MAX_SESSIONS:
        oldest = min(SESSIONS.items(), key=lambda item: float(item[1].get("seen") or 0))[0]
        SESSIONS.pop(oldest, None)
        _drop_grants(oldest)
    while len(GRANTS) > MAX_GRANTS:
        oldest = min(GRANTS.items(), key=lambda item: float(item[1].get("exp") or 0))[0]
        GRANTS.pop(oldest, None)


def _drop_grants(token: str) -> None:
    for gid, grant in list(GRANTS.items()):
        if grant.get("session") == token:
            GRANTS.pop(gid, None)


def _user(handler: BaseHTTPRequestHandler) -> str:
    raw = str(handler.headers.get("X-Spotter-User") or "").strip()
    if not raw or len(raw) > 120 or "\n" in raw or "\r" in raw:
        return ""
    return raw


def _record(body: dict) -> dict:
    raw = body.get("bucket") if isinstance(body.get("bucket"), dict) else {}
    out = {}
    for key in RECORD_KEYS:
        value = raw.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            out[key] = text[:400]
    return out


def _session_for(token: str, user: str) -> dict | None:
    if not TOKEN_RE.match(token or ""):
        return None
    with LOCK:
        _prune()
        session = SESSIONS.get(token)
        if not session or session.get("user") != user:
            return None
        session["seen"] = _now()
        return session


def _refresh(session: dict, body: dict) -> None:
    proxies, kill = bb.campaign_proxies(body)
    session["proxies"] = proxies
    session["headers"] = bb.request_headers(body.get("opsec"))
    session["kill"] = kill
    session["seen"] = _now()


def _open_session(body: dict, user: str) -> dict:
    target = bb.resolve_target(_record(body))
    proxies, kill = bb.campaign_proxies(body)
    token = secrets.token_urlsafe(24)
    with LOCK:
        _prune()
        SESSIONS[token] = {
            "user": user,
            "target": target,
            "proxies": proxies,
            "headers": bb.request_headers(body.get("opsec")),
            "kill": kill,
            "seen": _now(),
        }
    return {
        "ok": True,
        "token": token,
        "label": target.label,
        "provider": target.provider,
        "via": "proxy" if proxies else "direct",
    }


def _require_session(body: dict, user: str) -> tuple[str, dict]:
    token = str(body.get("token") or "")
    session = _session_for(token, user)
    if session is None:
        raise bb.BucketError("This browse session expired. Open the bucket again.", 404)
    try:
        _refresh(session, body)
    except bb.BucketError:
        with LOCK:
            _drop_grants(token)
        raise
    return token, session


def _grant_url(gid: str, key: str) -> str:
    parts = [gid] + [quote(part, safe="") for part in key.split("/")]
    return "/bucket-files/" + "/".join(parts)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code: int, obj: Any) -> None:
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "private, no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send(400, {"ok": False, "error": "invalid length"})
            return None
        if length < 0 or length > BODY_MAX:
            self._send(413, {"ok": False, "error": "request is too large"})
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            self._send(400, {"ok": False, "error": "invalid JSON"})
            return None
        if not isinstance(body, dict):
            self._send(400, {"ok": False, "error": "JSON object required"})
            return None
        return body

    def _guard(self, user: str) -> bool:
        if user:
            return True
        self._send(401, {"ok": False, "error": "sign in required"})
        return False

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = unquote(parsed.path or "")
        if path.rstrip("/") == "/health":
            self._send(200, {"ok": True})
            return
        if path.startswith("/raw/"):
            self._send_raw(path, parsed.query or "")
            return
        self._send(404, {"ok": False, "error": "not found"})

    def _send_raw(self, path: str, query: str) -> None:
        user = _user(self)
        if not self._guard(user):
            return
        rest = path[len("/raw/"):]
        gid, _, key = rest.partition("/")
        key = unquote(key)
        if not TOKEN_RE.match(gid) or not key:
            self._send(404, {"ok": False, "error": "not found"})
            return
        with LOCK:
            _prune()
            grant = GRANTS.get(gid)
        if not grant or grant.get("user") != user or float(grant.get("exp") or 0) < _now():
            self._send(404, {"ok": False, "error": "This download link expired. Try again."})
            return
        if key != grant.get("key"):
            self._send(404, {"ok": False, "error": "not found"})
            return
        download = str((parse_qs(query).get("dl") or ["0"])[0]).lower() in {"1", "true", "yes"}
        try:
            if grant.get("kill"):
                # Re-check the proxy that was accepted when the link was minted.
                from spotter_proxy import proxy_is_reachable
                proxies = grant.get("proxies") or None
                if not proxies:
                    raise bb.BucketError("Kill switch is on and no proxy is established.", 403)
                sample = next(iter(proxies.values()))
                if not proxy_is_reachable(sample):
                    raise bb.BucketError(
                        "Kill switch is on and the proxy is not accepting connections.", 403,
                    )
            fetched = bb.download_object(
                grant["target"], key,
                proxies=grant.get("proxies"), headers=grant.get("headers"),
            )
        except bb.BucketError as exc:
            self._send(exc.status, {"ok": False, "error": str(exc)})
            return
        content_type, disposition = bb.presentation(
            fetched["content_type"], fetched["name"], download,
        )
        spool = fetched["spool"]
        size = int(fetched["size"])
        try:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Disposition", disposition)
            self.send_header("Content-Length", str(size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
            self.end_headers()
            while True:
                chunk = spool.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            return
        finally:
            spool.close()

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_body()
        if body is None:
            return
        user = _user(self)
        if not self._guard(user):
            return
        path = urlparse(self.path).path.rstrip("/") or "/"
        try:
            if path == "/session":
                self._send(200, _open_session(body, user))
                return
            if path == "/close":
                token = str(body.get("token") or "")
                with LOCK:
                    session = SESSIONS.get(token)
                    if session and session.get("user") == user:
                        SESSIONS.pop(token, None)
                        _drop_grants(token)
                self._send(200, {"ok": True})
                return
            if path == "/list":
                _token, session = _require_session(body, user)
                result = bb.list_prefix(
                    session["target"],
                    str(body.get("prefix") or ""),
                    str(body.get("continuation") or ""),
                    proxies=session.get("proxies"),
                    headers=session.get("headers"),
                )
                result["via"] = "proxy" if session.get("proxies") else "direct"
                self._send(200, result)
                return
            if path == "/preview":
                _token, session = _require_session(body, user)
                result = bb.preview_object(
                    session["target"], str(body.get("key") or ""),
                    proxies=session.get("proxies"), headers=session.get("headers"),
                )
                self._send(200, result)
                return
            if path == "/grant":
                token, session = _require_session(body, user)
                key = bb.clean_key(str(body.get("key") or ""))
                gid = secrets.token_urlsafe(18)
                with LOCK:
                    _prune()
                    GRANTS[gid] = {
                        "user": user,
                        "session": token,
                        "target": session["target"],
                        "proxies": session.get("proxies"),
                        "headers": dict(session.get("headers") or {}),
                        "kill": bool(session.get("kill")),
                        "key": key,
                        "exp": _now() + GRANT_TTL,
                    }
                self._send(200, {"ok": True, "url": _grant_url(gid, key)})
                return
        except bb.BucketError as exc:
            self._send(exc.status, {"ok": False, "error": str(exc)})
            return
        self._send(404, {"ok": False, "error": "not found"})


def main() -> int:
    host = os.environ.get("BUCKET_BROWSER_BIND", "0.0.0.0")
    port = int(os.environ.get("BUCKET_BROWSER_PORT", "7054"))
    httpd = ThreadingHTTPServer((host, port), Handler)
    print("bucket-browser-api listening on %s:%s" % (host, port), flush=True)
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
