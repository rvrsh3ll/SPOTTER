"""
Parse gowitness (sensepost) screenshot output into Flowsint Website nodes.

gowitness writes a SQLite database (v3 table `results`, v2 table `urls`),
optional JSONL / CSV, and image files under `screenshots/`. Zip that
directory and drop it on the Ingest tab, or point scripts/ingest_gowitness.py
at the directory. The same Context line EyeWitness uses is stamped on every
website by upload_router after this parser returns.

Screenshots are files, not graph blobs. Each image is copied to
`<screenshots_dir>/<sketch_id>/` and the node carries `/screenshots/<sketch>/…`.
JPEG is gowitness v3's default; PNG is accepted too.

High-value is inferred from the title, URL, and detected technologies
(login portals, management interfaces, VPN, cameras). There is no EyeWitness
category column. When TRANSLATE_OCR_ON_INGEST is on, high-value shots are
OCR'd through the translate sidecar and a capped excerpt is stored on the
node; the full text stays in the sidecar JSON.

This module is reached through upload_router (WF06 imports upload_router,
not this file), so it does not need its own runner allowlist entry.
"""

from __future__ import annotations

import base64
import csv
import io
import ipaddress
import json
import os
import re
import sqlite3
import tempfile
import zipfile
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from eyewitness_parser import (
    EyewitnessResult,
    _OCR_BUDGET,
    _make_shot_dir,
    _nginx_can_read,
    attach_screenshot_ocr,
)

_IMAGE_EXT = (".png", ".jpg", ".jpeg", ".webp")
_DB_NAMES = ("gowitness.sqlite3", "gowitness.sqlite", "gowitness.db")
_MAX_ROWS = 20000

# Title / URL / technology fragments that mark a shot worth an operator's
# attention. gowitness has no category column of its own.
_HIGH_VALUE_HINTS = (
    "login", "sign in", "signin", "admin", "idrac", "ilo", "grafana",
    "jenkins", "gitlab", "phpmyadmin", "weblogic", "tomcat", "outlook",
    "owa", "exchange", "citrix", "vpn", "fortinet", "fortigate", "paloalto",
    "globalprotect", "printer", "xerox", "ricoh", "camera", "hikvision",
    "synology", "qnap", "esxi", "vcenter", "kubernetes", "kibana", "solr",
    "jboss", "webmin", "pfsense", "sophos", "pulse secure", "rdweb",
)

_HEADER_KEYS = ("server", "x-powered-by", "www-authenticate", "x-generator")


def zip_names_are_gowitness(raw_names: List[str]) -> bool:
    """True when a zip's member names are a gowitness output directory."""
    bases = [os.path.basename(n).lower() for n in raw_names]
    if any(b in _DB_NAMES for b in bases):
        return True
    if any("gowitness" in b and b.endswith(".jsonl") for b in bases):
        return True
    if any("gowitness" in b and b.endswith(".csv") for b in bases):
        return True
    norms = [n.replace("\\", "/").lower() for n in raw_names]
    has_shots = any(
        "/screenshots/" in n and n.endswith(_IMAGE_EXT) for n in norms
    )
    has_jsonl = any(b.endswith(".jsonl") for b in bases)
    return bool(has_shots and has_jsonl)


def is_gowitness_loose(data: bytes, filename: str = "") -> bool:
    """A standalone JSONL (or one JSON result) from `gowitness --write-jsonl`."""
    fname = os.path.basename(filename or "").lower()
    if not (fname.endswith(".jsonl") or "gowitness" in fname):
        return False
    head = data[:12000]
    low = head.lower()
    return (
        b"response_code" in low
        and (b"file_name" in low or b"filename" in low)
        and b'"url"' in low
    )


def is_gowitness_csv(data: bytes, filename: str = "") -> bool:
    """gowitness CSV writer: Go field names, HTML column omitted."""
    fname = os.path.basename(filename or "").lower()
    try:
        first = data.decode("utf-8", errors="replace").splitlines()[0]
    except Exception:
        return False
    folded = re.sub(r"[\s_]", "", first).lower()
    if "url" not in folded or "responsecode" not in folded or "filename" not in folded:
        return False
    return fname.endswith(".csv") or "gowitness" in fname


def _safe_shot_name(url: str, ext: str) -> str:
    stripped = re.sub(r"^https?://", "", (url or "").strip(), flags=re.IGNORECASE)
    name = re.sub(r"[^a-zA-Z0-9._-]", "_", stripped)[:180].strip("._-") or "shot"
    ext = ext if ext in _IMAGE_EXT else ".png"
    return name + ext


def _ext_of(name: str, blob: bytes) -> str:
    low = (name or "").lower()
    for ext in _IMAGE_EXT:
        if low.endswith(ext):
            return ".jpg" if ext == ".jpeg" else ext
    if blob[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png"
    if blob[:2] == b"\xff\xd8":
        return ".jpg"
    if blob[:4] == b"RIFF" and blob[8:12] == b"WEBP":
        return ".webp"
    return ".png"


def _http_url(url: str) -> str:
    url = (url or "").strip()
    if re.match(r"^https?://[^\s/]+", url, re.IGNORECASE):
        return url
    return ""


def _host_ip(url: str) -> str:
    try:
        host = urlparse(url).hostname or ""
    except Exception:
        return ""
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return ""


def _port_of(url: str) -> str:
    try:
        parsed = urlparse(url)
    except Exception:
        return ""
    if parsed.port:
        return str(parsed.port)
    if parsed.scheme == "https":
        return "443"
    if parsed.scheme == "http":
        return "80"
    return ""


def _flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in ("true", "1", "yes")


def _is_high_value(url: str, title: str, technologies: str) -> bool:
    blob = " ".join((url, title, technologies)).lower()
    return any(hint in blob for hint in _HIGH_VALUE_HINTS)


def _decode_embedded(value: str) -> Optional[bytes]:
    """A screenshot column that holds the image itself, not a path."""
    s = (value or "").strip()
    if len(s) < 200 or "/" in s or "\\" in s:
        return None
    if s.lower().endswith(_IMAGE_EXT):
        return None
    try:
        raw = base64.b64decode(s, validate=False)
    except Exception:
        return None
    if raw[:8] == b"\x89PNG\r\n\x1a\n" or raw[:2] == b"\xff\xd8":
        return raw
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return raw
    return None


class _Shots:
    """basename and relative-path → image bytes."""

    def __init__(self) -> None:
        self._index: Dict[str, Callable[[], Optional[bytes]]] = {}

    def add(self, key: str, reader: Callable[[], Optional[bytes]]) -> None:
        norm = (key or "").replace("\\", "/").lower().lstrip("./")
        if not norm:
            return
        self._index.setdefault(norm, reader)
        self._index.setdefault(os.path.basename(norm), reader)

    def get(self, filename: str) -> Optional[bytes]:
        norm = (filename or "").replace("\\", "/").lower().lstrip("./")
        reader = self._index.get(norm) or self._index.get(os.path.basename(norm))
        if reader is None:
            return None
        try:
            return reader()
        except Exception:
            return None


def _write_shot(
    url: str,
    blob: bytes,
    source_name: str,
    shot_dir: Optional[str],
    sketch_id: Optional[str],
    res: EyewitnessResult,
) -> str:
    if not blob or not shot_dir:
        return ""
    out_name = _safe_shot_name(url, _ext_of(source_name, blob))
    try:
        out_path = os.path.join(shot_dir, out_name)
        with open(out_path, "wb") as fh:
            fh.write(blob)
        _nginx_can_read(shot_dir, out_path)
    except Exception as exc:
        res.errors.append(f"Screenshot write failed for {url}: {exc}")
        return ""
    return f"/screenshots/{sketch_id or 'default'}/{out_name}"


def _emit_record(
    rec: Dict[str, Any],
    sketch_id: Optional[str],
    shot_dir: Optional[str],
    shots: _Shots,
    res: EyewitnessResult,
    seen_urls: set,
    seen_ips: set,
    ocr_budget: List[int],
) -> None:
    url = _http_url(str(rec.get("url") or ""))
    if not url or url in seen_urls:
        return
    if res.report["hosts"] >= _MAX_ROWS:
        return
    seen_urls.add(url)

    final_url = _http_url(str(rec.get("final_url") or ""))
    title = str(rec.get("title") or "").strip()
    if title.lower() == "none":
        title = ""
    technologies = str(rec.get("technologies") or "").strip()
    server = str(rec.get("server") or "").strip()
    failed = _flag(rec.get("failed"))
    reason = str(rec.get("failed_reason") or rec.get("response_reason") or "").strip()
    try:
        code = int(rec.get("response_code") or 0)
    except (TypeError, ValueError):
        code = 0
    status = reason if failed and not code else (
        f"{code} {reason}".strip() if code else (reason or "")
    )
    protocol = str(rec.get("protocol") or "").strip()
    if protocol.lower() not in ("http", "https"):
        protocol = "https" if url.lower().startswith("https") else "http"

    filename = str(rec.get("filename") or rec.get("file_name") or "").strip()
    blob = shots.get(filename) if filename else None
    if blob is None:
        blob = _decode_embedded(str(rec.get("screenshot") or ""))
        if blob is not None and not filename:
            filename = "embedded"
    screenshot_url = _write_shot(url, blob or b"", filename, shot_dir, sketch_id, res)

    high = _is_high_value(url, title, technologies)
    resolved = _host_ip(url) or _host_ip(final_url) or str(rec.get("remote_ip") or "").strip()
    try:
        ipaddress.ip_address(resolved)
    except ValueError:
        resolved = ""

    data_props: Dict[str, Any] = {
        "label": url,
        "type": "Website",
        "url": url,
        "active": (not failed) and (code == 0 or code < 400),
        "source": "gowitness",
        "resolved": resolved,
        "ew_category": "",
        "request_status": status,
        "response_code": str(code) if code else "",
        "default_creds": "",
        "has_default_creds": False,
        "is_high_value": high,
        "protocol": protocol,
        "port": _port_of(final_url or url),
        "screenshot_url": screenshot_url,
        "screenshot_present": bool(screenshot_url),
    }
    if title:
        data_props["title"] = title
        try:
            import spotter_translate as st
            tr = st.translate_text(title, for_ingest=True)
            if tr.get("translated"):
                data_props["title_translated"] = tr["translated"]
            if tr.get("source_lang"):
                data_props["source_lang"] = tr["source_lang"]
        except Exception:
            pass
    if final_url and final_url != url:
        data_props["final_url"] = final_url
    if technologies:
        data_props["technologies"] = technologies[:400]
    if server:
        data_props["server"] = server[:180]
    phash = str(rec.get("perception_hash") or "").strip()
    if phash:
        data_props["perception_hash"] = phash[:80]
    if screenshot_url and high and attach_screenshot_ocr(
        data_props, screenshot_url, sketch_id, ocr_budget,
    ):
        res.report["with_ocr"] = res.report.get("with_ocr", 0) + 1

    wid = f"website:{url}"
    res.nodes.append({
        "id": wid,
        "entity_type": "Website",
        "nodeLabel": url,
        "data": data_props,
        "include": True,
        "node_id": wid,
    })
    res.report["hosts"] += 1
    if screenshot_url:
        res.report["with_screenshot"] += 1
    if high:
        res.report["high_value"] += 1
    tech_key = technologies.split(",")[0].strip() if technologies else "uncategorized"
    res.report["by_category"][tech_key] = res.report["by_category"].get(tech_key, 0) + 1

    if resolved:
        iid = f"ip:{resolved}"
        if iid not in seen_ips:
            seen_ips.add(iid)
            res.nodes.append({
                "id": iid,
                "entity_type": "IP",
                "nodeLabel": resolved,
                "data": {
                    "label": resolved, "type": "IP", "address": resolved,
                    "ip": resolved, "source": "gowitness",
                },
                "include": True,
                "node_id": iid,
            })
        res.edges.append({"from_id": wid, "to_id": iid, "label": "RESOLVES_TO"})


def _new_result() -> EyewitnessResult:
    res = EyewitnessResult()
    res.report["with_ocr"] = 0
    return res


def _finish(
    records: List[Dict[str, Any]],
    sketch_id: Optional[str],
    shot_dir: Optional[str],
    shots: _Shots,
    res: EyewitnessResult,
) -> EyewitnessResult:
    seen_urls: set = set()
    seen_ips: set = set()
    ocr_budget = [_OCR_BUDGET]
    capped = False
    for rec in records:
        if res.report["hosts"] >= _MAX_ROWS:
            capped = True
            break
        _emit_record(rec, sketch_id, shot_dir, shots, res, seen_urls, seen_ips, ocr_budget)
    if capped:
        res.errors.append(f"Row cap {_MAX_ROWS} reached; remaining rows skipped.")
    if not res.report["hosts"] and not res.errors:
        res.errors.append("No usable http(s) URL in this gowitness output.")
    return res


def _join_list(values: List[str], limit: int = 8) -> str:
    out: List[str] = []
    seen = set()
    for raw in values:
        s = str(raw or "").strip()
        key = s.lower()
        if not s or key in seen:
            continue
        seen.add(key)
        out.append(s[:80])
        if len(out) >= limit:
            break
    return ", ".join(out)[:400]


def _header_server(pairs: List[Tuple[str, str]]) -> str:
    wanted = []
    for key, value in pairs:
        if str(key or "").strip().lower() in _HEADER_KEYS and str(value or "").strip():
            wanted.append(f"{str(key).strip()}: {str(value).strip()[:120]}")
    return "; ".join(wanted)[:180]


def _records_from_sqlite(blob: bytes, res: EyewitnessResult) -> List[Dict[str, Any]]:
    fd, tmp = tempfile.mkstemp(suffix=".sqlite3")
    try:
        os.write(fd, blob)
    finally:
        os.close(fd)
    try:
        con = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
    except Exception as exc:
        res.errors.append(f"Could not open gowitness database: {exc}")
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return []
    try:
        con.row_factory = sqlite3.Row
        names = [
            r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        ]
        low = {n.lower(): n for n in names}
        table = low.get("results") or low.get("urls") or ""
        if not table:
            res.errors.append(
                "SQLite file has neither a results nor a urls table — not gowitness output."
            )
            return []
        cols = {r[1].lower() for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
        fk = "result_id" if "results" in low else "url_id"

        def _col(options: Tuple[str, ...]) -> str:
            for name in options:
                if name in cols:
                    return name
            return ""

        url_c = _col(("url",))
        if not url_c:
            res.errors.append(f"{table} has no url column.")
            return []
        want = [
            url_c,
            _col(("final_url",)),
            _col(("response_code",)),
            _col(("response_reason",)),
            _col(("protocol",)),
            _col(("title",)),
            _col(("perception_hash", "perceptions_hash")),
            _col(("filename", "file_name")),
            _col(("screenshot",)),
            _col(("failed",)),
            _col(("failed_reason",)),
            _col(("deleted_at",)),
            "id",
        ]
        selected = [c for c in want if c and (c == "id" or c in cols or c == url_c)]
        # id is required to join technologies; gorm always has it.
        if "id" not in cols:
            res.errors.append(f"{table} has no id column.")
            return []
        sql_cols = []
        for c in selected:
            if c not in sql_cols:
                sql_cols.append(c)
        rows = con.execute(
            "SELECT " + ", ".join(sql_cols) + f" FROM {table}"
        ).fetchall()

        tech_by: Dict[int, List[str]] = {}
        tech_table = low.get("technologies")
        if tech_table:
            tcols = {r[1].lower() for r in con.execute(
                f"PRAGMA table_info({tech_table})").fetchall()}
            link = fk if fk in tcols else ("url_id" if "url_id" in tcols else "")
            if link and "value" in tcols:
                for row in con.execute(
                    f"SELECT {link}, value FROM {tech_table}"
                ).fetchall():
                    tech_by.setdefault(int(row[0] or 0), []).append(row[1] or "")

        headers_by: Dict[int, List[Tuple[str, str]]] = {}
        header_table = low.get("headers")
        if header_table:
            hcols = {r[1].lower() for r in con.execute(
                f"PRAGMA table_info({header_table})").fetchall()}
            link = fk if fk in hcols else ("url_id" if "url_id" in hcols else "")
            key_c = "key" if "key" in hcols else ""
            val_c = "value" if "value" in hcols else ""
            if link and key_c and val_c:
                for row in con.execute(
                    f"SELECT {link}, {key_c}, {val_c} FROM {header_table}"
                ).fetchall():
                    headers_by.setdefault(int(row[0] or 0), []).append((row[1], row[2]))

        ip_by: Dict[int, str] = {}
        net_table = low.get("network_logs") or low.get("networklogs")
        if net_table:
            ncols = {r[1].lower(): r[1] for r in con.execute(
                f"PRAGMA table_info({net_table})").fetchall()}
            link = fk if fk in ncols else ""
            ip_c = "remote_ip" if "remote_ip" in ncols else ""
            if link and ip_c:
                for row in con.execute(
                    f"SELECT {link}, {ip_c} FROM {net_table}"
                ).fetchall():
                    ip_by.setdefault(int(row[0] or 0), str(row[1] or ""))

        records: List[Dict[str, Any]] = []
        for row in rows:
            item = {k.lower(): row[k] for k in row.keys()}
            if item.get("deleted_at"):
                continue
            rid = int(item.get("id") or 0)
            item["technologies"] = _join_list(tech_by.get(rid, []))
            item["server"] = _header_server(headers_by.get(rid, []))
            item["remote_ip"] = ip_by.get(rid, "")
            item["filename"] = item.get("filename") or item.get("file_name") or ""
            if not item.get("perception_hash"):
                item["perception_hash"] = item.get("perceptions_hash") or ""
            records.append(item)
        return records
    except Exception as exc:
        res.errors.append(f"Could not read gowitness database: {exc}")
        return []
    finally:
        try:
            con.close()
        except Exception:
            pass
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _tech_from_json(obj: Dict[str, Any]) -> str:
    raw = obj.get("technologies") or []
    values: List[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                values.append(str(item.get("value") or ""))
            else:
                values.append(str(item or ""))
    elif isinstance(raw, str):
        values.append(raw)
    return _join_list(values)


def _server_from_json(obj: Dict[str, Any]) -> str:
    raw = obj.get("headers") or []
    pairs: List[Tuple[str, str]] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                pairs.append((str(item.get("key") or ""), str(item.get("value") or "")))
    return _header_server(pairs)


def _record_from_json(obj: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "url": obj.get("url") or obj.get("URL") or "",
        "final_url": obj.get("final_url") or obj.get("FinalURL") or "",
        "response_code": obj.get("response_code") if obj.get("response_code") is not None else obj.get("ResponseCode"),
        "response_reason": obj.get("response_reason") or obj.get("ResponseReason") or "",
        "protocol": obj.get("protocol") or obj.get("Protocol") or "",
        "title": obj.get("title") or obj.get("Title") or "",
        "perception_hash": obj.get("perception_hash") or obj.get("PerceptionHash") or "",
        "filename": obj.get("file_name") or obj.get("filename") or obj.get("Filename") or "",
        "screenshot": obj.get("screenshot") or obj.get("Screenshot") or "",
        "failed": obj.get("failed") if obj.get("failed") is not None else obj.get("Failed"),
        "failed_reason": obj.get("failed_reason") or obj.get("FailedReason") or "",
        "technologies": _tech_from_json(obj),
        "server": _server_from_json(obj),
        "remote_ip": "",
    }


def _records_from_jsonl(text: str, res: EyewitnessResult) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and (obj.get("url") or obj.get("URL")):
            records.append(_record_from_json(obj))
    if not records:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict) and (obj.get("url") or obj.get("URL")):
            records.append(_record_from_json(obj))
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    records.append(_record_from_json(item))
    if not records:
        res.errors.append("No gowitness JSONL records (expected url + file_name).")
    return records


def _records_from_csv(text: str, res: EyewitnessResult) -> List[Dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        res.errors.append("gowitness CSV has no header.")
        return []
    fields = {str(f or "").strip().lower(): f for f in reader.fieldnames}

    def cell(row: Dict[str, str], *names: str) -> str:
        for name in names:
            key = fields.get(name)
            if key and row.get(key) is not None:
                return str(row.get(key) or "").strip()
        return ""

    records: List[Dict[str, Any]] = []
    for row in reader:
        url = cell(row, "url")
        if not url:
            continue
        failed = cell(row, "failed").lower() in ("true", "1", "yes")
        records.append({
            "url": url,
            "final_url": cell(row, "finalurl", "final_url"),
            "response_code": cell(row, "responsecode", "response_code"),
            "response_reason": cell(row, "responsereason", "response_reason"),
            "protocol": cell(row, "protocol"),
            "title": cell(row, "title"),
            "perception_hash": cell(row, "perceptionhash", "perception_hash"),
            "filename": cell(row, "filename", "file_name"),
            "screenshot": cell(row, "screenshot"),
            "failed": failed,
            "failed_reason": cell(row, "failedreason", "failed_reason"),
            "technologies": "",
            "server": "",
            "remote_ip": "",
        })
    if not records:
        res.errors.append("gowitness CSV has no URL rows.")
    return records


def _shots_from_zip(zf: zipfile.ZipFile) -> _Shots:
    shots = _Shots()
    for name in zf.namelist():
        low = name.replace("\\", "/").lower()
        if not low.endswith(_IMAGE_EXT):
            continue
        member = name

        def _read(member: str = member) -> Optional[bytes]:
            return zf.read(member)

        shots.add(name, _read)
    return shots


def _pick_member(zf: zipfile.ZipFile, bases: Tuple[str, ...], suffix: str = "") -> str:
    found = ""
    for name in zf.namelist():
        base = os.path.basename(name).lower()
        if base in bases or (suffix and base.endswith(suffix) and "gowitness" in base):
            return name
        if suffix and base.endswith(suffix) and not found:
            found = name
    return found


def parse_bytes(
    data: bytes,
    sketch_id: Optional[str] = None,
    screenshots_dir: Optional[str] = None,
) -> EyewitnessResult:
    """Parse a gowitness zip, a sqlite file, JSONL, or the CSV writer output."""
    res = _new_result()
    shot_dir = _make_shot_dir(res, screenshots_dir, sketch_id)

    if data[:2] == b"PK":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except Exception as exc:
            res.errors.append(f"Not a readable zip: {exc}")
            return res
        with zf:
            shots = _shots_from_zip(zf)
            db_member = _pick_member(zf, _DB_NAMES)
            if db_member:
                records = _records_from_sqlite(zf.read(db_member), res)
                return _finish(records, sketch_id, shot_dir, shots, res)
            jl_member = _pick_member(zf, (), ".jsonl")
            if jl_member:
                text = zf.read(jl_member).decode("utf-8", errors="replace")
                records = _records_from_jsonl(text, res)
                return _finish(records, sketch_id, shot_dir, shots, res)
            csv_member = _pick_member(zf, ("gowitness.csv",), ".csv")
            if csv_member and "gowitness" in os.path.basename(csv_member).lower():
                text = zf.read(csv_member).decode("utf-8", errors="replace")
                records = _records_from_csv(text, res)
                return _finish(records, sketch_id, shot_dir, shots, res)
        res.errors.append(
            "No gowitness.sqlite3, gowitness JSONL, or gowitness CSV in the archive."
        )
        return res

    if data.startswith(b"SQLite format 3"):
        records = _records_from_sqlite(data, res)
        return _finish(records, sketch_id, shot_dir, _Shots(), res)

    text = data.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        records = _records_from_jsonl(text, res)
    else:
        records = _records_from_csv(text, res)
    return _finish(records, sketch_id, shot_dir, _Shots(), res)


def _index_dir_images(root: str) -> _Shots:
    shots = _Shots()
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if not name.lower().endswith(_IMAGE_EXT):
                continue
            full = os.path.join(dirpath, name)

            def _read(full: str = full) -> Optional[bytes]:
                try:
                    with open(full, "rb") as fh:
                        return fh.read()
                except OSError:
                    return None

            rel = os.path.relpath(full, root)
            shots.add(rel, _read)
    return shots


def parse_directory(
    root: str,
    sketch_id: Optional[str] = None,
    screenshots_dir: Optional[str] = None,
) -> EyewitnessResult:
    """Parse a gowitness output directory in place (host-side, no zip)."""
    res = _new_result()
    if not os.path.isdir(root):
        res.errors.append(f"Not a directory: {root}")
        return res
    shot_dir = _make_shot_dir(res, screenshots_dir, sketch_id)
    shots = _index_dir_images(root)
    names = {n.lower(): os.path.join(root, n) for n in os.listdir(root)}
    db_path = ""
    for base in _DB_NAMES:
        if base in names:
            db_path = names[base]
            break
    if db_path:
        try:
            with open(db_path, "rb") as fh:
                blob = fh.read()
        except OSError as exc:
            res.errors.append(f"Could not read {db_path}: {exc}")
            return res
        records = _records_from_sqlite(blob, res)
        return _finish(records, sketch_id, shot_dir, shots, res)

    jsonl = ""
    for name, path in names.items():
        if name.endswith(".jsonl"):
            jsonl = path
            if "gowitness" in name:
                break
    if jsonl:
        try:
            with open(jsonl, "rb") as fh:
                text = fh.read().decode("utf-8", errors="replace")
        except OSError as exc:
            res.errors.append(f"Could not read {jsonl}: {exc}")
            return res
        records = _records_from_jsonl(text, res)
        return _finish(records, sketch_id, shot_dir, shots, res)

    res.errors.append(
        f"No gowitness.sqlite3 or JSONL in {root}. "
        f"Point --input at the directory gowitness wrote (--write-db / --write-jsonl)."
    )
    return res
