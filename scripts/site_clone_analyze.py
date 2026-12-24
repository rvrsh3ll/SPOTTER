#!/usr/bin/env python3
"""Parse an offline website tree (HTTrack output) for useful campaign intelligence.

Finds emails, phones, names, HTML comments, hidden form fields, meta tags,
forms, links, JavaScript endpoints and secret-shaped strings, sourcemap
references, image EXIF, and text extracted from cloned documents.

Secret-shaped values are redacted in the output. This script never prints a
raw secret. It only reads files under the given tree; it does not fetch URLs.

HTTrack's own local index, cookie jar, and the stamps it injects into mirrored
pages (mirror comments, the content-type meta, the copier description) are not
findings.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, urljoin, urlparse

EMAIL_RE = re.compile(r"\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b", re.I)
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s\-.]?)?(?:\(?\d{3}\)?[\s\-.]?)\d{3}[\s\-.]?\d{4}(?!\w)")
# Common secret assignments in JS / HTML / env-like files.
SECRET_RE = re.compile(
    r"""(?ix)
    (AKIA[0-9A-Z]{16})
    | ((?:sk_live_|rk_live_|sk_test_|rk_test_)[0-9A-Za-z]{16,})
    | (?:api[_-]?key|auth[_-]?token|access[_-]?token|secret[_-]?key|client[_-]?secret|aws_?access_?key_?id)
      \s*[:=]\s*['\"]([A-Za-z0-9_\-/.]{12,})
    """
)
JS_ENDPOINT_RE = re.compile(
    r"""(?ix)
    (?:fetch|axios\.(?:get|post|put|patch|delete)|XMLHttpRequest)
    \s*\(\s*['\"]([^'\"]+)['\"]
    |
    (?:api_?base|base_?url|endpoint)\s*[:=]\s*['\"](https?://[^'\"]+)['\"]
    """
)
SOURCEMAP_RE = re.compile(r"sourceMappingURL\s*=\s*(\S+)")
COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/|//[^\n]*")

HTML_EXTS = {".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp"}
JS_EXTS = {".js", ".mjs", ".cjs"}
CSS_EXTS = {".css"}
IMG_EXTS = {".jpg", ".jpeg", ".tif", ".tiff"}
DOC_EXTS = {".txt", ".md", ".csv", ".json", ".xml", ".pdf", ".env", ".yml", ".yaml", ".ini", ".cfg"}

SKIP_DIR_NAMES = {"hts-cache", "hts-log.txt"}
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_EVIDENCE = 240

# HTTrack writes these into the mirror. They describe the copier, not the target.
_HTTRACK_ADDED_BLOCK = re.compile(
    r"<!--\s*Added by HTTrack\s*-->\s*(?:<meta\b[^>]*?>\s*)?<!--\s*/Added by HTTrack\s*-->",
    re.I,
)
_HTTRACK_MIRROR_COMMENT = re.compile(
    r"<!--\s*Mirrored from\s+.+?\s+by HTTrack Website Copier\b.*?-->",
    re.I | re.S,
)
_HTTRACK_COMMENT_RE = re.compile(
    r"(?is)^(?:"
    r"mirrored from\b.+\bby httrack website copier\b.*"
    r"|/?added by httrack"
    r"|/?created by httrack website copier\b.*"
    r"|mirror and index made by httrack\b.*"
    r"|thanks for using httrack website copier!?"
    r"|={3,}\s*(?:end prologue|start epilogue)\s*={3,}"
    r")$"
)
_HTTRACK_INJECTED_STAMP = re.compile(
    r"(?is)^(?:/?added by httrack|/?created by httrack website copier\b.*)$"
)
_HTTRACK_CHARSET_META = re.compile(
    r"(?i)^content-type\s*=\s*text/html\s*;\s*charset\s*="
)
# HTTrack's generated index redirect. A delay, a different file, or a real URL stays.
_HTTRACK_REFRESH_META = re.compile(
    r"(?i)^refresh\s*=\s*0\s*;\s*url\s*=\s*(?:\./)?index\.html?/?$"
)


def redact(value: str) -> str:
    value = (value or "").strip()
    if len(value) <= 8:
        return value[:2] + "***" if value else ""
    return value[:4] + "***" + value[-2:]


def scrub(text: str) -> str:
    """Replace every secret-shaped substring in a snippet with a mask."""
    def _sub(m: re.Match) -> str:
        raw = next((g for g in m.groups() if g), m.group(0))
        return m.group(0).replace(raw, redact(raw))
    return SECRET_RE.sub(_sub, text or "")


def snippet(text: str, start: int = 0, width: int = MAX_EVIDENCE) -> str:
    text = re.sub(r"\s+", " ", (text or "")[max(0, start - 40): start + width]).strip()
    return text[:MAX_EVIDENCE]


def _safe_rel(root: Path, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()).as_posix())
    except ValueError:
        return path.name


def _line_at(text: str, index: int) -> int:
    if index <= 0:
        return 1
    return text.count("\n", 0, index) + 1


def _read_text(path: Path, limit: int = MAX_FILE_BYTES) -> str:
    raw = path.read_bytes()[:limit]
    return raw.decode("utf-8", errors="replace")


def _one_line(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def strip_httrack_markup(text: str) -> str:
    """Remove the comments and charset meta HTTrack injects into mirrored HTML."""
    text = _HTTRACK_ADDED_BLOCK.sub("", text or "")
    return _HTTRACK_MIRROR_COMMENT.sub("", text)


def is_httrack_index_html(text: str) -> bool:
    """True for HTTrack's generated 'Local index' page, not a mirrored document."""
    head = (text or "")[:12000].lower()
    if "httrack" not in head and "winhttrack" not in head:
        return False
    return (
        "easy-to-use website mirror utility" in head
        or "local index - httrack" in head
        or "thanks for using httrack website copier" in head
        or ("index of locally available sites" in head and "httrack website copier" in head)
    )


def is_httrack_cookie_file(path: Path) -> bool:
    """True for HTTrack's Netscape cookie jar (mirror/cookies.txt)."""
    if path.name.lower() != "cookies.txt":
        return False
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:240]
    except OSError:
        return False
    return "HTTrack Website Copier Cookie File" in head


def _finding_blob(f: dict[str, Any]) -> str:
    return _one_line("%s %s" % (f.get("value") or "", f.get("evidence") or ""))


def _is_httrack_comment_finding(f: dict[str, Any]) -> bool:
    if f.get("category") != "html_comment":
        return False
    # Match the value alone. Evidence repeats it, so a combined blob never
    # ends where the stamp ends.
    return bool(_HTTRACK_COMMENT_RE.match(_one_line(str(f.get("value") or ""))))


def _is_httrack_meta_finding(f: dict[str, Any]) -> bool:
    if f.get("category") != "meta":
        return False
    low = _finding_blob(f).lower()
    return (
        "httrack" in low
        or "winhttrack" in low
        or "easy-to-use website mirror utility" in low
    )


def _is_httrack_charset_meta(f: dict[str, Any]) -> bool:
    if f.get("category") != "meta":
        return False
    return bool(_HTTRACK_CHARSET_META.match(_one_line(str(f.get("value") or ""))))


def _is_httrack_refresh_meta(f: dict[str, Any]) -> bool:
    if f.get("category") != "meta":
        return False
    return bool(_HTTRACK_REFRESH_META.match(_one_line(str(f.get("value") or ""))))


def drop_httrack_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop copier index rows, cookie-jar rows, and injected mirror stamps.

    A stored report is filtered by the findings themselves, so a job that was
    analyzed before this filter still stops showing HTTrack's own pages.
    Real findings that share a mirrored page with a stamp are kept.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        if isinstance(f, dict):
            groups.setdefault(str(f.get("source_path") or ""), []).append(f)
    drop_paths: set[str] = set()
    injected_paths: set[str] = set()
    for path, group in groups.items():
        blob = "\n".join(_finding_blob(f).lower() for f in group)
        index_page = (
            "easy-to-use website mirror utility" in blob
            or "thanks for using httrack" in blob
            or "mirror and index made by httrack" in blob
            or "local index - httrack" in blob
            or ("index of locally available sites" in blob and "httrack" in blob)
        )
        if index_page and ("httrack" in blob or "winhttrack" in blob):
            drop_paths.add(path)
        base = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if base == "cookies.txt" and (
            "httrack website copier cookie file" in blob or "netscape cookies" in blob
        ):
            drop_paths.add(path)
        if any(
            f.get("category") == "html_comment"
            and _HTTRACK_INJECTED_STAMP.match(_one_line(str(f.get("value") or "")))
            for f in group
        ):
            injected_paths.add(path)
    kept: list[dict[str, Any]] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        path = str(f.get("source_path") or "")
        if path in drop_paths:
            continue
        if (
            _is_httrack_comment_finding(f)
            or _is_httrack_meta_finding(f)
            or _is_httrack_refresh_meta(f)
        ):
            continue
        # The charset meta is only HTTrack's when the same file carries its stamp.
        if path in injected_paths and _is_httrack_charset_meta(f):
            continue
        kept.append(f)
    return kept


def scrub_httrack_analysis(analysis: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return analysis with HTTrack rows removed and counts rebuilt."""
    if not isinstance(analysis, dict):
        return analysis
    raw = analysis.get("findings")
    if not isinstance(raw, list) or not raw:
        return analysis
    kept = drop_httrack_findings(raw)
    if len(kept) == len(raw):
        return analysis
    counts: dict[str, int] = {}
    for f in kept:
        if not isinstance(f, dict):
            continue
        cat = str(f.get("category") or "")
        counts[cat] = counts.get(cat, 0) + 1
    out = dict(analysis)
    out["findings"] = kept
    out["finding_count"] = len(kept)
    out["summary"] = counts
    out["high_or_critical"] = sum(
        1 for f in kept if isinstance(f, dict) and f.get("severity") in {"high", "critical"}
    )
    return out


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.emails: list[tuple[str, str]] = []
        self.phones: list[tuple[str, str]] = []
        self.comments: list[str] = []
        self.hidden: list[tuple[str, str]] = []
        self.metas: list[tuple[str, str]] = []
        self.forms: list[dict[str, Any]] = []
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.json_ld: list[Any] = []
        self.title = ""
        self._in_title = False
        self._in_ld = False
        self._ld_buf: list[str] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            name = ad.get("name") or ad.get("property") or ad.get("http-equiv") or ""
            content = ad.get("content") or ""
            if name and content:
                self.metas.append((name, content))
        elif tag == "a" and ad.get("href"):
            self.links.append(ad["href"])
        elif tag == "script":
            typ = ad.get("type", "")
            if "ld+json" in typ:
                self._in_ld = True
                self._ld_buf = []
            if ad.get("src"):
                self.scripts.append(ad["src"])
        elif tag == "form":
            self._form = {"action": ad.get("action", ""), "method": ad.get("method", "get"), "fields": []}
        elif tag == "input" and self._form is not None:
            typ = (ad.get("type") or "text").lower()
            name = ad.get("name") or ad.get("id") or typ
            self._form["fields"].append(name)
            if typ == "hidden":
                self.hidden.append((name, ad.get("value") or ""))
        elif tag == "link" and ad.get("href"):
            self.links.append(ad["href"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_ld:
            self._in_ld = False
            raw = "".join(self._ld_buf).strip()
            if raw:
                try:
                    self.json_ld.append(json.loads(raw))
                except Exception:
                    pass
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._in_ld:
            self._ld_buf.append(data)
        for m in EMAIL_RE.finditer(data):
            self.emails.append((m.group(0), snippet(data, m.start())))
        for m in PHONE_RE.finditer(data):
            self.phones.append((m.group(0), snippet(data, m.start())))

    def handle_comment(self, data: str) -> None:
        c = data.strip()
        if c:
            self.comments.append(c[:MAX_EVIDENCE])


def _walk_jsonld_people(obj: Any) -> Iterable[dict[str, str]]:
    if isinstance(obj, list):
        for x in obj:
            yield from _walk_jsonld_people(x)
        return
    if not isinstance(obj, dict):
        return
    typ = obj.get("@type") or obj.get("type") or ""
    if isinstance(typ, list):
        typ = " ".join(str(t) for t in typ)
    if re.search(r"Person", str(typ), re.I):
        yield {
            "name": str(obj.get("name") or ""),
            "jobTitle": str(obj.get("jobTitle") or obj.get("role") or ""),
            "email": str(obj.get("email") or ""),
        }
    for v in obj.values():
        if isinstance(v, (dict, list)):
            yield from _walk_jsonld_people(v)


def _finding(category: str, severity: str, usefulness: str, value: str,
             evidence: str, source_path: str, tags: dict[str, Any] | None = None,
             **extra: Any) -> dict[str, Any]:
    rec = {
        "category": category,
        "severity": severity,
        "usefulness": usefulness,
        "value": value,
        "evidence": evidence[:MAX_EVIDENCE],
        "source_path": source_path,
    }
    rec.update(extra)
    if tags:
        prefix = str(tags.get("source_prefix") or "")
        rec.update({k: v for k, v in tags.items() if k != "source_prefix" and v != ""})
        if prefix:
            rec["source_path"] = prefix.rstrip("/") + "/" + rec["source_path"]
    rec["evidence"] = scrub(rec.get("evidence") or "")[:MAX_EVIDENCE]
    if rec.get("category") != "js_secret":
        rec["value"] = scrub(str(rec.get("value") or ""))[:MAX_EVIDENCE]
    return rec


def _collect_secrets(text: str, source_path: str, findings: list[dict[str, Any]],
                     tags: dict[str, Any] | None = None) -> None:
    for m in SECRET_RE.finditer(text):
        raw = next(g for g in m.groups() if g)
        findings.append(_finding(
            "js_secret", "high", "high", redact(raw),
            snippet(text, m.start()).replace(raw, redact(raw)),
            source_path, secret_kind="credential_pattern", tags=tags,
            source_line=_line_at(text, m.start())))


def parse_html(path: Path, root: Path, findings: list[dict[str, Any]],
               tags: dict[str, Any] | None = None) -> None:
    rel = _safe_rel(root, path)
    text = strip_httrack_markup(_read_text(path))
    if is_httrack_index_html(text):
        return
    p = _PageParser()
    try:
        p.feed(text)
    except Exception:
        pass
    for email, ev in p.emails:
        findings.append(_finding("email", "medium", "high", email.lower(), ev, rel, tags=tags))
    for phone, ev in p.phones:
        findings.append(_finding("phone", "low", "medium", re.sub(r"\s+", " ", phone), ev, rel, tags=tags))
    for c in p.comments:
        findings.append(_finding("html_comment", "info", "medium", c[:200], c, rel, tags=tags))
    for name, val in p.hidden:
        findings.append(_finding(
            "hidden_field", "low", "medium", name,
            "hidden %s=%s" % (name, redact(val) if len(val) > 8 else val), rel, tags=tags))
    for name, content in p.metas:
        sev = "low" if name.lower() in {"generator", "author", "description"} else "info"
        findings.append(_finding("meta", sev, "medium" if sev == "low" else "low",
                                 "%s=%s" % (name, content[:160]), content[:200], rel, tags=tags))
    for form in p.forms:
        findings.append(_finding(
            "form", "info", "medium",
            "%s %s" % (form.get("method") or "get", form.get("action") or ""),
            "fields: " + ", ".join(form.get("fields") or [])[:200], rel, tags=tags))
    for href in p.links:
        if href.startswith("#") or href.lower().startswith("javascript:"):
            continue
        findings.append(_finding("link", "info", "low", href, href, rel, tags=tags))
    for person in (item for blob in p.json_ld for item in _walk_jsonld_people(blob)):
        if person.get("name"):
            findings.append(_finding(
                "name", "medium", "high", person["name"],
                json.dumps({k: v for k, v in person.items() if v}, sort_keys=True)[:200],
                rel, email=person.get("email") or "", role=person.get("jobTitle") or "", tags=tags))
        if person.get("email"):
            findings.append(_finding("email", "medium", "high", person["email"].lower(),
                                     person["name"], rel, tags=tags))
    _collect_secrets(text, rel, findings, tags)


def parse_js(path: Path, root: Path, findings: list[dict[str, Any]],
             tags: dict[str, Any] | None = None) -> None:
    rel = _safe_rel(root, path)
    text = _read_text(path)
    for m in JS_ENDPOINT_RE.finditer(text):
        url = next(g for g in m.groups() if g)
        findings.append(_finding(
            "js_endpoint", "medium", "high", url, snippet(text, m.start()), rel,
            tags=tags, source_line=_line_at(text, m.start())))
    for m in SOURCEMAP_RE.finditer(text):
        findings.append(_finding(
            "sourcemap", "medium", "high", m.group(1), m.group(0)[:200], rel,
            tags=tags, source_line=_line_at(text, m.start())))
    for m in COMMENT_RE.finditer(text):
        c = m.group(0).strip()
        if len(c) > 8:
            findings.append(_finding(
                "js_comment", "info", "low", c[:200], snippet(text, m.start()), rel,
                tags=tags, source_line=_line_at(text, m.start())))
    _collect_secrets(text, rel, findings, tags)
    for m in EMAIL_RE.finditer(text):
        findings.append(_finding(
            "email", "medium", "high", m.group(0).lower(), snippet(text, m.start()), rel,
            tags=tags, source_line=_line_at(text, m.start())))


def parse_textish(path: Path, root: Path, findings: list[dict[str, Any]],
                  tags: dict[str, Any] | None = None) -> None:
    rel = _safe_rel(root, path)
    raw = path.read_bytes()[:MAX_FILE_BYTES]
    text = raw.decode("utf-8", errors="replace")
    if path.suffix.lower() == ".pdf":
        # Best-effort: extract printable runs from the raw PDF without a parser.
        text = "\n".join(m.group(0) for m in re.finditer(rb"[\x20-\x7e]{8,}", raw))
        if isinstance(text, bytes):
            text = text.decode("ascii", errors="replace")
    for m in EMAIL_RE.finditer(text):
        findings.append(_finding("email", "medium", "high", m.group(0).lower(), snippet(text, m.start()), rel, tags=tags))
    for m in PHONE_RE.finditer(text):
        findings.append(_finding("phone", "low", "medium", m.group(0), snippet(text, m.start()), rel, tags=tags))
    _collect_secrets(text, rel, findings, tags)
    if path.suffix.lower() in {".txt", ".md", ".csv"} and text.strip():
        findings.append(_finding("document", "info", "low", path.name, snippet(text, 0, 200), rel, tags=tags))


def _exif_ascii(blob: bytes) -> dict[str, str]:
    """Tiny JPEG EXIF reader for make/model and GPS if present."""
    out: dict[str, str] = {}
    if blob[:2] != b"\xff\xd8":
        return out
    i = 2
    while i + 4 < len(blob) and blob[i] == 0xFF:
        marker = blob[i + 1]
        if marker == 0xDA:
            break
        seglen = int.from_bytes(blob[i + 2:i + 4], "big")
        seg = blob[i + 4:i + 2 + seglen]
        i += 2 + seglen
        if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            # Pull readable ASCII tags (make/model/software/date) without a full TIFF parser.
            ascii_runs = re.findall(rb"[\x20-\x7e]{4,}", seg[6:6000])
            labels = [s.decode("ascii", "replace") for s in ascii_runs]
            if labels:
                out["ascii"] = " | ".join(labels[:8])[:240]
            if b"GPS" in seg or re.search(rb"GPS[A-Z]", seg):
                out["gps_present"] = "yes"
    return out


def parse_image(path: Path, root: Path, findings: list[dict[str, Any]],
                tags: dict[str, Any] | None = None) -> None:
    rel = _safe_rel(root, path)
    try:
        info = _exif_ascii(path.read_bytes()[:64 * 1024])
    except Exception:
        return
    if not info:
        return
    value = info.get("ascii") or "EXIF present"
    sev = "medium" if info.get("gps_present") else "low"
    findings.append(_finding("exif", sev, "medium" if sev == "medium" else "low",
                             value, json.dumps(info)[:200], rel,
                             gps=bool(info.get("gps_present")), tags=tags))



def _tags_for(deobfuscated: bool, deobfuscator: str, deobfuscator_version: str,
              source_prefix: str) -> dict[str, Any]:
    tags: dict[str, Any] = {}
    if deobfuscated:
        tags["deobfuscated"] = True
        if deobfuscator:
            tags["deobfuscator"] = deobfuscator
        if deobfuscator_version:
            tags["deobfuscator_version"] = deobfuscator_version
    if source_prefix:
        tags["source_prefix"] = source_prefix
    return tags


def analyze_tree(
    root: str | Path,
    start_url: str = "",
    *,
    deobfuscated: bool = False,
    deobfuscator: str = "",
    deobfuscator_version: str = "",
    source_prefix: str = "",
    skip_dirs: set[str] | None = None,
) -> dict[str, Any]:
    root_p = Path(root)
    findings: list[dict[str, Any]] = []
    files_scanned = 0
    tags = _tags_for(deobfuscated, deobfuscator, deobfuscator_version, source_prefix)
    skip = set(SKIP_DIR_NAMES)
    if skip_dirs:
        skip |= set(skip_dirs)
    if not root_p.is_dir():
        return {"ok": False, "error": "clone tree not found", "findings": [], "summary": {}}

    for dirpath, dirnames, filenames in os.walk(root_p):
        dirnames[:] = [d for d in dirnames if d not in skip and not d.startswith(".")]
        for name in filenames:
            if name.startswith(".") or name.startswith("hts-") or name in {"manifest.json"}:
                continue
            path = Path(dirpath) / name
            if not path.is_file():
                continue
            if is_httrack_cookie_file(path):
                continue
            ext = path.suffix.lower()
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size == 0:
                continue
            files_scanned += 1
            try:
                if ext in HTML_EXTS:
                    parse_html(path, root_p, findings, tags)
                elif ext in JS_EXTS:
                    parse_js(path, root_p, findings, tags)
                elif ext in IMG_EXTS:
                    parse_image(path, root_p, findings, tags)
                elif ext in DOC_EXTS or ext in CSS_EXTS:
                    parse_textish(path, root_p, findings, tags)
            except Exception as e:
                findings.append(_finding("document", "info", "low", path.name,
                                         "parse error: %s" % type(e).__name__,
                                         _safe_rel(root_p, path), tags=tags))
            if len(findings) >= MAX_FINDINGS:
                break
        if len(findings) >= MAX_FINDINGS:
            break

    seen: set[tuple[str, str, str]] = set()
    unique: list[dict[str, Any]] = []
    for f in drop_httrack_findings(findings):
        key = (f["category"], str(f.get("value") or "").lower(), f.get("source_path") or "")
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    counts: dict[str, int] = {}
    for f in unique:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    high = sum(1 for f in unique if f["severity"] in {"high", "critical"})
    return {
        "ok": True,
        "start_url": start_url,
        "root": str(root_p),
        "files_scanned": files_scanned,
        "finding_count": len(unique),
        "high_or_critical": high,
        "summary": counts,
        "findings": unique,
        "truncated": len(findings) >= MAX_FINDINGS,
    }


def _rank_finding(f: dict[str, Any]) -> int:
    if f.get("deobfuscator") == "sourcemap":
        return 2
    if f.get("deobfuscated"):
        return 1
    if f.get("ocr"):
        return -1
    return 0


def merge_reports(*reports: dict[str, Any], start_url: str = "") -> dict[str, Any]:
    """Combine analyzer reports, preferring recovered sources for the same value."""
    findings: list[dict[str, Any]] = []
    files_scanned = 0
    truncated = False
    url = start_url
    root = ""
    by: dict[tuple[str, str], int] = {}
    for report in reports:
        if not report:
            continue
        if not url:
            url = str(report.get("start_url") or "")
        if not root:
            root = str(report.get("root") or "")
        files_scanned += int(report.get("files_scanned") or 0)
        truncated = truncated or bool(report.get("truncated"))
        for f in report.get("findings") or []:
            key = (str(f.get("category") or ""), str(f.get("value") or "").lower())
            if key in by:
                i = by[key]
                if _rank_finding(f) > _rank_finding(findings[i]):
                    findings[i] = f
                continue
            if len(findings) >= MAX_FINDINGS:
                truncated = True
                break
            by[key] = len(findings)
            findings.append(f)
    findings = drop_httrack_findings(findings)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    high = sum(1 for f in findings if f.get("severity") in {"high", "critical"})
    return {
        "ok": True,
        "start_url": url,
        "root": root,
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "high_or_critical": high,
        "summary": counts,
        "findings": findings,
        "truncated": truncated,
    }


def analyze_ocr_dir(ocr_dir: str | Path, start_url: str = "") -> dict[str, Any]:
    """Mine emails, phones, and secret-shaped strings from OCR text files.

    Does not emit a document finding for every image; those would drown
    the report. Each finding is tagged ocr=true.
    """
    root = Path(ocr_dir)
    findings: list[dict[str, Any]] = []
    files = 0
    truncated = False
    tags = {"ocr": True, "source_prefix": "ocr"}
    if root.is_dir():
        paths = sorted(
            [p for p in root.rglob("*.txt") if p.is_file()],
            key=lambda p: str(p).lower(),
        )
        for path in paths:
            if any(part in {".work", "__pycache__"} or part.startswith(".")
                   for part in path.relative_to(root).parts[:-1]):
                continue
            files += 1
            text = _read_text(path)
            if not text.strip():
                continue
            rel = _safe_rel(root, path)
            for m in EMAIL_RE.finditer(text):
                findings.append(_finding(
                    "email", "medium", "high", m.group().lower(),
                    snippet(text, m.start()), rel, tags=tags,
                    source_line=_line_at(text, m.start())))
            for m in PHONE_RE.finditer(text):
                findings.append(_finding(
                    "phone", "low", "medium", m.group(),
                    snippet(text, m.start()), rel, tags=tags,
                    source_line=_line_at(text, m.start())))
            _collect_secrets(text, rel, findings, tags=tags)
            if len(findings) >= MAX_FINDINGS:
                truncated = True
                break
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    return {
        "ok": True,
        "start_url": start_url,
        "root": str(root),
        "files_scanned": files,
        "finding_count": len(findings),
        "high_or_critical": sum(1 for f in findings if f.get("severity") in {"high", "critical"}),
        "summary": counts,
        "findings": findings,
        "truncated": truncated,
    }


def analyze_clone_outputs(
    mirror: str | Path,
    deobf_dir: str | Path | None,
    start_url: str = "",
    deobf_meta: dict[str, Any] | None = None,
    ocr_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Analyze the raw mirror plus any recovered or deobfuscated tree."""
    raw = analyze_tree(mirror, start_url)
    extras: list[dict[str, Any]] = []
    dest = Path(deobf_dir) if deobf_dir else None
    meta = deobf_meta or {}
    version = str(meta.get("version") or meta.get("pinned") or "")
    if dest and dest.is_dir():
        sm = dest / "sourcemaps"
        if sm.is_dir():
            extras.append(analyze_tree(
                sm, start_url, deobfuscated=True, deobfuscator="sourcemap",
                source_prefix="deobf/sourcemaps",
            ))
        extras.append(analyze_tree(
            dest, start_url, deobfuscated=True, deobfuscator="webcrack",
            deobfuscator_version=version, source_prefix="deobf",
            skip_dirs={"sourcemaps", ".work"},
        ))
    if ocr_dir and Path(ocr_dir).is_dir():
        extras.append(analyze_ocr_dir(ocr_dir, start_url))
    report = merge_reports(raw, *extras, start_url=start_url)
    report["root"] = str(Path(mirror))
    return report


SOURCE_ROOTS = ("deobf", "ocr", "mirror")
MAX_SOURCE_BYTES = 512 * 1024
DEFAULT_SOURCE_CONTEXT = 20
MAX_SOURCE_CONTEXT = 80
# Preview rides the site-clone webhook as JSON. A larger body is the same
# class of payload that already fails to parse in the dashboard for a big
# status response, so the cap stays well under that.
MAX_PREVIEW_BYTES = 96 * 1024
MAX_LIST_ENTRIES = 2000
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MAX_REL_CHARS = 1024

# Raster types the dashboard may place in an <img>. SVG is text: it can
# carry script, so it is never given an image content type.
RASTER_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".ico": "image/x-icon",
}
TEXT_PREVIEW_EXTS = HTML_EXTS | JS_EXTS | CSS_EXTS | {
    ".txt", ".md", ".csv", ".json", ".xml", ".svg", ".map",
    ".yml", ".yaml", ".env", ".ini", ".cfg", ".log", ".webmanifest",
}


def _job_rel_parts(rel: str) -> list[str] | None:
    """Split a job-relative path. None means the path is not allowed.

    An empty list is the job root. Only mirror/, deobf/, and ocr/ are
    visible below that. ``..``, absolute paths, and NULs are rejected.
    """
    rel = (rel or "").replace("\\", "/").strip()
    if "\x00" in rel or "\n" in rel or "\r" in rel or len(rel) > MAX_REL_CHARS:
        return None
    if rel.startswith("~"):
        return None
    rel = rel.strip("/")
    if not rel:
        return []
    parts: list[str] = []
    for part in rel.split("/"):
        if part in ("", "."):
            continue
        if part == ".." or part.startswith("/") or "\\" in part:
            return None
        parts.append(part)
    if parts and parts[0] not in SOURCE_ROOTS:
        return None
    return parts


def _blocked_clone_part(part: str, *, is_file: bool = False) -> bool:
    """Hide HTTrack internals and deobfuscator scratch, not site files."""
    if not part or part in {".", ".."}:
        return True
    if part in SKIP_DIR_NAMES or part == ".work":
        return True
    if part.startswith("hts-"):
        return True
    if is_file and part.endswith(".tmp"):
        return True
    return False


def _walk_job_path(job_dir: str | Path, parts: list[str]) -> tuple[Path | None, str]:
    """Walk ``parts`` under the job directory.

    Returns ``(path, "ok")``, ``(None, "missing")``, or ``(None, "blocked")``.
    A symlink anywhere on the path is blocked so it cannot leave the tree.
    """
    try:
        root = Path(job_dir).resolve()
    except OSError:
        return None, "blocked"
    cursor = root
    for part in parts:
        if _blocked_clone_part(part):
            return None, "blocked"
        nxt = cursor / part
        try:
            if nxt.is_symlink():
                return None, "blocked"
            if not nxt.exists():
                return None, "missing"
            resolved = nxt.resolve()
            resolved.relative_to(root)
        except (ValueError, OSError):
            return None, "blocked"
        cursor = nxt
    return cursor, "ok"


def resolve_job_source(job_dir: str | Path, rel: str) -> Path | None:
    """Resolve a job-relative source file, or None if it is not readable.

    Only files under deobf/, ocr/, and mirror/ are allowed. Symlinks,
    parent-directory escapes, HTTrack cache files, unfinished ``*.tmp``
    downloads, and HTTrack's cookie jar are rejected.
    """
    parts = _job_rel_parts(rel)
    if not parts:
        return None
    if any(_blocked_clone_part(p) for p in parts[:-1]):
        return None
    if _blocked_clone_part(parts[-1], is_file=True):
        return None
    cursor, why = _walk_job_path(job_dir, parts)
    if cursor is None or why != "ok":
        return None
    try:
        if not cursor.is_file() or cursor.is_symlink():
            return None
    except OSError:
        return None
    if is_httrack_cookie_file(cursor):
        return None
    return cursor


def _preview_kind(name: str) -> str:
    ext = Path(name).suffix.lower()
    if ext in RASTER_MIME:
        return "image"
    if ext in TEXT_PREVIEW_EXTS:
        return "text"
    return "file"


def _looks_textual(raw: bytes) -> bool:
    if not raw:
        return False
    sample = raw[:4096]
    bad = 0
    for b in sample:
        if b in (9, 10, 13):
            continue
        if b < 32 or b == 127:
            bad += 1
    return bad / len(sample) < 0.10


def _rel_out(parts: list[str]) -> str:
    return "/".join(parts)


def _focus_line(text: str, line: int, evidence: str) -> int:
    total = text.count("\n") + (1 if text else 0)
    try:
        n = int(line or 0)
    except (TypeError, ValueError):
        n = 0
    if 1 <= n <= max(total, 1):
        return n
    ev = (evidence or "").strip()
    if ev:
        # Evidence is often whitespace-collapsed and may already be scrubbed.
        needle = ev[:80]
        idx = text.find(needle)
        if idx < 0:
            compact = re.sub(r"\s+", " ", text)
            cidx = compact.find(re.sub(r"\s+", " ", needle))
            if cidx >= 0:
                # Map compact offset back approximately by walking the original.
                raw_i = 0
                compact_i = 0
                while raw_i < len(text) and compact_i < cidx:
                    if text[raw_i].isspace():
                        if compact_i < len(compact) and compact[compact_i] == " ":
                            compact_i += 1
                        raw_i += 1
                        while raw_i < len(text) and text[raw_i].isspace():
                            raw_i += 1
                    else:
                        compact_i += 1
                        raw_i += 1
                idx = raw_i
        if idx >= 0:
            return _line_at(text, idx)
    return 1


def source_snippet(
    job_dir: str | Path,
    rel: str,
    *,
    line: int = 0,
    evidence: str = "",
    context: int = DEFAULT_SOURCE_CONTEXT,
) -> dict[str, Any]:
    """Return a scrubbed, windowed view of a recovered clone source file.

    Never raises. The text is secret-scrubbed and is meant to be shown as
    text in the UI, not executed.
    """
    try:
        ctx = int(context or DEFAULT_SOURCE_CONTEXT)
    except (TypeError, ValueError):
        ctx = DEFAULT_SOURCE_CONTEXT
    ctx = max(1, min(MAX_SOURCE_CONTEXT, ctx))
    path = resolve_job_source(job_dir, rel)
    if path is None:
        return {"ok": False, "error": "path is not a readable clone source"}
    try:
        size = path.stat().st_size
    except OSError as e:
        return {"ok": False, "error": "could not read source: %s" % type(e).__name__}
    if size <= 0:
        return {"ok": False, "error": "source file is empty"}
    try:
        raw = path.read_bytes()[:MAX_SOURCE_BYTES]
    except OSError as e:
        return {"ok": False, "error": "could not read source: %s" % type(e).__name__}
    if b"\x00" in raw[:4096]:
        return {"ok": False, "error": "source is not a text file"}
    text = raw.decode("utf-8", errors="replace")
    rel_out = "/".join(
        p for p in Path((rel or "").replace("\\", "/")).parts if p not in ("", ".")
    )
    focus = _focus_line(text, line, evidence)
    lines = text.splitlines()
    if not lines:
        return {"ok": False, "error": "source file is empty"}
    start = max(1, focus - ctx)
    end = min(len(lines), focus + ctx)
    window = "\n".join(lines[start - 1:end])
    return {
        "ok": True,
        "path": rel_out,
        "start_line": start,
        "end_line": end,
        "focus_line": min(focus, len(lines)),
        "line_count": len(lines),
        "text": scrub(window),
        "truncated": size > MAX_SOURCE_BYTES or end < len(lines) or start > 1,
    }


def list_job_tree(job_dir: str | Path, rel: str = "") -> dict[str, Any]:
    """List one folder of a clone job.

    The job root lists mirror/, deobf/, and ocr/ when those directories
    exist. It does not list status.json, proxychains.conf, logs, or the
    deobfuscator queue. Never raises.
    """
    parts = _job_rel_parts(rel)
    if parts is None:
        return {"ok": False, "error": "path is not a clone folder"}
    if any(_blocked_clone_part(p) for p in parts):
        return {"ok": False, "error": "path is not a clone folder"}
    root = Path(job_dir)
    try:
        if not root.is_dir():
            return {"ok": False, "error": "unknown job"}
    except OSError:
        return {"ok": False, "error": "unknown job"}
    if not parts:
        entries = []
        for name in SOURCE_ROOTS:
            child = root / name
            try:
                if child.is_symlink() or not child.is_dir():
                    continue
            except OSError:
                continue
            entries.append({"name": name, "path": name, "kind": "dir"})
        return {"ok": True, "path": "", "entries": entries, "truncated": False}

    cursor, why = _walk_job_path(root, parts)
    rel_out = _rel_out(parts)
    if why == "missing":
        return {"ok": True, "path": rel_out, "entries": [], "truncated": False, "missing": True}
    if cursor is None or why != "ok":
        return {"ok": False, "error": "path is not a clone folder"}
    try:
        if cursor.is_symlink() or not cursor.is_dir():
            return {"ok": False, "error": "path is not a clone folder"}
    except OSError:
        return {"ok": False, "error": "path is not a clone folder"}

    try:
        with os.scandir(cursor) as scan:
            rows = list(scan)
    except OSError:
        return {"ok": False, "error": "could not read folder"}

    entries: list[dict[str, Any]] = []
    for ent in rows:
        name = ent.name
        if _blocked_clone_part(name):
            continue
        try:
            if ent.is_symlink():
                continue
            is_dir = ent.is_dir(follow_symlinks=False)
            is_file = ent.is_file(follow_symlinks=False)
        except OSError:
            continue
        if is_file and name.endswith(".tmp"):
            continue
        child_rel = rel_out + "/" + name
        if is_dir:
            entries.append({"name": name, "path": child_rel, "kind": "dir"})
            continue
        if not is_file:
            continue
        if is_httrack_cookie_file(Path(ent.path)):
            continue
        try:
            size = ent.stat(follow_symlinks=False).st_size
        except OSError:
            continue
        entries.append({
            "name": name,
            "path": child_rel,
            "kind": "file",
            "size": size,
            "preview": _preview_kind(name),
        })
    entries.sort(key=lambda e: (e.get("kind") != "dir", str(e.get("name") or "").casefold()))
    truncated = len(entries) > MAX_LIST_ENTRIES
    return {
        "ok": True,
        "path": rel_out,
        "entries": entries[:MAX_LIST_ENTRIES],
        "truncated": truncated,
    }


def preview_job_file(job_dir: str | Path, rel: str) -> dict[str, Any]:
    """Return a browser preview of one clone file. Never raises.

    Text is secret-scrubbed and capped. Image files are described, not
    inlined: the dashboard loads the bytes from the download route.
    """
    path = resolve_job_source(job_dir, rel)
    if path is None:
        return {"ok": False, "error": "path is not a readable clone file"}
    parts = _job_rel_parts(rel) or []
    rel_out = _rel_out(parts)
    try:
        size = path.stat().st_size
    except OSError as e:
        return {"ok": False, "error": "could not read file: %s" % type(e).__name__}
    kind = _preview_kind(path.name)
    if kind == "image":
        return {
            "ok": True,
            "path": rel_out,
            "kind": "image",
            "size": size,
            "mime": RASTER_MIME.get(path.suffix.lower()),
        }
    try:
        raw = path.read_bytes()[: MAX_PREVIEW_BYTES + 1]
    except OSError as e:
        return {"ok": False, "error": "could not read file: %s" % type(e).__name__}
    textual = kind == "text" or (kind == "file" and b"\x00" not in raw[:4096] and _looks_textual(raw[:4096]))
    if not textual:
        return {"ok": True, "path": rel_out, "kind": "file", "size": size}
    text = raw[:MAX_PREVIEW_BYTES].decode("utf-8", errors="replace")
    return {
        "ok": True,
        "path": rel_out,
        "kind": "text",
        "size": size,
        "text": scrub(text),
        "truncated": size > MAX_PREVIEW_BYTES,
    }


def _content_disposition(filename: str, *, inline: bool) -> str:
    name = Path(filename or "").name.replace("\r", "").replace("\n", "").replace("\x00", "")
    name = name.replace('"', "").replace("\\", "_")[:180]
    if not name or name in {".", ".."}:
        name = "download"
    ascii_name = name.encode("ascii", "replace").decode("ascii").replace("?", "_")
    if not ascii_name.strip("._"):
        ascii_name = "download"
    kind = "inline" if inline else "attachment"
    return "%s; filename=\"%s\"; filename*=UTF-8''%s" % (kind, ascii_name, quote(name))


def open_clone_download(job_dir: str | Path, rel: str, *, download: bool) -> dict[str, Any]:
    """Decide how a clone file may be sent to the browser.

    Inline responses are raster images only. HTML, SVG, and scripts are
    not given an active content type. When ``ok`` is true, ``path`` is the
    filesystem path to stream unchanged (the stored file, not the scrubbed
    preview). Never raises.
    """
    try:
        path = resolve_job_source(job_dir, rel)
        if path is None:
            return {"ok": False, "status": 404, "error": "path is not a readable clone file"}
        size = path.stat().st_size
    except OSError:
        return {"ok": False, "status": 404, "error": "path is not a readable clone file"}
    if size > MAX_DOWNLOAD_BYTES:
        return {"ok": False, "status": 413, "error": "file is too large to download here"}
    if download:
        return {
            "ok": True,
            "status": 200,
            "path": path,
            "size": size,
            "content_type": "application/octet-stream",
            "disposition": _content_disposition(path.name, inline=False),
        }
    mime = RASTER_MIME.get(path.suffix.lower())
    if not mime:
        return {
            "ok": False,
            "status": 415,
            "error": "inline preview is only available for images",
        }
    return {
        "ok": True,
        "status": 200,
        "path": path,
        "size": size,
        "content_type": mime,
        "disposition": _content_disposition(path.name, inline=True),
    }


# Prompt-tab reads. The Active card keeps 400 findings; the job's status.json
# keeps the analyzer's full list (up to MAX_FINDINGS). Query that file so a
# chat can list every comment, phone, or other category.
_CLONE_ID = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_CATEGORY_ALIASES = {
    "": None,
    "all": None,
    "any": None,
    "comments": frozenset({"html_comment", "js_comment"}),
    "comment": frozenset({"html_comment", "js_comment"}),
    "html_comments": frozenset({"html_comment"}),
    "js_comments": frozenset({"js_comment"}),
    "phones": frozenset({"phone"}),
    "emails": frozenset({"email"}),
    "secrets": frozenset({"js_secret"}),
    "endpoints": frozenset({"js_endpoint"}),
    "links": frozenset({"link"}),
    "forms": frozenset({"form"}),
    "metas": frozenset({"meta"}),
    "names": frozenset({"name"}),
}
_FINDING_KEYS = (
    "category", "severity", "usefulness", "value", "evidence",
    "source_path", "source_line", "ocr", "deobfuscated", "deobfuscator",
)


def _clone_root(root: str | Path | None = None) -> Path:
    if root:
        return Path(root)
    return Path(os.environ.get("SITE_CLONE_DATA") or "/data/clones")


def _safe_clone_id(value: str) -> str:
    text = str(value or "").strip()
    return text if _CLONE_ID.match(text) else ""


def _categories_for(category: str) -> set[str] | None:
    key = str(category or "").strip().lower().replace(" ", "_").replace("-", "_")
    if key in _CATEGORY_ALIASES:
        aliases = _CATEGORY_ALIASES[key]
        return None if aliases is None else set(aliases)
    return {key} if key else None


def _host_of(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    try:
        host = (urlparse(text).hostname or "").lower()
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def _url_match(job_url: str, want: str) -> bool:
    if not str(want or "").strip():
        return True
    left = str(job_url or "").strip().rstrip("/").lower()
    right = str(want or "").strip().rstrip("/").lower()
    if left and left == right:
        return True
    return bool(_host_of(left) and _host_of(left) == _host_of(right))


def _load_status(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _attach_ingested(status: dict[str, Any], job_dir: Path) -> None:
    """status.json often leaves ingested null; the API merges ingested.json."""
    current = status.get("ingested") if isinstance(status.get("ingested"), dict) else None
    if current and current.get("ok"):
        return
    extra = _load_status(job_dir / "ingested.json")
    if isinstance(extra, dict):
        status["ingested"] = extra


def _job_brief(status: dict[str, Any], job_id: str) -> dict[str, Any]:
    analysis = status.get("analysis") if isinstance(status.get("analysis"), dict) else {}
    ingested = status.get("ingested") if isinstance(status.get("ingested"), dict) else {}
    rag = ingested.get("site_rag") if isinstance(ingested.get("site_rag"), dict) else {}
    summary = analysis.get("summary") if isinstance(analysis.get("summary"), dict) else {}
    return {
        "job_id": str(status.get("job_id") or job_id),
        "url": str(status.get("url") or ""),
        "status": str(status.get("status") or ""),
        "finding_count": int(analysis.get("finding_count") or 0),
        "summary": {str(k): int(v) for k, v in summary.items() if isinstance(v, (int, float))},
        "files_scanned": int(analysis.get("files_scanned") or 0),
        "truncated": bool(analysis.get("truncated")),
        "ingested_ok": bool(ingested.get("ok")),
        "sketch_nodes": int(ingested.get("written") or 0),
        "chunks_indexed": int(rag.get("chunks_indexed") or 0),
        "collection": str(rag.get("collection") or ""),
    }


def _slim_finding(f: dict[str, Any], job_id: str, url: str) -> dict[str, Any]:
    out: dict[str, Any] = {"job_id": job_id, "url": url}
    for key in _FINDING_KEYS:
        if key not in f or f.get(key) in ("", None, False):
            continue
        val = f.get(key)
        if key in ("value", "evidence"):
            val = scrub(str(val))[:MAX_EVIDENCE]
        elif key == "source_path":
            val = str(val)[:500]
        elif key == "source_line":
            try:
                val = int(val)
            except (TypeError, ValueError):
                continue
        out[key] = val
    return out


def _finished_status(status: dict[str, Any]) -> bool:
    if str(status.get("status") or "") == "done":
        return True
    analysis = status.get("analysis") if isinstance(status.get("analysis"), dict) else {}
    return bool(analysis.get("ok"))


def query_clone_findings(
    campaign_id: str,
    *,
    job_id: str = "",
    url: str = "",
    category: str = "",
    query: str = "",
    limit: int = 80,
    offset: int = 0,
    root: str | Path | None = None,
) -> dict[str, Any]:
    """Page findings from a campaign's stored clone jobs.

    Reads ``status.json`` under the clone data directory. Does not contact
    the target and does not return the mirror. Secret-shaped substrings in
    value and evidence are masked again on the way out.
    """
    camp = _safe_clone_id(campaign_id)
    if not camp:
        return {"ok": False, "error": "campaign_id is required"}
    base = _clone_root(root)
    camp_dir = base / camp
    if not camp_dir.is_dir():
        return {
            "ok": True,
            "campaign_id": camp,
            "jobs": [],
            "findings": [],
            "total": 0,
            "offset": 0,
            "limit": 0,
            "returned": 0,
            "note": "No site clone is stored for this campaign. The operator runs it from the Active tab.",
        }

    raw_job = str(job_id or "").strip()
    wanted_job = _safe_clone_id(raw_job)
    if raw_job and not wanted_job:
        return {"ok": False, "error": "invalid job_id", "campaign_id": camp}
    loaded: list[tuple[str, dict[str, Any]]] = []
    if wanted_job:
        job_dir = camp_dir / wanted_job
        status = _load_status(job_dir / "status.json")
        if status is None:
            return {"ok": False, "error": "unknown job", "job_id": wanted_job, "campaign_id": camp}
        _attach_ingested(status, job_dir)
        loaded.append((wanted_job, status))
    else:
        try:
            children = sorted(camp_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            return {"ok": False, "error": "could not read clone directory: %s" % type(exc).__name__}
        for child in children:
            if not child.is_dir() or not _safe_clone_id(child.name):
                continue
            status = _load_status(child / "status.json")
            if status is not None:
                _attach_ingested(status, child)
                loaded.append((child.name, status))

    finished = [(jid, st) for jid, st in loaded if _finished_status(st)]
    url_q = str(url or "").strip()
    chosen = [(jid, st) for jid, st in finished if _url_match(str(st.get("url") or ""), url_q)]
    briefs = [_job_brief(st, jid) for jid, st in (chosen or finished)]
    if url_q and not chosen:
        return {
            "ok": True,
            "campaign_id": camp,
            "jobs": briefs,
            "category": str(category or "all"),
            "query": url_q,
            "findings": [],
            "total": 0,
            "offset": 0,
            "limit": 0,
            "returned": 0,
            "note": "No finished clone matches that URL. Finished jobs for this campaign are listed in jobs.",
        }

    cats = _categories_for(category)
    q = str(query or "").strip().lower()
    try:
        limit_n = int(limit or 80)
    except (TypeError, ValueError):
        limit_n = 80
    limit_n = max(1, min(200, limit_n))
    try:
        offset_n = int(offset or 0)
    except (TypeError, ValueError):
        offset_n = 0
    offset_n = max(0, offset_n)

    matched: list[dict[str, Any]] = []
    for jid, st in chosen:
        analysis = st.get("analysis") if isinstance(st.get("analysis"), dict) else {}
        raw = analysis.get("findings") if isinstance(analysis.get("findings"), list) else []
        findings = drop_httrack_findings([f for f in raw if isinstance(f, dict)])
        jurl = str(st.get("url") or "")
        for f in findings:
            cat = str(f.get("category") or "")
            if cats is not None and cat not in cats:
                continue
            blob = " ".join(
                str(f.get(k) or "") for k in ("category", "value", "evidence", "source_path")
            ).lower()
            if q and q not in blob:
                continue
            matched.append(_slim_finding(f, str(st.get("job_id") or jid), jurl))

    page = matched[offset_n:offset_n + limit_n]
    more = offset_n + len(page) < len(matched)
    return {
        "ok": True,
        "campaign_id": camp,
        "jobs": [_job_brief(st, jid) for jid, st in chosen],
        "category": str(category or "all"),
        "query": str(query or ""),
        "total": len(matched),
        "offset": offset_n,
        "limit": limit_n,
        "returned": len(page),
        "findings": page,
        "note": (
            "Findings are paged. Pass offset=%d for the next page." % (offset_n + len(page))
            if more else
            "This is the last page. Indexed page text is a separate query (ask_company_website)."
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("tree", help="path to the cloned site tree")
    ap.add_argument("--start-url", default="")
    ap.add_argument("-o", "--output", help="write JSON here instead of stdout")
    args = ap.parse_args()
    report = analyze_tree(args.tree, args.start_url)
    blob = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        Path(args.output).write_text(blob + "\n", encoding="utf-8")
    else:
        sys.stdout.write(blob + "\n")
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
