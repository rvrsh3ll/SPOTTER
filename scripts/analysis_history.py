"""Persist WF10/WF12 model runs, operator corrections, and dashboard results.

The run input, model output, and WF29 correction records provide local data for
future triage evaluation or classifier research. This module does not train a
model. Browser localStorage remains the dashboard's presentation cache.

Displayed results (domain recon, security analysis, tech inventory, vulnerability
summary, and Site Clone job cards) are also written here, one file per campaign
and key, so a reload can paint them again when localStorage missed the response
or ran out of room. Site Clone cards are also rebuilt from each job's
status.json under SITE_CLONE_DATA, which is the copy that survives a browser
that never saved the card. Cleartext credential reveals are refused.

Storage, on the same shared cache bind mount rag_indexer.py already uses
(no new service, container, or database):
  $SPOTTER_CACHE_DIR/analysis_history/<sketch_id>/<workflow>/<run_id>.json
  $SPOTTER_CACHE_DIR/ui_results/<campaign_id>/<kind>/<key>.json

One analysis-history file holds:

    {run_id, sketch_id, workflow, created_at, input_state, model_output,
     corrections: [{item_path, corrected_value, corrected_by, corrected_at}, ...]}

Every write here is best-effort by design: WF10/WF12 call record_run() wrapped
in their own try/except, since a persistence failure must never affect the
response already computed for the operator.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from typing import Any, Dict, List, Optional

from spotter_cache import ensure_cache_path

DEFAULT_CACHE_DIR = "./.spotter-cache"
_SUBDIR = "analysis_history"
ALLOWED_WORKFLOWS = {"wf10", "wf12"}


def _cache_root() -> str:
    return os.environ.get("SPOTTER_CACHE_DIR") or DEFAULT_CACHE_DIR


def _safe_slug(value: str, *, max_len: int = 120) -> str:
    """Sanitize an id for use as a path segment -- no separators, no traversal."""
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", str(value or "").strip())
    slug = slug.lstrip(".")
    return slug[:max_len] or "unknown"


def _run_dir(sketch_id: str, workflow: str) -> str:
    return os.path.join(_cache_root(), _SUBDIR, _safe_slug(sketch_id), _safe_slug(workflow))


def _run_path(sketch_id: str, workflow: str, run_id: str) -> str:
    return os.path.join(_run_dir(sketch_id, workflow), f"{_safe_slug(run_id)}.json")


def _write_json(path: str, record: Dict[str, Any]) -> None:
    ensure_cache_path(os.path.dirname(path), is_dir=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f, separators=(",", ":"))
    # Shared cache bind mount, root maintenance scripts vs. uid/gid 1000 task
    # runner -- same permission trap _save_collection() in rag_indexer.py works
    # around; best-effort only, not owning the file only matters on rewrite.
    try:
        ensure_cache_path(path, is_dir=False)
    except OSError:
        pass


def record_run(
    sketch_id: str,
    workflow: str,
    input_state: Dict[str, Any],
    model_output: Dict[str, Any],
    *,
    run_id: Optional[str] = None,
) -> str:
    """Persist one WF10/WF12 run; returns the run_id."""
    workflow = workflow.lower()
    if workflow not in ALLOWED_WORKFLOWS:
        raise ValueError(f"unknown workflow {workflow!r}, expected one of {sorted(ALLOWED_WORKFLOWS)}")
    run_id = run_id or uuid.uuid4().hex
    record = {
        "run_id": run_id,
        "sketch_id": sketch_id,
        "workflow": workflow,
        "created_at": time.time(),
        "input_state": input_state,
        "model_output": model_output,
        "corrections": [],
    }
    _write_json(_run_path(sketch_id, workflow, run_id), record)
    return run_id


def get_run(sketch_id: str, workflow: str, run_id: str) -> Optional[Dict[str, Any]]:
    path = _run_path(sketch_id, workflow.lower(), run_id)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def record_correction(
    sketch_id: str,
    workflow: str,
    run_id: str,
    item_path: str,
    corrected_value: Any,
    corrected_by: str = "",
) -> bool:
    """Append an operator correction to an existing run. False if the run is gone
    (e.g. pruned, or never persisted) rather than raising."""
    workflow = workflow.lower()
    record = get_run(sketch_id, workflow, run_id)
    if record is None:
        return False
    record.setdefault("corrections", []).append({
        "item_path": str(item_path)[:500],
        "corrected_value": corrected_value,
        "corrected_by": str(corrected_by)[:200],
        "corrected_at": time.time(),
    })
    _write_json(_run_path(sketch_id, workflow, run_id), record)
    return True


def list_runs(sketch_id: str, workflow: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    """Newest-first run summaries (no input_state/model_output payload)."""
    workflows = [workflow.lower()] if workflow else sorted(ALLOWED_WORKFLOWS)
    out: List[Dict[str, Any]] = []
    for wf in workflows:
        d = _run_dir(sketch_id, wf)
        if not os.path.isdir(d):
            continue
        for fname in os.listdir(d):
            if not fname.endswith(".json"):
                continue
            try:
                with open(os.path.join(d, fname), "r", encoding="utf-8") as f:
                    rec = json.load(f)
            except (OSError, ValueError):
                continue
            out.append({
                "run_id": rec.get("run_id"),
                "workflow": rec.get("workflow"),
                "created_at": rec.get("created_at"),
                "correction_count": len(rec.get("corrections") or []),
            })
    out.sort(key=lambda r: r.get("created_at") or 0, reverse=True)
    return out[: max(1, limit)]


# ── Dashboard results the operator already saw ───────────────────────────────
# localStorage is per-browser and about 5MB. A reload that aborts the wait, or
# a quota miss after the card has rendered, used to drop the only copy.

_UI_SUBDIR = "ui_results"
UI_RESULT_KINDS = {"domain-recon", "analysis", "tech-intel", "vuln-scan", "site-clone"}
_UI_MAX_BYTES = 8_000_000


def _ui_dir(campaign_id: str, kind: str) -> str:
    return os.path.join(_cache_root(), _UI_SUBDIR, _safe_slug(campaign_id), _safe_slug(kind))


def _ui_path(campaign_id: str, kind: str, key: str) -> str:
    return os.path.join(_ui_dir(campaign_id, kind), f"{_safe_slug(key, max_len=200)}.json")


def _ui_cleartext(payload: Any) -> bool:
    """Credential reveal is opt-in and stays in memory. Never land it on disk."""
    if not isinstance(payload, dict):
        return False
    if payload.get("flare_domain_revealed") or payload.get("credentials_included"):
        return True
    return False


def save_ui_result(
    campaign_id: str,
    kind: str,
    key: str,
    payload: Any,
    *,
    merge: bool = False,
) -> bool:
    """Write one displayed result. False when it cannot be stored.

    merge=True keeps keys the new payload does not carry. Domain recon prunes
    sources it did not run, and a replace would wipe the previous card.
    """
    kind = str(kind or "").strip().lower()
    if kind not in UI_RESULT_KINDS:
        raise ValueError(f"unknown result kind {kind!r}")
    campaign_id = str(campaign_id or "").strip()
    key = str(key or "").strip()
    if not campaign_id or not key or payload is None:
        return False
    if _ui_cleartext(payload):
        return False
    if merge and isinstance(payload, dict):
        prev = _read_ui(campaign_id, kind, key)
        old = prev.get("payload") if isinstance(prev, dict) else None
        if isinstance(old, dict):
            payload = {**old, **payload}
            if _ui_cleartext(payload):
                return False
    envelope = {
        "campaign_id": campaign_id,
        "kind": kind,
        "key": key,
        "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "payload": payload,
    }
    try:
        raw = json.dumps(envelope, separators=(",", ":"))
    except (TypeError, ValueError):
        return False
    if len(raw.encode("utf-8")) > _UI_MAX_BYTES:
        return False
    try:
        _write_json(_ui_path(campaign_id, kind, key), envelope)
    except OSError:
        return False
    return True


def _read_ui(campaign_id: str, kind: str, key: str) -> Optional[Dict[str, Any]]:
    path = _ui_path(campaign_id, kind, key)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


_CLONE_SAFE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _clone_job_payload(job_id: str, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Map a clone status.json onto the Active-tab job card.

    The log tail and the mirror stay on disk. Findings are the analyzer's
    already-redacted list, capped the same way the dashboard caps them.
    """
    if not isinstance(raw, dict):
        return None
    if raw.get("flare_domain_revealed") or raw.get("credentials_included"):
        return None
    analysis = raw.get("analysis") if isinstance(raw.get("analysis"), dict) else {}
    findings = analysis.get("findings") if isinstance(analysis.get("findings"), list) else []
    clean = [item for item in findings[:400] if isinstance(item, dict)]
    warnings = raw.get("warnings") if isinstance(raw.get("warnings"), list) else []
    jid = str(raw.get("job_id") or job_id or "").strip()
    if not _CLONE_SAFE.match(jid):
        return None
    return {
        "id": jid,
        "url": str(raw.get("url") or "")[:2048],
        "status": str(raw.get("status") or "queued"),
        "error": str(raw.get("error") or "")[:4000],
        "created": str(raw.get("started_at") or ""),
        "finished": str(raw.get("finished_at") or ""),
        "files": _as_int(raw.get("files")),
        "bytes": _as_int(raw.get("bytes")),
        "elapsed": raw.get("elapsed_seconds") or 0,
        "options": raw.get("options") if isinstance(raw.get("options"), dict) else {},
        "summary": analysis.get("summary") if isinstance(analysis.get("summary"), dict) else {},
        "finding_count": _as_int(analysis.get("finding_count") or len(clean)),
        "high_or_critical": _as_int(analysis.get("high_or_critical")),
        "findings": clean,
        "ingested": raw.get("ingested") if isinstance(raw.get("ingested"), dict) else None,
        "progress": raw.get("progress") if isinstance(raw.get("progress"), dict) else {},
        "warnings": [str(w)[:300] for w in warnings[:40]],
        "deobfuscation": raw.get("deobfuscation") if isinstance(raw.get("deobfuscation"), dict) else None,
        "ocr": raw.get("ocr") if isinstance(raw.get("ocr"), dict) else None,
        "dns": raw.get("dns") if isinstance(raw.get("dns"), dict) else None,
        "updated": str(raw.get("finished_at") or raw.get("started_at") or ""),
    }


def _clone_stamp(payload: Dict[str, Any]) -> tuple:
    return (
        str(payload.get("status") or ""),
        str(payload.get("finished") or ""),
        _as_int(payload.get("finding_count")),
        _as_int(payload.get("files")),
        str(payload.get("error") or ""),
        bool(payload.get("ingested")),
        len(payload.get("warnings") or []),
    )


def backfill_site_clone_jobs(campaign_id: str) -> None:
    """Copy on-disk clone jobs into the host result store.

    The mirror and status.json already survive a restart. The job card lived
    only in the browser, so a reload that adopted the shared campaign registry
    dropped it. status.json is the card. A file that carries a reveal flag is
    skipped. Unchanged jobs are not rewritten.
    """
    campaign_id = str(campaign_id or "").strip()
    root = os.environ.get("SITE_CLONE_DATA") or ""
    if not campaign_id or not root or not _CLONE_SAFE.match(campaign_id):
        return
    camp_dir = os.path.join(root, campaign_id)
    if not os.path.isdir(camp_dir):
        return
    try:
        names = os.listdir(camp_dir)
    except OSError:
        return
    for name in names:
        if not _CLONE_SAFE.match(name):
            continue
        path = os.path.join(camp_dir, name, "status.json")
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, ValueError):
            continue
        payload = _clone_job_payload(name, raw)
        if not payload or _ui_cleartext(payload):
            continue
        prev = _read_ui(campaign_id, "site-clone", payload["id"])
        old = prev.get("payload") if isinstance(prev, dict) else None
        if isinstance(old, dict) and _clone_stamp(old) == _clone_stamp(payload):
            continue
        try:
            save_ui_result(campaign_id, "site-clone", payload["id"], payload, merge=False)
        except (OSError, ValueError):
            continue


def load_ui_results(campaign_id: str, kind: Optional[str] = None) -> List[Dict[str, Any]]:
    """Newest-first envelopes for one campaign: kind, key, saved_at, payload."""
    campaign_id = str(campaign_id or "").strip()
    if not campaign_id:
        return []
    kind_norm = str(kind).strip().lower() if kind else ""
    if not kind_norm or kind_norm == "site-clone":
        # A clone directory that cannot be read must not hide the other cards.
        try:
            backfill_site_clone_jobs(campaign_id)
        except Exception:
            pass
    kinds = [kind_norm] if kind_norm else sorted(UI_RESULT_KINDS)
    out: List[Dict[str, Any]] = []
    root = os.path.join(_cache_root(), _UI_SUBDIR, _safe_slug(campaign_id))
    for kf in kinds:
        if kf not in UI_RESULT_KINDS:
            continue
        d = os.path.join(root, _safe_slug(kf))
        if not os.path.isdir(d):
            continue
        for fname in os.listdir(d):
            if not fname.endswith(".json"):
                continue
            try:
                with open(os.path.join(d, fname), "r", encoding="utf-8") as f:
                    rec = json.load(f)
            except (OSError, ValueError):
                continue
            if not isinstance(rec, dict) or "payload" not in rec:
                continue
            if _ui_cleartext(rec.get("payload")):
                continue
            out.append({
                "kind": rec.get("kind") or kf,
                "key": rec.get("key") or fname[:-5],
                "saved_at": rec.get("saved_at") or "",
                "payload": rec.get("payload"),
            })
    out.sort(key=lambda r: r.get("saved_at") or "", reverse=True)
    return out
