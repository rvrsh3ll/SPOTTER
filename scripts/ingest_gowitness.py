#!/usr/bin/env python3
# Same sh re-exec as ingest_eyewitness.py: a shell must not parse this file.
"exec" "python3" "$0" "$@"
from __future__ import annotations

__doc__ = """
ingest_gowitness.py — Host-side ingest for gowitness output that is too large
to upload through the browser.

Accepts a gowitness output directory (gowitness.sqlite3 or JSONL, plus
screenshots/) or a .zip of one. Same Website nodes, screenshot files, and
analyst-context stamp as an Ingest-tab upload.

    python3 scripts/ingest_gowitness.py --input ./gw-out --campaign demo-01 --dry-run
    python3 scripts/ingest_gowitness.py --input ./gw-out --campaign demo-01 \\
        --context "external VPN and management interfaces, 2026-04 sweep"

Re-running is safe: Flowsint MERGEs on the URL, so a repeat updates in place.
"""

import argparse
import json
import os
import sys
from typing import Dict, List, Optional

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS_DIR)

from ingest_eyewitness import (          # noqa: E402
    DEFAULT_SCREENSHOTS_DIR,
    _dir_bytes,
    refuse_domain_argv,
)
from ingest_sharphound_large import (    # noqa: E402
    DEFAULT_ENV_FILE,
    _count_by_label,
    _count_edges,
    _human_bytes,
    _log,
    _prepare_environment,
    _resolve_sketch,
)

_DB_NAMES = ("gowitness.sqlite3", "gowitness.sqlite", "gowitness.db")


def _is_gowitness_dir(path: str) -> bool:
    try:
        names = [n.lower() for n in os.listdir(path)]
    except OSError:
        return False
    if any(n in _DB_NAMES for n in names):
        return True
    has_jsonl = any(n.endswith(".jsonl") for n in names)
    has_shots = "screenshots" in names or any(n.endswith(_DB_NAMES) for n in names)
    return bool(has_jsonl and ("screenshots" in names or has_shots))


def _collect_inputs(paths: List[str]) -> List[str]:
    resolved: List[str] = []
    for raw in paths:
        path = os.path.abspath(os.path.expanduser(raw))
        if not os.path.exists(path):
            raise SystemExit(f"ERROR: {path} does not exist")
        if os.path.isfile(path):
            resolved.append(path)
            continue
        if _is_gowitness_dir(path):
            resolved.append(path)
            continue
        nested = []
        for entry in sorted(os.listdir(path)):
            child = os.path.join(path, entry)
            if entry.lower().endswith(".zip") or (os.path.isdir(child) and _is_gowitness_dir(child)):
                nested.append(child)
        if not nested:
            raise SystemExit(
                f"ERROR: {path} holds no gowitness output.\n"
                f"       Expected gowitness.sqlite3 or a JSONL next to screenshots/."
            )
        resolved.extend(nested)
    if not resolved:
        raise SystemExit("ERROR: no inputs resolved")
    return sorted(set(resolved), key=os.path.getmtime)


def main(argv: Optional[List[str]] = None) -> int:
    argv = refuse_domain_argv(argv, "ingest_gowitness.py")
    ap = argparse.ArgumentParser(
        description="Ingest gowitness output directly into a campaign's sketch.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--input", action="append", required=True, metavar="PATH",
                    help="gowitness output directory or .zip (repeatable)")
    ap.add_argument("--campaign", default="", help="campaign name, e.g. demo-01")
    ap.add_argument("--sketch-id", default="", help="explicit sketch UUID (overrides --campaign)")
    ap.add_argument("--screenshots-dir", default=DEFAULT_SCREENSHOTS_DIR,
                    help="writable root nginx serves at /screenshots/")
    ap.add_argument("--no-screenshots", action="store_true",
                    help="ingest metadata only; do not copy images")
    ap.add_argument("--context", default="",
                    help="analyst note stored on every website from this run")
    ap.add_argument("--dry-run", action="store_true",
                    help="parse and report what would land; write nothing")
    ap.add_argument("--env-file", default=DEFAULT_ENV_FILE)
    ap.add_argument("--json", action="store_true", help="emit a machine-readable summary")
    args = ap.parse_args(argv)

    inputs = _collect_inputs(args.input)
    _prepare_environment(args.env_file)

    import flowsint_client as fc
    from gowitness_parser import parse_bytes, parse_directory

    sketch_id = "" if args.dry_run and not (args.campaign or args.sketch_id) \
        else _resolve_sketch(fc, args.campaign, args.sketch_id)

    shot_dir = None if (args.dry_run or args.no_screenshots) else args.screenshots_dir
    if shot_dir:
        try:
            os.makedirs(shot_dir, exist_ok=True)
        except Exception as exc:
            _log(f"WARNING: cannot write {shot_dir} ({exc}); ingesting metadata only.")
            shot_dir = None

    before = _count_by_label(fc, sketch_id) if sketch_id and not args.dry_run else {}
    summary: Dict[str, object] = {"inputs": [], "sketch_id": sketch_id,
                                  "screenshots_dir": shot_dir}
    total_nodes = total_edges = 0
    failures = 0
    note = " ".join(args.context.split())[:2000]

    for path in inputs:
        _log(f"reading {path} ({_human_bytes(_dir_bytes(path))})")
        if os.path.isdir(path):
            result = parse_directory(path, sketch_id=sketch_id or None,
                                     screenshots_dir=shot_dir)
        else:
            with open(path, "rb") as fh:
                result = parse_bytes(fh.read(), sketch_id=sketch_id or None,
                                     screenshots_dir=shot_dir)
        nodes, edges = result.to_flowsint_batch()
        if note:
            for node in nodes:
                data = node.get("data")
                if isinstance(data, dict):
                    data.setdefault("ingest_context", note)
        info = result.summary()
        _log(f"  parsed  : {len(nodes)} nodes, {len(edges)} edges "
             f"({info.get('hosts', 0)} web endpoints, "
             f"{info.get('with_screenshot', 0)} screenshots, "
             f"{info.get('high_value', 0)} high-value)")
        for err in result.errors:
            _log(f"  ! {err}")
        total_nodes += len(nodes)
        total_edges += len(edges)
        entry = {"path": path, "nodes": len(nodes), "edges": len(edges),
                 "report": info, "errors": result.errors}
        if not args.dry_run and nodes:
            ingestion = fc.batch_import(nodes, edges, sketch_id=sketch_id)
            created = ingestion.get("nodes_created", 0)
            entry["ingestion"] = ingestion
            _log(f"  imported: {created} nodes ({len(edges)} edges submitted)")
            if created == 0:
                failures += 1
                _log("  ! import produced 0 nodes — graph NOT updated for this input")
            for err in ingestion.get("errors", [])[:10]:
                _log(f"  ! {err}")
        summary["inputs"].append(entry)

    summary["parsed_nodes"] = total_nodes
    summary["parsed_edges"] = total_edges
    if args.dry_run:
        _log(f"DRY RUN — nothing written. {total_nodes} nodes / {total_edges} edges "
             f"would be imported into {sketch_id or '(no sketch resolved)'}")
    else:
        after = _count_by_label(fc, sketch_id)
        delta = {lbl: after.get(lbl, 0) - before.get(lbl, 0)
                 for lbl in set(after) | set(before)}
        summary["graph_delta"] = {k: v for k, v in delta.items() if v}
        summary["edges_in_sketch"] = _count_edges(fc, sketch_id)
        _log(f"sketch {sketch_id} now holds "
             f"{sum(after.values())} nodes / {summary['edges_in_sketch']} edges")
        _log(f"  delta: {json.dumps(summary['graph_delta'])}")
    if args.json:
        print(json.dumps(summary, indent=2, default=str))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
