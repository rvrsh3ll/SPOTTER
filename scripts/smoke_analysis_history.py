#!/usr/bin/env python3
"""Smoke tests for scripts/analysis_history.py (WF10/WF12 run persistence)."""

from __future__ import annotations

import json
import os
import tempfile


def _ok(name: str) -> None:
    print(f"  ok    {name}")


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["SPOTTER_CACHE_DIR"] = tmp
        import analysis_history as ah

        run_id = ah.record_run(
            "sketch-abc", "wf10",
            {"campaign_id": "camp-1", "target_name": "example corp"},
            {"summary": "test summary", "scenarios": []},
        )
        assert run_id
        _ok("record_run returns a run_id")

        rec = ah.get_run("sketch-abc", "wf10", run_id)
        assert rec is not None
        assert rec["sketch_id"] == "sketch-abc"
        assert rec["model_output"]["summary"] == "test summary"
        assert rec["corrections"] == []
        _ok("get_run round-trips the persisted record")

        assert ah.get_run("sketch-abc", "wf10", "does-not-exist") is None
        _ok("get_run returns None for an unknown run_id")

        try:
            ah.record_run("sketch-abc", "wf99", {}, {})
            assert False, "expected ValueError for an unknown workflow"
        except ValueError:
            pass
        _ok("record_run rejects an unknown workflow name")

        ok = ah.record_correction("sketch-abc", "wf10", run_id, "scenarios[0].severity", "high", corrected_by="operator1")
        assert ok is True
        rec = ah.get_run("sketch-abc", "wf10", run_id)
        assert len(rec["corrections"]) == 1
        assert rec["corrections"][0]["corrected_value"] == "high"
        assert rec["corrections"][0]["corrected_by"] == "operator1"
        _ok("record_correction appends a correction to the persisted run")

        assert ah.record_correction("sketch-abc", "wf10", "does-not-exist", "x", "y") is False
        _ok("record_correction returns False for an unknown run_id instead of raising")

        # Path-traversal-shaped ids must not escape the sketch/workflow directory.
        evil_run_id = ah.record_run("../../etc", "wf10", {}, {})
        evil_path = ah._run_path("../../etc", "wf10", evil_run_id)
        assert os.path.abspath(evil_path).startswith(os.path.abspath(tmp))
        _ok("sketch_id/run_id path segments are sanitized against traversal")

        runs = ah.list_runs("sketch-abc")
        assert any(r["run_id"] == run_id and r["correction_count"] == 1 for r in runs)
        _ok("list_runs surfaces the run with its correction count")

        assert ah.save_ui_result("OPERATION-THUNDER-RUN", "domain-recon", "example.test", {
            "domain": "example.test", "registrar": "First", "subdomains": ["a.example.test"],
        }, merge=True)
        assert ah.save_ui_result("OPERATION-THUNDER-RUN", "domain-recon", "example.test", {
            "domain": "example.test", "shodan_open_ports": [443],
        }, merge=True)
        loaded = ah.load_ui_results("OPERATION-THUNDER-RUN", "domain-recon")
        assert len(loaded) == 1
        body = loaded[0]["payload"]
        assert body["registrar"] == "First" and body["subdomains"] == ["a.example.test"]
        assert body["shodan_open_ports"] == [443]
        assert loaded[0]["key"] == "example.test"
        _ok("domain recon save merges a partial re-run instead of wiping the card")

        assert ah.save_ui_result("OPERATION-THUNDER-RUN", "domain-recon", "example.test", {
            "domain": "example.test", "flare_domain_revealed": True,
        }) is False
        again = ah.load_ui_results("OPERATION-THUNDER-RUN")
        assert again[0]["payload"].get("flare_domain_revealed") is not True
        _ok("a credential reveal is not written to the result store")

        assert ah.save_ui_result("../../etc", "analysis", "run-1", {"summary": "kept"})
        escaped = ah._ui_path("../../etc", "analysis", "run-1")
        assert os.path.abspath(escaped).startswith(os.path.abspath(tmp))
        _ok("campaign id path segments cannot escape the cache directory")

        try:
            ah.save_ui_result("OPERATION-THUNDER-RUN", "nope", "x", {})
            assert False, "expected ValueError"
        except ValueError:
            pass
        _ok("save_ui_result rejects an unknown result kind")

        assert "site-clone" in ah.UI_RESULT_KINDS
        assert ah.save_ui_result("OPERATION-THUNDER-RUN", "site-clone", "sc-mem", {
            "id": "sc-mem", "url": "https://memory.test", "status": "done",
            "findings": [{"category": "email", "value": "a@memory.test"}],
        })
        mem = ah.load_ui_results("OPERATION-THUNDER-RUN", "site-clone")
        assert any(r["key"] == "sc-mem" and r["payload"]["url"] == "https://memory.test" for r in mem)
        _ok("site clone cards round-trip through the result store")

        clones = os.path.join(tmp, "clones")
        job_dir = os.path.join(clones, "OPERATION-THUNDER-RUN", "sc-disk")
        os.makedirs(job_dir)
        with open(os.path.join(job_dir, "status.json"), "w", encoding="utf-8") as f:
            json.dump({
                "job_id": "sc-disk",
                "campaign_id": "OPERATION-THUNDER-RUN",
                "url": "https://example.test",
                "status": "done",
                "started_at": "2026-11-15T00:00:00Z",
                "finished_at": "2026-11-15T00:01:00Z",
                "files": 2,
                "analysis": {
                    "finding_count": 1,
                    "summary": {"email": 1},
                    "findings": [{"category": "email", "value": "a@example.test"}],
                },
                "httrack_log_tail": "do not copy the log",
                "warnings": ["kept warning"],
            }, f)
        os.environ["SITE_CLONE_DATA"] = clones
        loaded = ah.load_ui_results("OPERATION-THUNDER-RUN", "site-clone")
        disk = next(r for r in loaded if r["key"] == "sc-disk")
        assert disk["payload"]["url"] == "https://example.test"
        assert disk["payload"]["findings"][0]["value"] == "a@example.test"
        assert "httrack_log_tail" not in disk["payload"]
        again = ah.load_ui_results("OPERATION-THUNDER-RUN", "site-clone")
        assert sum(1 for r in again if r["key"] == "sc-disk") == 1
        _ok("on-disk clone status is copied into the result store once")

        revealed = os.path.join(clones, "OPERATION-THUNDER-RUN", "sc-reveal", "status.json")
        os.makedirs(os.path.dirname(revealed))
        with open(revealed, "w", encoding="utf-8") as f:
            json.dump({
                "job_id": "sc-reveal", "url": "https://secret.test", "status": "done",
                "credentials_included": True,
                "analysis": {"findings": [{"value": "raw-secret"}]},
            }, f)
        skipped = ah.load_ui_results("OPERATION-THUNDER-RUN", "site-clone")
        assert all(r["key"] != "sc-reveal" for r in skipped)
        _ok("a clone status marked as a credential reveal is not stored")

    print("\nAll analysis_history smoke tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
