#!/usr/bin/env python3
"""WF10 keeps a Live Analysis run on one organization's domains.

The helpers live inside the workflow code node. This extracts them and checks
the attribution rules the Tech Intel switcher already uses:

  * an empty focus is the whole campaign
  * a longer domain wins over its parent
  * a computer with no configured internet domain stays on the primary
  * an external asset with no domain is dropped from every scoped run

    python3 scripts/smoke_wf10_scope.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / "n8n-workflows" / "10-security-llm-analysis.json"

failures = 0
checks = 0


def ok(cond, label, extra=""):
    global checks, failures
    checks += 1
    if cond:
        print(f"  ok    {label}")
        return True
    failures += 1
    print(f"  FAIL  {label}" + (f"\n        got: {extra}" if extra != "" else ""))
    return False


def load_helpers():
    data = json.loads(WF.read_text())
    code = next(n["parameters"]["pythonCode"] for n in data["nodes"]
                if n.get("name") == "Fetch Graph + Run Analysis LLM")
    start = code.index("    def _scope_list(")
    end = code.index("    # ── operator tags", start)
    block = "\n".join(
        (line[4:] if line.startswith("    ") else line)
        for line in code[start:end].strip("\n").splitlines()
    )
    ns = {"re": re, "body": {}}
    exec(block, ns)
    return ns


def arm(ns, focus, campaign, primary):
    ns["_focus_domains"] = list(focus)
    ns["_campaign_domains"] = list(campaign)
    ns["_focus_primary"] = bool(primary)
    ns["_scope_on"] = bool(focus)


def main():
    ns = load_helpers()
    keep = ns["_scope_keep"]
    campaign = ["primary.com", "mail.primary.com", "second.com"]

    print("\n── scope off is the whole campaign")
    arm(ns, [], campaign, False)
    ok(keep(["user@second.com"]) is True, "an empty focus keeps every host")
    ok(keep(["https://bucket"], unattributed_ok=False) is True,
       "and keeps an asset that names no domain")

    print("\n── a domain belongs to the organization that owns it")
    arm(ns, ["second.com"], campaign, False)
    ok(keep(["bob@second.com"]) is True, "an email on the focused domain is kept")
    ok(keep(["ada@primary.com"]) is False, "an email on another organization is dropped")
    ok(keep(["https://www.second.com/login"]) is True, "a URL on the focused domain is kept")
    ok(keep(["203.0.113.10"]) is False, "an IP is not a domain and is not attributed")

    print("\n── a parent domain is not the subsidiary estate")
    arm(ns, ["primary.com"], campaign, True)
    ok(keep(["web.mail.primary.com"]) is False,
       "mail.primary.com owns a host that also sits under primary.com")
    ok(keep(["web.primary.com"]) is True, "a host directly under primary.com stays")
    arm(ns, ["mail.primary.com"], campaign, False)
    ok(keep(["web.mail.primary.com"]) is True, "the longer domain keeps its own host")
    ok(keep(["web.primary.com"]) is False, "and does not keep the parent's other hosts")

    print("\n── unattributed computers stay on the primary only")
    arm(ns, ["primary.com"], campaign, True)
    ok(keep(["PC1"]) is True, "a dotless computer name stays on the primary")
    ok(keep(["PC1.CORP.LOCAL"]) is True,
       "an AD domain that is not a configured target stays on the primary")
    arm(ns, ["second.com"], campaign, False)
    ok(keep(["PC1"]) is False, "the same computer is not given to another organization")
    ok(keep(["PC1.CORP.LOCAL"]) is False, "nor is the unconfigured AD domain")

    print("\n── external assets with no domain are dropped from every scoped run")
    arm(ns, ["primary.com"], campaign, True)
    ok(keep(["bucket-name"], unattributed_ok=False) is False,
       "the primary does not keep an asset that names no domain")
    ok(keep(["files.second.com"], unattributed_ok=False) is False,
       "an asset on another domain is dropped")
    ok(keep(["cdn.primary.com"], unattributed_ok=False) is True,
       "an asset on the focused domain is kept")

    print(f"\n{'FAILED' if failures else 'PASSED'}: {checks - failures}/{checks} checks")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
