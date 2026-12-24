#!/usr/bin/env python3
"""WF10 must not redact the local part of an email address.

A false-positive or out-of-scope label used to match with a word boundary.
'@' and '.' are not word characters, so the Identity avenue title
localpart@unmanned.ru became [redacted]@unmanned.ru. A label that is itself
the whole address is still removed.

    python3 scripts/smoke_wf10_redact.py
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


def load_redact():
    data = json.loads(WF.read_text())
    code = next(n["parameters"]["pythonCode"] for n in data["nodes"]
                if n.get("name") == "Fetch Graph + Run Analysis LLM")
    start = code.index("    def _redact_excluded(")
    end = code.index("    # _REDACT_EXCLUDED_END_", start)
    block = "\n".join(
        (line[4:] if line.startswith("    ") else line)
        for line in code[start:end].strip("\n").splitlines()
    )
    ns = {"re": re}
    exec(block, ns)
    return ns["_redact_excluded"]


def main():
    redact = load_redact()
    addr = "analyst@unmanned.ru"
    dotted = "analyst.petrov@unmanned.ru"

    print("\n── an email address stays whole")
    ok(redact(addr, ["analyst"]) == addr,
       "a username does not eat the local part", redact(addr, ["analyst"]))
    ok(redact(dotted, ["analyst.petrov"]) == dotted,
       "a dotted local part stays in front of @unmanned.ru", redact(dotted, ["analyst.petrov"]))
    ok(redact(dotted, ["analyst"]) == dotted,
       "a shorter name does not split a dotted address", redact(dotted, ["analyst"]))
    ok(redact("The account analyst owns the host.", ["analyst"]) == "The account [redacted] owns the host.",
       "a bare excluded name is still removed",
       redact("The account analyst owns the host.", ["analyst"]))
    ok(redact(addr, [addr]) == "[redacted]",
       "an excluded address is removed whole", redact(addr, [addr]))
    ok(redact("bucket example-logs is public", ["example-logs", "example"]) == "bucket [redacted] is public",
       "the longer asset name still wins",
       redact("bucket example-logs is public", ["example-logs", "example"]))
    ok(redact("", ["analyst"]) == "", "empty text is left alone")
    ok(redact(addr, []) == addr, "no names leaves the address alone")

    print(f"\n{'FAILED' if failures else 'PASSED'}: {checks - failures}/{checks} checks")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
