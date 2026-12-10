#!/usr/bin/env python3
"""
Smoke for workflow 37 (social-account false positive).

No running n8n. Loads the code node and runs it against a fake graph read
and a fake Flowsint edit. Checks the URL list on the Individual, the optional
SocialProfile flag, and the normalization shared with the dashboard.
"""
from __future__ import annotations

import json
import textwrap
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WF = REPO / "n8n-workflows" / "37-social-fp.json"

fails = 0

def check(cond, label, extra=""):
    global fails
    if cond:
        print("  ok  ", label)
        return
    fails += 1
    print("  FAIL", label, extra)

def load_code() -> str:
    wf = json.loads(WF.read_text())
    for n in wf["nodes"]:
        if n["name"] == "Update Social FP":
            return n["parameters"]["pythonCode"]
    raise SystemExit("code node missing")

class State:
    def __init__(self):
        self.props = {"social_false_positives": "[]"}
        self.puts = []
        self.missing = False

def run(code: str, body: dict, state: State) -> dict:
    fc = types.ModuleType("flowsint_client")
    def get_node_by_id(node_id, sketch_id=None):
        if state.missing or node_id != "ind-1":
            return None
        return {"id": node_id, "nodeProperties": dict(state.props)}
    fc.get_node_by_id = get_node_by_id

    req = types.ModuleType("requests")
    class Resp:
        def raise_for_status(self):
            return None
    def put(url, headers=None, json=None, timeout=0):
        state.puts.append({"url": url, "json": json})
        updates = (json or {}).get("updates") or {}
        if "nodeProperties.social_false_positives" in updates:
            state.props["social_false_positives"] = updates["nodeProperties.social_false_positives"]
        if "nodeProperties.false_positive" in updates:
            state.props["profile_false_positive"] = updates["nodeProperties.false_positive"]
        return Resp()
    req.put = put

    import sys
    saved = {k: sys.modules.get(k) for k in ("flowsint_client", "requests")}
    sys.modules["flowsint_client"] = fc
    sys.modules["requests"] = req
    try:
        wrapped = "def _wf(_items):\n" + textwrap.indent(code, "    ")
        ns = {}
        exec(compile(wrapped, "<wf37>", "exec"), ns, ns)
        out = ns["_wf"]([{"json": {"body": body}}])
        return out[0]["json"]
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

def main():
    code = load_code()
    state = State()

    marked = run(code, {
        "individual_id": "ind-1",
        "profile_id": "sp-9",
        "url": "https://GitHub.com/JaneDoe/",
        "action": "false_positive",
        "sketch_id": "sk-1",
    }, state)
    check(marked.get("ok") is True, "mark succeeds", str(marked))
    check(marked.get("url") == "https://github.com/janedoe", "url is normalized", marked.get("url"))
    stored = json.loads(state.props["social_false_positives"])
    check(stored == ["https://github.com/janedoe"], "individual list stores the normalized url", stored)
    check(state.props.get("profile_false_positive") is True, "profile node flagged", str(state.props))
    check(any("/sk-1/nodes/edit" in p["url"] for p in state.puts), "edit uses the request sketch")

    again = run(code, {
        "individual_id": "ind-1",
        "url": "https://github.com/janedoe",
        "action": "false_positive",
    }, state)
    check(again.get("false_positives") == ["https://github.com/janedoe"], "second mark does not duplicate",
          str(again.get("false_positives")))

    cleared = run(code, {
        "individual_id": "ind-1",
        "profile_id": "sp-9",
        "url": "https://github.com/JaneDoe#top",
        "action": "clear",
    }, state)
    check(cleared.get("ok") is True and cleared.get("false_positives") == [], "clear removes the url",
          str(cleared.get("false_positives")))
    check(state.props.get("profile_false_positive") is False, "profile flag cleared")

    missing = run(code, {"url": "https://github.com/a", "action": "false_positive"}, state)
    check(missing.get("ok") is False and "individual_id" in missing.get("error", ""),
          "missing individual is an error", str(missing))

    state.missing = True
    gone = run(code, {"individual_id": "ind-1", "url": "https://github.com/a", "action": "clear"}, state)
    check(gone.get("ok") is False and "not found" in gone.get("error", ""),
          "unknown individual is an error", str(gone))

    print("FAILED" if fails else "OK", f"{fails} failure(s)")
    raise SystemExit(1 if fails else 0)

if __name__ == "__main__":
    main()
