#!/usr/bin/env python3
"""Offline smoke test for workflow 35 (China OSINT Recon).

Runs the Python code embedded in n8n-workflows/35-china-recon.json. No n8n,
no ZoomEye, no FOFA, and no Neo4j. requests and flowsint_client are fakes.
spotter_proxy is the real module, so the kill-switch early return is the
same one the runner uses.

    python3 scripts/smoke_workflow35.py
"""

from __future__ import annotations

import ast
import json
import os
import sys
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = REPO_ROOT / "n8n-workflows" / "35-china-recon.json"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

ZOOMEYE_KEY = "zoomeye-test-key-0123456789"
FOFA_KEY = "fofa-test-key-0123456789abcdef"
CNBIZ_KEY = "cnbiz-test-key-0123456789"
COOKIE = "zhipin-session-cookie-0123456789"

ZE_MATCHES = [
    {
        "ip": "1.2.3.4",
        "portinfo": {"port": 443, "service": "https", "title": "login"},
        "rdns": "www.example.cn",
        "domain": "example.cn",
        "org": "Example Tech",
        "icp": {"number": "ICP-JING-12345678", "name": "Example Tech Ltd"},
    },
    {
        "ip": "1.2.3.5",
        "portinfo": {"port": 80},
        "rdns": "api.example.cn",
        "icp": {"number": "ICP-JING-12345678"},
    },
]
FOFA_ROWS = [
    ["www.example.cn", "1.2.3.4", "443", "https", "login", "example.cn", "CN",
     "ICP-JING-12345678", "Example Tech"],
    ["other.cn", "9.9.9.9", "80", "http", "", "other.cn", "CN",
     "ICP-HU-99999999", "Other Co"],
]


def load_workflow():
    return json.loads(WORKFLOW_PATH.read_text())


def load_code() -> str:
    for node in load_workflow().get("nodes", []):
        if node.get("name") == "Run China OSINT":
            return node["parameters"]["pythonCode"]
    raise SystemExit("Run China OSINT node is missing")


def helpers(code: str) -> dict:
    """Function defs plus the module constants they close over. The trailing
    `return run(_items)` is the n8n entrypoint and is not executed here."""
    tree = ast.parse(code)
    mod = ast.Module(
        body=[
            node for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.Assign, ast.AnnAssign))
        ],
        type_ignores=[],
    )
    ast.fix_missing_locations(mod)
    ns: dict = {}
    exec(compile(mod, "<wf35-helpers>", "exec"), ns)
    return ns


class FakeResp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("http " + str(self.status_code))


class FakeHTTP:
    def __init__(self):
        self.calls = []
        self.zoomeye_error = ""
        self.registry_status = 200
        self.registry = {
            "name": "Example Tech Ltd",
            "uscc": "91110000123456789X",
            "legal_representative": "Li",
            "registered_capital": "1000万人民币",
            "status": "在营",
            "address": "Beijing",
            "province": "Beijing",
            "establish_date": "2010-01-01",
        }
        self.zhipin = {"code": 0, "zpData": {"jobList": [{
            "jobName": "Backend",
            "brandName": "Example Tech",
            "salaryDesc": "20-40K",
            "cityName": "Beijing",
            "jobExperience": "3-5",
            "jobDegree": "本科",
            "skills": ["Java"],
            "bossName": "should-not-be-stored",
        }]}}

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        if self.zoomeye_error:
            raise RuntimeError(self.zoomeye_error)
        return FakeResp(200, {"code": 60000, "data": {"matches": ZE_MATCHES}})

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        if "fofa.info" in url:
            return FakeResp(200, {"error": False, "results": FOFA_ROWS})
        if "cnbizapi.com" in url:
            return FakeResp(self.registry_status, self.registry)
        if "tianyancha.com" in url:
            return FakeResp(200, {"result": {"name": "Example Tech Ltd", "creditCode": "91110000123456789X"}})
        if "zhipin.com" in url:
            return FakeResp(200, self.zhipin)
        raise AssertionError("unexpected GET " + url)


class FakeFC:
    def __init__(self):
        self.added = []
        self.edited = []
        self.edges = []
        self._next = 0

    def add_node(self, label, node_type, properties, sketch_id=None, **kwargs):
        self._next += 1
        nid = "n" + str(self._next)
        self.added.append({
            "id": nid, "label": label, "node_type": node_type,
            "properties": properties, "sketch_id": sketch_id,
        })
        return {"id": nid}

    def edit_node(self, node_id, updates, sketch_id=None, **kwargs):
        self.edited.append({"id": node_id, "updates": updates, "sketch_id": sketch_id})
        return {"id": node_id}

    def create_edge(self, src, dst, kind, sketch_id=None, **kwargs):
        self.edges.append((src, dst, kind, sketch_id))
        return {"ok": True}


def install_fakes(http: FakeHTTP, fc: FakeFC, disabled):
    saved = {name: sys.modules.get(name) for name in ("requests", "flowsint_client", "spotter_settings")}
    req = types.ModuleType("requests")
    req.get = http.get
    req.post = http.post
    sys.modules["requests"] = req
    graph = types.ModuleType("flowsint_client")
    graph.add_node = fc.add_node
    graph.edit_node = fc.edit_node
    graph.create_edge = fc.create_edge
    sys.modules["flowsint_client"] = graph
    settings = types.ModuleType("spotter_settings")

    def module_enabled(name, _stored=None):
        return name not in disabled

    def module_skip_reason(name, _stored=None):
        if module_enabled(name):
            return ""
        return name + " disabled in Configuration - third-party connection skipped"

    def proxy_bypass(name, _stored=None):
        return False

    settings.module_enabled = module_enabled
    settings.module_skip_reason = module_skip_reason
    settings.proxy_bypass = proxy_bypass
    sys.modules["spotter_settings"] = settings
    return saved


def restore(saved):
    for name, module in saved.items():
        if module is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = module


def run_node(code, body, env=None, http=None, disabled=()):
    http = http or FakeHTTP()
    fc = FakeFC()
    saved_env = {}
    for key, value in (env or {}).items():
        saved_env[key] = os.environ.get(key)
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    # Keys the node reads must not leak in from the developer environment.
    for key in ("ZOOMEYE_API_KEY", "FOFA_API_KEY", "CNBIZAPI_KEY", "TIANYANCHA_API_KEY", "ZHIPIN_COOKIE"):
        if env is None or key not in env:
            saved_env.setdefault(key, os.environ.get(key))
            os.environ.pop(key, None)
    saved = install_fakes(http, fc, set(disabled))
    try:
        wrapper = "def __node(_items):\n" + "".join(
            "    " + line + "\n" for line in code.splitlines()
        )
        ns = {}
        exec(compile(wrapper, "<wf35>", "exec"), ns)
        out = ns["__node"]([{"json": {"body": body}}])
    finally:
        restore(saved)
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    return out[0]["json"], http, fc


def check(name, condition, detail=""):
    print(("  [PASS] " if condition else "  [FAIL] ") + name + ((" - " + detail) if detail and not condition else ""))
    return bool(condition)


def main():
    code = load_code()
    wf = load_workflow()
    fn = helpers(code)
    passed = 0
    total = 0

    def expect(name, condition, detail=""):
        nonlocal passed, total
        total += 1
        passed += check(name, condition, detail)

    print("=== workflow shape ===")
    expect("id spotter-workflow-35", wf.get("id") == "spotter-workflow-35", str(wf.get("id")))
    expect("ships active", wf.get("active") is True)
    webhook = next(n for n in wf["nodes"] if n["type"] == "n8n-nodes-base.webhook")
    expect("POST /webhook/china-recon", webhook["parameters"].get("path") == "china-recon"
           and webhook["parameters"].get("httpMethod") == "POST")
    expect("uses _items", "_items" in code and "_input" not in code)
    expect("installs the proxy guard", "install_guard_from_body(requests, body)" in code)
    expect("honours the kill switch", "kill_switch_from_body(body)" in code)
    expect("does not invent node types",
           "ChineseAsset" not in code and "ICPRecord" not in code and "CompanyCN" not in code)
    failures = []
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import check_workflow_regressions as regs
    regs.check_ast_parse("35", {"Run China OSINT": code}, failures)
    regs.check_sandbox_builtins("35", {"Run China OSINT": code}, failures)
    regs.check_builtin_type_casing("35", {"Run China OSINT": code}, failures)
    regs.check_required_builtin_props("35", {"Run China OSINT": code}, failures)
    expect("sandbox and type checks", not failures, "; ".join(failures))

    print("=== pure helpers ===")
    queries = fn["build_queries"]('example.cn" || port="6379', '示例"科技')
    texts = [pair[1] for pair in queries]
    expect("injected domain is dropped", not any("6379" in q or "||" in q for q in texts), str(texts))
    expect("company quote is stripped", any(q == 'org="示例科技"' for q in texts), str(texts))
    plain = fn["build_queries"]("example.cn", "Example Tech")
    labels = [pair[0] for pair in plain]
    expect("domain and company queries", labels == ["domain", "domain_cn", "org", "icp_name", "icp"], str(labels))
    expect("blank domain builds nothing", fn["build_queries"]("not a domain", "") == [])
    assets, icp = fn["extract_icp_from_zoomeye"](ZE_MATCHES + [ZE_MATCHES[0]])
    expect("zoomeye keeps duplicate matches for later dedupe", len(assets) == 3)
    expect("zoomeye ICP deduped inside one payload", len(icp) == 1 and icp[0]["icp_number"] == "ICP-JING-12345678")
    _, fofa_icp = fn["extract_icp_from_fofa"](FOFA_ROWS, "host,ip,port,protocol,title,domain,country,icp,org")
    merged = fn["_dedupe_icp"](icp + fofa_icp)
    expect("ICP deduped across sources", len(merged) == 2)
    deduped = fn["_dedupe_assets"](assets, 50)
    expect("asset dedupe drops the repeated row", len(deduped) == 2)
    chosen, unknown = fn["_normalize_sources"]("zoomeye, nope, fofa")
    expect("source list parses", chosen == ["zoomeye", "fofa"] and unknown == ["nope"])
    expect("max results clamp", fn["_clamp_max"]("500") == 100 and fn["_clamp_max"]("nope") == 50)
    try:
        fn["_zoomeye_matches"]({"code": 401, "message": "no"})
        expect("zoomeye error code raises", False)
    except RuntimeError as exc:
        expect("zoomeye error code raises", "401" in str(exc))

    print("=== node ===")
    proxy = {"enabled": True, "type": "socks5", "socks_url": "socks5://127.0.0.1:9050"}
    body = {
        "sketch_id": "sketch-1",
        "domain": "example.cn",
        "company_name": "Example Tech",
        "sources": ["zoomeye", "fofa"],
        "max_results": 50,
        "proxy": proxy,
        "opsec": {"user_agent": "SpotterTest/1.0"},
    }
    result, http, graph = run_node(code, body, {"ZOOMEYE_API_KEY": ZOOMEYE_KEY, "FOFA_API_KEY": FOFA_KEY})
    blob = json.dumps(result)
    expect("live search status", result.get("status") == "ok", result.get("status"))
    expect("both engines ran", result.get("sources_run") == ["zoomeye", "fofa"], str(result.get("sources_run")))
    expect("four unique assets", result.get("assets_found") == 4, str(result.get("assets_found")))
    expect("two ICP records", result.get("icp_records") == 2, str(result.get("icp_extracted")))
    expect("keys stay out of the response", ZOOMEYE_KEY not in blob and FOFA_KEY not in blob)
    expect("graph is live", result.get("graph_mode") == "live" and result["graph_import"]["nodes"] == 8,
           str(result.get("graph_import")))
    expect("ten edges", result["graph_import"]["edges"] == 10, str(result["graph_import"]))
    types_written = {row["node_type"] for row in graph.added}
    expect("only existing types", types_written == {"Company", "WebAsset", "Service"}, str(types_written))
    expect("edges are HAS_WEB and EXPOSES", {edge[2] for edge in graph.edges} == {"HAS_WEB", "EXPOSES"})
    expect("edits are nodeProperties", all(
        key.startswith("nodeProperties.") for row in graph.edited for key in row["updates"]
    ))
    service = next(row for row in graph.added if row["node_type"] == "Service")
    props = service["properties"]
    expect("service carries required fields",
           all(props.get(name) not in (None, "") for name in ("host_id", "protocol", "state", "confidence", "source"))
           and isinstance(props.get("port"), int) and props.get("port") > 0)
    expect("company stores the ICP list", any(
        row["node_type"] == "Company" and "ICP-JING-12345678" in row["properties"].get("icp_numbers", "")
        for row in graph.added
    ))
    expect("calls use the campaign proxy", all(
        (call[2].get("proxies") or {}).get("https", "").startswith("socks5h://127.0.0.1:9050")
        for call in http.calls
    ), str(http.calls[0][2].get("proxies") if http.calls else "no calls"))
    expect("user agent is the campaign one", all(
        call[2]["headers"]["User-Agent"] == "SpotterTest/1.0" for call in http.calls
    ))
    urls = [call[1] for call in http.calls]
    expect("zoomeye and fofa only", urls and all("zoomeye.ai" in url or "fofa.info" in url for url in urls))

    skipped, quiet, _ = run_node(code, body)
    expect("missing keys skip without calling out",
           skipped.get("status") == "skipped" and quiet.calls == [] and "ZOOMEYE_API_KEY" in " ".join(skipped.get("warnings") or []))

    blocked, quiet, _ = run_node(
        code, {**body, "kill_switch": True, "proxy": {"enabled": False}},
        {"ZOOMEYE_API_KEY": ZOOMEYE_KEY, "FOFA_API_KEY": FOFA_KEY},
    )
    expect("kill switch blocks before any call",
           blocked.get("status") == "blocked" and blocked.get("blocked") is True and quiet.calls == [])

    missing, quiet, _ = run_node(code, {"domain": "example.cn"})
    expect("sketch_id is required", missing.get("status") == "error" and "sketch_id" in missing.get("error", "") and quiet.calls == [])

    empty, quiet, _ = run_node(code, {"sketch_id": "sketch-1"})
    expect("domain or company is required", "company_name" in empty.get("error", "") and quiet.calls == [])

    http = FakeHTTP()
    disabled, http, _ = run_node(
        code, body, {"ZOOMEYE_API_KEY": ZOOMEYE_KEY, "FOFA_API_KEY": FOFA_KEY},
        http=http, disabled=("FOFA_ENABLED",),
    )
    expect("disabled FOFA is not a missing key",
           "fofa" not in disabled.get("sources_run")
           and any("disabled in Configuration" in w for w in disabled.get("warnings") or [])
           and not any("FOFA_API_KEY" in w for w in disabled.get("warnings") or [])
           and all("fofa.info" not in call[1] for call in http.calls))

    http = FakeHTTP()
    http.zoomeye_error = "zoomeye down " + ZOOMEYE_KEY
    leaked, http, _ = run_node(
        code, body, {"ZOOMEYE_API_KEY": ZOOMEYE_KEY, "FOFA_API_KEY": FOFA_KEY}, http=http,
    )
    leaked_blob = json.dumps(leaked)
    expect("engine failure redacts the key",
           leaked.get("status") == "partial" and ZOOMEYE_KEY not in leaked_blob and "[redacted]" in leaked_blob,
           leaked_blob[:240])

    http = FakeHTTP()
    registered, http, graph = run_node(
        code,
        {"sketch_id": "sketch-1", "company_name": "Example Tech", "sources": ["company_registry"]},
        {"CNBIZAPI_KEY": CNBIZ_KEY},
        http=http,
    )
    record = registered.get("company_record") or {}
    expect("registry uses CNBiz and not the stub warning",
           record.get("source") == "cnbizapi" and record.get("legal_representative") == "Li"
           and registered.get("company_matches") == 1
           and not any("unset" in w for w in registered.get("warnings") or [])
           and CNBIZ_KEY not in json.dumps(registered)
           and any("cnbizapi.com" in call[1] for call in http.calls))
    expect("registry company is a Company node", any(row["node_type"] == "Company" for row in graph.added))

    stub, quiet, _ = run_node(
        code,
        {"sketch_id": "sketch-1", "company_name": "Example Tech", "sources": ["company_registry"]},
    )
    expect("registry without keys is a stub",
           (stub.get("company_record") or {}).get("source") == "stub"
           and stub.get("company_matches") == 0
           and any("CNBIZAPI_KEY and TIANYANCHA_API_KEY are unset" in w for w in stub.get("warnings") or [])
           and quiet.calls == [])

    http = FakeHTTP()
    jobs, http, _ = run_node(
        code,
        {"sketch_id": "sketch-1", "company_name": "Example Tech", "sources": ["boss_zhipin"]},
        {"ZHIPIN_COOKIE": COOKIE},
        http=http,
    )
    job_blob = json.dumps(jobs)
    expect("zhipin jobs omit the cookie and the recruiter",
           jobs.get("job_postings") == 1
           and jobs["job_postings_extracted"][0]["title"] == "Backend"
           and "bossName" not in job_blob and "should-not-be-stored" not in job_blob
           and COOKIE not in job_blob
           and http.calls[0][2].get("allow_redirects") is False)

    bids, quiet, _ = run_node(
        code,
        {"sketch_id": "sketch-1", "company_name": "Example Tech", "sources": ["procurement"]},
    )
    expect("procurement does not call out",
           bids.get("bid_notices") == 0 and quiet.calls == []
           and any("stub" in w for w in bids.get("warnings") or []))

    print("\n%d/%d checks passed" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
