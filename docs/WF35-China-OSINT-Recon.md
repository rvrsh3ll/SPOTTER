# WF35 - China OSINT Recon

**Workflow:** `n8n-workflows/35-china-recon.json`
**Webhook:** `POST /webhook/china-recon`
**Ships:** active. A git pull does not load it. Deploy with `scripts/deploy_workflow.sh`.

WF35 looks up one Chinese domain or company name and writes the result into that campaign's Flowsint sketch. It complements two workflows that already exist:

- WF03 sweeps Chinese social usernames (Weibo, Zhihu, CSDN, and the rest of the Maigret CN set). WF35 does not call Maigret.
- WF13 already queries FOFA as one source of a domain recon. WF35 is the operator-initiated pass that also queries ZoomEye and keeps the ICP number on the company.

The official GSXT site (gsxt.gov.cn) is a manual check. WF35 does not scrape it.

## Trigger

```bash
curl -s -X POST "https://<spotter>/webhook/china-recon" \
  -H "Content-Type: application/json" \
  -d '{
    "sketch_id": "<campaign-sketch>",
    "domain": "example.cn",
    "company_name": "示例科技有限公司",
    "uscc": "",
    "sources": ["zoomeye", "fofa", "company_registry"],
    "max_results": 50,
    "proxy": { "enabled": true, "type": "socks5", "socks_url": "socks5h://127.0.0.1:9050" },
    "opsec": { "user_agent": "Mozilla/5.0 ..." }
  }'
```

`sketch_id` is required. A missing id returns an error and writes nothing. `domain` or `company_name` is required. `sources` defaults to `zoomeye` and `fofa` when it is omitted. `max_results` is clamped to 1..100.

The same `proxy`, `opsec`, and `kill_switch` fields the other webhooks accept apply here. With the kill switch on and no proxy URL, the node returns `status: blocked` and does not call ZoomEye, FOFA, a registry, or Boss Zhipin.

## Sources

| Source | When it runs | What it writes |
|---|---|---|
| `zoomeye` | `ZOOMEYE_API_KEY` is set | Hosts and ICP numbers from `POST https://api.zoomeye.ai/v2/search` |
| `fofa` | `FOFA_ENABLED` is on and `FOFA_API_KEY` is set | Hosts and ICP numbers from `https://en.fofa.info/api/v1/search/all` |
| `icp` | ZoomEye or FOFA actually ran | Not a third HTTP call. ICP rows are taken from those results |
| `company_registry` | A company name or USCC is present | CNBizAPI if `CNBIZAPI_KEY` is set, otherwise Tianyancha if `TIANYANCHA_API_KEY` is set |
| `boss_zhipin` | A company name is present and `ZHIPIN_COOKIE` is set | Job titles in the JSON response. No person node is written |
| `procurement` | A company name is present | Stub. Returns no notices |

A missing key is a warning, and that source is not listed in `sources_run`. A module turned off in Configuration is reported as disabled, not as a missing key. FOFA is the only WF35 source with a Configuration switch today (`FOFA_ENABLED` and `FOFA_BYPASS_PROXY`). ZoomEye, CNBiz, Tianyancha, and Boss Zhipin run when the credential is set and stay on the campaign proxy.

Queries are built only from the domain and the company name: `domain=`, `country="CN" && domain=`, `org=`, and the ICP field each engine accepts. Quotes and extra operators in those two inputs are stripped. WF35 does not run a broad country-wide search.

Boss Zhipin has no public API. `ZHIPIN_COOKIE` is an operator browser session (`wt2`, `wbg`, `zp_at`, and `__zp_stoken__`). The workflow does not refresh that token. API code 37 means the token expired; export a new cookie. The cookie is not copied into the response or the graph. Redirects are not followed, so the cookie is not sent on to another host.

## Graph

Nodes use types WF13 already writes:

- `Company` for the company name. USCC goes in `external_id`. ICP numbers go in `icp_numbers` and the description. `china_recon_at` is the run time.
- `WebAsset` for the domain and each distinct hostname. Label prefix `cn:` so a recon host is not merged onto a WF13 asset with the same name.
- `Service` for each distinct IP, one node per IP, label `cn:<ip>`. Same required fields WF13 sets (`host_id`, `port`, `protocol`, `state`, `confidence`, `source`).

Edges are `HAS_WEB` (company or apex to a hostname) and `EXPOSES` (hostname to a service). `OWNS_ASSET` is not used. That label means control of a device, and a passive search result is not that.

`ChineseAsset`, `ICPRecord`, and `CompanyCN` are not written. An unregistered node type makes `GET /graph` return HTTP 500 for the whole sketch.

Company still has to be registered once per install, the same as WF13's organization card:

```bash
python3 scripts/register_company_type.py --apply
```

## Secrets

Code nodes run in the task-runner container. A key set only on the n8n service never arrives, and the workflow then reports the key as unset.

```bash
scripts/spotter_secret.py set ZOOMEYE_API_KEY
scripts/spotter_secret.py set CNBIZAPI_KEY          # optional
scripts/spotter_secret.py set TIANYANCHA_API_KEY    # optional
scripts/spotter_secret.py set ZHIPIN_COOKIE         # optional, operator session
```

`FOFA_API_KEY` is the existing Domain Recon key. ZoomEye's international key (`api.zoomeye.ai`, sent in the `API-KEY` header) is the one WF35 calls. A key issued for `api.zoomeye.org` will not work on that host. FOFA is key-only. The email parameter is not sent.

After the keys are stored, recreate the runners so the new environment is visible:

```bash
sudo ./scripts/deploy_workflow.sh n8n-workflows/35-china-recon.json
scripts/spotter_compose.sh up -d --force-recreate task-runners
```

## Response

`status` is `ok`, `partial` (one engine failed and another ran), `skipped` (nothing ran, usually a missing key), `blocked` (kill switch), or `error`. `sources_run` lists collectors that ran. `warnings` explains a skip. `errors` is a collector or graph failure with credentials redacted. `assets_sample` is the first 15 hosts. `graph_import` is the count of nodes and edges written. `graph_mode` is `live`, or `dry-run` when `flowsint_client` cannot be imported.

## Smoke

```bash
python3 scripts/smoke_workflow35.py
```

The smoke test executes the workflow's code node with fake HTTP and a fake graph client. It does not call ZoomEye or FOFA.
