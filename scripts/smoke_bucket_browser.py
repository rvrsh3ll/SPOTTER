#!/usr/bin/env python3
"""Offline tests for anonymous bucket browsing.

The transport is fake. Nothing here contacts a storage provider or a proxy.

  python3 scripts/smoke_bucket_browser.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import bucket_browser as bb  # noqa: E402

APP_PATH = REPO / "bucket-browser-api" / "app.py"
_spec = importlib.util.spec_from_file_location("bucket_browser_app", APP_PATH)
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)

fails = 0
checks = 0
AKIA = "AKIAIOSFODNN7EXAMPLE"


def ok(cond: bool, label: str, extra=None) -> None:
    global fails, checks
    checks += 1
    if cond:
        print("  ok    " + label)
    else:
        fails += 1
        print("  FAIL  " + label + ("" if extra is None else "\n        got: " + repr(extra)))


def section(title: str) -> None:
    print("\n── " + title)


class Fake:
    def __init__(self, status, body=b"", headers=None, text=None):
        if isinstance(body, str):
            body = body.encode()
        self.status_code = status
        self.headers = headers or {}
        self.content = body
        self.text = text if text is not None else body.decode("utf-8", "replace")
        self.closed = False

    def json(self):
        return json.loads(self.text)

    def iter_content(self, chunk_size=65536):
        yield self.content

    def close(self):
        self.closed = True


def raises(fn, status=None):
    try:
        fn()
    except bb.BucketError as exc:
        if status is not None and exc.status != status:
            return exc
        return exc
    return None


def test_resolve() -> None:
    section("resolve")
    s3 = bb.resolve_target({
        "provider": "aws", "service": "s3", "bucket": "example-pub",
        "endpoint": "example-pub.s3.amazonaws.com", "region": "us-east-1",
    })
    ok(s3.kind == "s3" and s3.bucket == "example-pub" and s3.provider == "aws", "S3 virtual host", s3)

    gcs = bb.resolve_target({
        "provider": "gcp", "bucket": "my_bucket",
        "url": "https://my_bucket.storage.googleapis.com/o",
    })
    ok(gcs.kind == "gcs" and gcs.bucket == "my_bucket", "GCS", gcs)

    azure = bb.resolve_target({
        "provider": "azure", "bucket": "acctname/$web",
        "endpoint": "acctname.blob.core.windows.net/$web",
    })
    ok(azure.kind == "azure" and azure.account == "acctname" and azure.container == "$web",
       "Azure $web container", azure)

    spaces = bb.resolve_target({
        "provider": "dos", "endpoint": "assets.nyc3.digitaloceanspaces.com",
    })
    ok(spaces.provider == "spaces" and spaces.host == "assets.nyc3.digitaloceanspaces.com"
       and spaces.region == "nyc3", "DigitalOcean Spaces", spaces)

    oss = bb.resolve_target({
        "provider": "ali", "endpoint": "logs.oss-cn-hangzhou.aliyuncs.com",
    })
    ok(oss.provider == "oss" and oss.host == "logs.oss-cn-hangzhou.aliyuncs.com", "Alibaba OSS", oss)

    bare = bb.resolve_target({"bucket": "example-pub"})
    ok(bare.kind == "s3" and bare.provider == "aws" and bare.bucket == "example-pub",
       "a bare bucket name defaults to anonymous S3", bare)

    poisoned = bb.resolve_target({
        "provider": "aws", "bucket": "evil.com",
        "endpoint": "http://169.254.169.254/latest/meta-data",
    })
    ok(poisoned.bucket == "evil.com" and poisoned.host == "", "a link-local endpoint is ignored", poisoned)
    calls = []

    def transport(method, url, **kwargs):
        calls.append(url)
        return Fake(200, text="<ListBucketResult></ListBucketResult>")

    bb.TRANSPORT = transport
    try:
        bb.list_prefix(poisoned, "")
    finally:
        bb.TRANSPORT = None
    ok(len(calls) == 1 and calls[0].startswith("https://s3.amazonaws.com/evil.com/"),
       "a dotted name is path-style on s3.amazonaws.com", calls)
    ok(calls and "169.254.169.254" not in calls[0], "the metadata host is not fetched", calls)

    err = raises(lambda: bb.resolve_target({"provider": "digitalocean", "bucket": "assets"}))
    ok(err is not None and "region" in str(err).lower(), "Spaces without a region host is refused", err)
    err = raises(lambda: bb.resolve_target({"provider": "oss", "bucket": "logs"}))
    ok(err is not None and "region" in str(err).lower(), "OSS without a region host is refused", err)
    err = raises(lambda: bb.resolve_target({"url": "http://169.254.169.254/latest"}))
    ok(err is not None, "an arbitrary URL is not a bucket", err)
    err = raises(lambda: bb.clean_key("../etc/passwd"))
    ok(err is not None, "a key cannot climb with ..", err)
    err = raises(lambda: bb.clean_key("https://evil.example/a"))
    ok(err is not None, "a key cannot be an absolute URL", err)
    err = raises(lambda: bb.clean_prefix("a/../../b"))
    ok(err is not None, "a folder cannot climb with ..", err)


def test_list_and_region() -> None:
    section("list and region")
    xml = """<ListBucketResult>
      <IsTruncated>false</IsTruncated>
      <Contents><Key>logs/a/deep.txt</Key><Size>3</Size></Contents>
      <Contents><Key>notes.txt</Key><Size>20</Size></Contents>
      <Contents><Key>logs/</Key><Size>0</Size></Contents>
    </ListBucketResult>"""
    calls = []

    def transport(method, url, **kwargs):
        calls.append(url)
        return Fake(200, text=xml)

    bb.TRANSPORT = transport
    try:
        listed = bb.list_prefix(bb.resolve_target({
            "provider": "aws", "endpoint": "example-pub.s3.amazonaws.com",
        }), "")
    finally:
        bb.TRANSPORT = None
    kinds = {(row["kind"], row["name"]) for row in listed["entries"]}
    ok(("dir", "logs") in kinds and ("file", "notes.txt") in kinds, "extra slashes collapse into one folder", kinds)
    ok(not any(row["name"] == "deep.txt" for row in listed["entries"]), "a nested key is not a file at this level", kinds)
    ok(listed["entries"][0]["kind"] == "dir", "folders sort before files", listed["entries"])

    calls.clear()

    def redirect(method, url, **kwargs):
        calls.append(url)
        return Fake(301, text="<Error><Code>PermanentRedirect</Code></Error>", headers={
            "Location": "https://evil.example/steal",
        })

    bb.TRANSPORT = redirect
    try:
        err = raises(lambda: bb.list_prefix(bb.resolve_target({
            "provider": "aws", "bucket": "example-pub",
        }), ""))
    finally:
        bb.TRANSPORT = None
    ok(err is not None and len(calls) == 1, "a redirect with no region is not followed", calls)
    ok(not any("evil.example" in url for url in calls), "the Location host is not requested", calls)

    calls.clear()

    def region(method, url, **kwargs):
        calls.append(url)
        if "eu-west-1" in url:
            return Fake(200, text="<ListBucketResult></ListBucketResult>")
        return Fake(301, text="<Error><Region>eu-west-1</Region></Error>", headers={
            "Location": "https://evil.example/steal",
            "x-amz-bucket-region": "eu-west-1",
        })

    bb.TRANSPORT = region
    try:
        listed = bb.list_prefix(bb.resolve_target({"provider": "aws", "bucket": "example-pub"}), "")
    finally:
        bb.TRANSPORT = None
    ok(listed["ok"] and len(calls) == 2, "a named region is retried once", calls)
    ok("eu-west-1" in calls[1] and "evil.example" not in calls[1],
       "the retry is our own S3 URL", calls)

    def gcs(method, url, **kwargs):
        return Fake(200, text=json.dumps({
            "prefixes": ["dir/"],
            "items": [
                {"name": "dir/nested/a.txt", "size": "1"},
                {"name": "readme.md", "size": "4"},
            ],
        }))

    bb.TRANSPORT = gcs
    try:
        listed = bb.list_prefix(bb.resolve_target({
            "provider": "gcs", "bucket": "my_bucket",
        }), "")
    finally:
        bb.TRANSPORT = None
    names = [row["name"] for row in listed["entries"]]
    ok(names == ["dir", "readme.md"], "GCS prefixes and nested keys collapse", names)


def test_preview_download_proxy() -> None:
    section("preview, download, proxy")
    seen = {}

    def transport(method, url, **kwargs):
        seen["proxies"] = kwargs.get("proxies")
        seen["headers"] = kwargs.get("headers")
        if kwargs.get("headers") and "Range" in (kwargs["headers"] or {}):
            return Fake(
                206,
                body=("token " + AKIA + "\n").encode(),
                headers={"Content-Type": "text/plain", "Content-Length": "40"},
            )
        raise RuntimeError("connect failed via socks5h://user:s3cret@10.1.1.1:1080")

    bb.TRANSPORT = transport
    try:
        preview = bb.preview_object(
            bb.resolve_target({"provider": "aws", "bucket": "example-pub"}),
            "notes.txt",
            proxies={"http": "socks5h://user:s3cret@10.1.1.1:1080", "https": "socks5h://user:s3cret@10.1.1.1:1080"},
        )
    finally:
        bb.TRANSPORT = None
    ok(AKIA not in preview["text"], "the full access-key id is scrubbed", preview["text"])
    ok("AKIA***" in preview["text"], "the mask keeps the AKIA prefix", preview["text"])
    ok(seen["proxies"] and "s3cret" in str(seen["proxies"]), "the proxy password is sent on the request", seen)

    def boom(method, url, **kwargs):
        raise RuntimeError("connect failed via socks5h://user:s3cret@10.1.1.1:1080")

    bb.TRANSPORT = boom
    try:
        err = raises(lambda: bb.list_prefix(
            bb.resolve_target({"provider": "aws", "bucket": "example-pub"}), "",
            proxies={"https": "socks5h://user:s3cret@10.1.1.1:1080"},
        ), 502)
    finally:
        bb.TRANSPORT = None
    ok(err is not None and "s3cret" not in str(err) and "socks5h://" not in str(err),
       "a proxy password does not survive into the error", err)

    calls = []

    def unexpected(method, url, **kwargs):
        calls.append(url)
        return Fake(200, text="")

    bb.TRANSPORT = unexpected
    try:
        err = raises(lambda: bb.campaign_proxies({"kill_switch": True}), 403)
    finally:
        bb.TRANSPORT = None
    ok(err is not None and not calls, "kill switch with no proxy does not call the transport", err)

    ct, disp = bb.presentation("text/html", "index.html", False)
    ok(ct == "application/octet-stream" and disp.startswith("attachment"),
       "HTML is an attachment of opaque bytes", (ct, disp))
    ct, disp = bb.presentation("image/png", "pic.png", False)
    ok(ct == "image/png" and disp.startswith("inline"), "a matching PNG is inline", (ct, disp))
    ct, disp = bb.presentation("text/html", "pic.png", False)
    ok(ct == "application/octet-stream", "a PNG name with an HTML type is not inline", ct)
    ct, disp = bb.presentation("image/svg+xml", "pic.svg", False)
    ok(ct == "application/octet-stream" and disp.startswith("attachment"), "SVG is not inline", (ct, disp))

    old = bb.DOWNLOAD_MAX
    bb.DOWNLOAD_MAX = 100
    try:
        def big(method, url, **kwargs):
            return Fake(200, body=b"x" * 50, headers={"Content-Length": "101", "Content-Type": "text/plain"})

        bb.TRANSPORT = big
        err = raises(lambda: bb.download_object(
            bb.resolve_target({"provider": "aws", "bucket": "example-pub"}), "big.bin",
        ), 413)
        ok(err is not None, "a declared size over the cap is refused before a body", err)
    finally:
        bb.TRANSPORT = None
        bb.DOWNLOAD_MAX = old


def _post(base, path, body, user="op"):
    data = json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if user is not None:
        headers["X-Spotter-User"] = user
    req = urllib.request.Request(base + path, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


def _get(base, path, user="op"):
    headers = {}
    if user is not None:
        headers["X-Spotter-User"] = user
    req = urllib.request.Request(base + path, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, dict(exc.headers), raw


def test_http() -> None:
    section("http")
    app.SESSIONS.clear()
    app.GRANTS.clear()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%s" % port
    calls = []

    def transport(method, url, **kwargs):
        calls.append({"url": url, "proxies": kwargs.get("proxies"), "headers": kwargs.get("headers") or {}})
        headers = kwargs.get("headers") or {}
        if "evil.example" in url:
            raise AssertionError(url)
        if "fail-me" in url:
            raise RuntimeError("connect failed via socks5h://user:s3cret@10.1.1.1:1080")
        if params_list(kwargs) and "notes.txt" not in url:
            return Fake(200, text="""<ListBucketResult>
              <Contents><Key>logs/a/deep.txt</Key><Size>3</Size></Contents>
              <Contents><Key>notes.txt</Key><Size>28</Size></Contents>
            </ListBucketResult>""")
        if "index.html" in url:
            body = b"<html><script>alert(1)</script></html>"
            return Fake(200, body=body, headers={"Content-Type": "text/html", "Content-Length": str(len(body))})
        if "pic.png" in url:
            body = b"\x89PNG\r\n"
            return Fake(200, body=body, headers={"Content-Type": "image/png", "Content-Length": str(len(body))})
        if "Range" in headers:
            body = ("key " + AKIA).encode()
            return Fake(206, body=body, headers={"Content-Type": "text/plain", "Content-Length": str(len(body))})
        return Fake(200, body=b"plain", headers={"Content-Type": "text/plain", "Content-Length": "5"})

    def params_list(kwargs):
        params = kwargs.get("params") or {}
        return bool(params.get("list-type"))

    record = {
        "provider": "aws", "service": "s3", "bucket": "example-pub",
        "endpoint": "example-pub.s3.amazonaws.com",
    }
    proxy = {
        "enabled": True, "type": "socks5",
        "socks_url": "socks5://user:s3cret@10.1.1.1:1080",
    }
    bb.TRANSPORT = transport
    try:
        status, headers, raw = _get(base, "/health", user=None)
        ok(status == 200 and b'"ok":true' in raw.replace(b" ", b""), "health needs no user", raw)

        status, body = _post(base, "/session", {"bucket": record}, user=None)
        ok(status == 401, "session without a user is 401", (status, body))

        status, body = _post(base, "/session", {"bucket": record, "kill_switch": True})
        ok(status == 403 and not calls, "kill switch with no proxy is 403 and does not fetch", (status, body, calls))

        status, body = _post(base, "/session", {"bucket": record, "proxy": proxy})
        ok(status == 200 and body.get("via") == "proxy" and body.get("token"), "session reports the proxy", body)
        token = body.get("token") or ""

        status, listed = _post(base, "/list", {"token": token, "prefix": "", "proxy": proxy})
        ok(status == 200, "list through the handler", listed)
        names = {(row["kind"], row["name"]) for row in listed.get("entries") or []}
        ok(("dir", "logs") in names and ("file", "notes.txt") in names, "handler listing collapses folders", names)
        ok(calls and calls[-1]["proxies"] and "s3cret" in str(calls[-1]["proxies"]),
           "the handler forwards the proxy password to the transport", calls[-1]["proxies"] if calls else None)

        status, preview = _post(base, "/preview", {"token": token, "key": "notes.txt", "proxy": proxy})
        ok(status == 200 and AKIA not in preview.get("text", "") and "AKIA***" in preview.get("text", ""),
           "handler preview scrubs the access key", preview)

        status, bad = _post(base, "/grant", {"token": token, "key": "../secret.txt", "proxy": proxy})
        ok(status == 400, "a traversal key is refused", bad)

        status, grant = _post(base, "/grant", {"token": token, "key": "index.html", "proxy": proxy})
        ok(status == 200 and str(grant.get("url") or "").startswith("/bucket-files/"), "grant URL", grant)
        gid = str(grant["url"]).split("/")[2]
        status, headers, raw = _get(base, "/raw/" + gid + "/index.html")
        disp = headers.get("Content-Disposition") or headers.get("content-disposition") or ""
        ctype = (headers.get("Content-Type") or headers.get("content-type") or "").split(";")[0]
        ok(status == 200 and ctype == "application/octet-stream" and disp.lower().startswith("attachment"),
           "HTML bytes are an attachment", (status, ctype, disp))
        ok(b"<html>" in raw, "the HTML bytes are still the object", raw[:40])

        status, grant = _post(base, "/grant", {"token": token, "key": "pic.png", "proxy": proxy})
        gid = str(grant["url"]).split("/")[2]
        status, headers, raw = _get(base, "/raw/" + gid + "/pic.png")
        disp = headers.get("Content-Disposition") or ""
        ctype = (headers.get("Content-Type") or "").split(";")[0]
        ok(status == 200 and ctype == "image/png" and disp.lower().startswith("inline"),
           "PNG without dl is inline", (ctype, disp))

        status, headers, raw = _get(base, "/raw/" + gid + "/pic.png?dl=1")
        disp = headers.get("Content-Disposition") or ""
        ctype = (headers.get("Content-Type") or "").split(";")[0]
        ok(ctype == "application/octet-stream" and "attachment" in disp.lower(),
           "dl=1 forces a download", (ctype, disp))

        before = len(calls)
        status, headers, raw = _get(base, "/raw/" + gid + "/pic.png", user="other")
        ok(status == 404 and len(calls) == before, "a different user cannot use the grant", status)
        status, headers, raw = _get(base, "/raw/" + gid + "/other.txt")
        ok(status == 404 and len(calls) == before, "a different key cannot use the grant", status)

        app.SESSIONS.clear()
        status, body = _post(base, "/session", {
            "bucket": {"provider": "aws", "bucket": "fail-me"},
            "proxy": proxy,
        })
        token = body.get("token") or ""
        status, body = _post(base, "/list", {"token": token, "proxy": proxy})
        raw = json.dumps(body)
        ok(status == 502 and "s3cret" not in raw and "socks5h://" not in raw,
           "handler errors omit the proxy password", raw)
    finally:
        bb.TRANSPORT = None
        httpd.shutdown()
        app.SESSIONS.clear()
        app.GRANTS.clear()


def test_page_wires_browse() -> None:
    section("dashboard source")
    text = (REPO / "frontend" / "index.html").read_text(encoding="utf-8")
    ok("function bucketBrowseBtn(" in text, "the cards can render a Browse button")
    ok("function bucketOpenFrom(" in text, "Browse calls bucketOpenFrom")
    ok("/bucket-browse/session" in text, "the browser opens a session")
    ok("Object names only." in text, "the Tech Intel caveat still says object names only")


def main() -> int:
    bb.TRANSPORT = None
    test_resolve()
    test_list_and_region()
    test_preview_download_proxy()
    test_http()
    test_page_wires_browse()
    print("\n%d checks, %d failed" % (checks, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
