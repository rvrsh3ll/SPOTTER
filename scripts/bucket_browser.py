#!/usr/bin/env python3
"""Anonymous listing and download for a publicly readable cloud bucket.

Used by the bucket browser on the Domain Recon and Tech Intel cards. Every
request is unauthenticated. The target host is built from the bucket record
and has to be S3, GCS, Azure Blob, DigitalOcean Spaces, or Alibaba OSS.
A record cannot point this client at an arbitrary URL.

The campaign proxy is passed per call. This module does not install the
process-wide egress guard: the API serves more than one operator at a time,
and a global patch would leak one campaign's proxy onto the next request.
"""
from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional
from urllib.parse import quote, urlparse

LIST_PAGE = 500
PREVIEW_BYTES = 96 * 1024
DOWNLOAD_MAX = 200 * 1024 * 1024
LIST_TIMEOUT = (10, 30)
GET_TIMEOUT = (10, 120)

# Tests inject a callable with the same signature as ``http_request``.
TRANSPORT: Optional[Callable[..., Any]] = None

_S3_NAME = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")
_GCS_NAME = re.compile(r"^[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]$")
_AZ_ACCOUNT = re.compile(r"^[a-z0-9]{3,24}$")
_AZ_CONTAINER = re.compile(r"^(\$web|[a-z0-9][a-z0-9\-]{1,61}[a-z0-9])$")
_REGION = re.compile(r"^[a-z0-9][a-z0-9\-]{0,31}$")
_DO_HOST = re.compile(
    r"^(?P<name>[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.(?P<region>[a-z0-9][a-z0-9\-]{0,31})\.digitaloceanspaces\.com$"
)
_OSS_HOST = re.compile(
    r"^(?P<name>[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.(?P<region>oss-[a-z0-9][a-z0-9\-]{0,31})\.aliyuncs\.com$"
)

_COMMON_RE = re.compile(r"<CommonPrefixes\b[^>]*>(.*?)</CommonPrefixes>", re.S | re.I)
_CONTENTS_RE = re.compile(r"<Contents\b[^>]*>(.*?)</Contents>", re.S | re.I)
_BLOBPREFIX_RE = re.compile(r"<BlobPrefix\b[^>]*>(.*?)</BlobPrefix>", re.S | re.I)
_BLOB_RE = re.compile(r"<Blob\b[^>]*>(.*?)</Blob>", re.S | re.I)
_TAG_RE_CACHE: Dict[str, re.Pattern[str]] = {}

_TEXT_EXT = {
    ".txt", ".md", ".csv", ".json", ".xml", ".html", ".htm", ".js", ".mjs",
    ".css", ".yml", ".yaml", ".log", ".env", ".ini", ".cfg", ".conf", ".svg",
    ".sql", ".py", ".rb", ".sh", ".ts", ".tsx", ".jsx", ".pem", ".tf",
    ".tfvars", ".properties", ".toml",
}
_IMAGE_EXT = {
    ".png": "image/png",
    ".gif": "image/gif",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}
_TEXT_CT_PREFIX = ("text/",)
_TEXT_CT = {
    "application/json", "application/xml", "application/javascript",
    "application/x-javascript", "application/yaml", "application/x-yaml",
    "application/sql", "application/xhtml+xml",
}

_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) "
    "Gecko/20100101 Firefox/128.0"
)


class BucketError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = int(status)


@dataclass
class Target:
    kind: str            # s3 | gcs | azure
    provider: str
    bucket: str
    account: str = ""
    container: str = ""
    region: str = ""
    host: str = ""       # fixed virtual host (Spaces / OSS). Empty for AWS.
    label: str = ""


def _name_ok(name: str, pattern: re.Pattern[str]) -> bool:
    if not name or ".." in name or name.startswith(".") or name.endswith("."):
        return False
    return bool(pattern.match(name))


def _xml_unescape(value: str) -> str:
    return (
        value.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&apos;", "'")
        .replace("&amp;", "&")
    )


def _strip_ns(xml: str) -> str:
    return re.sub(r"(</?)[A-Za-z0-9]+:", r"\1", xml or "")


def _xml_tag(blob: str, tag: str) -> str:
    pat = _TAG_RE_CACHE.get(tag)
    if pat is None:
        pat = re.compile(r"<" + tag + r"\b[^>]*>(.*?)</" + tag + r">", re.S | re.I)
        _TAG_RE_CACHE[tag] = pat
    match = pat.search(blob or "")
    return _xml_unescape(match.group(1).strip()) if match else ""


def clean_prefix(prefix: str) -> str:
    """Folder prefix. Empty is the bucket root. A relative folder is normalised
    to end with a slash. Absolute URLs and ``..`` are rejected."""
    raw = str(prefix or "").replace("\\", "/").strip()
    if "\x00" in raw or raw.startswith("/") or "://" in raw:
        raise BucketError("That folder path is not valid.")
    if len(raw) > 1024:
        raise BucketError("That folder path is too long.")
    parts = [part for part in raw.split("/") if part != ""]
    if any(part in (".", "..") or _bad_chars(part) for part in parts):
        raise BucketError("That folder path is not valid.")
    if not parts:
        return ""
    return "/".join(parts) + "/"


def clean_key(key: str) -> str:
    raw = str(key or "").replace("\\", "/").strip()
    if (
        not raw or raw.endswith("/") or "\x00" in raw
        or raw.startswith("/") or "://" in raw or len(raw) > 1024
    ):
        raise BucketError("That object name is not valid.")
    parts = raw.split("/")
    if any(part in ("", ".", "..") or _bad_chars(part) for part in parts):
        raise BucketError("That object name is not valid.")
    return raw


def _bad_chars(part: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in part)


def clean_cursor(value: str) -> str:
    raw = str(value or "")
    if not raw:
        return ""
    if len(raw) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise BucketError("The listing cursor is not valid.")
    return raw


def _host_of(record: Dict[str, Any]) -> tuple[str, str]:
    """Return (hostname, path) from endpoint, url, or hostname. Never a target
    the caller can choose freely: the caller still has to match an allowlist."""
    for key in ("endpoint", "url", "hostname"):
        raw = str(record.get(key) or "").strip()
        if not raw:
            continue
        if "://" in raw:
            parsed = urlparse(raw)
            host = (parsed.hostname or "").lower().rstrip(".")
            path = parsed.path or ""
        else:
            chopped = raw.split("?", 1)[0].split("#", 1)[0]
            host, _, path = chopped.partition("/")
            host = host.lower().rstrip(".")
            path = "/" + path if path else ""
        if host:
            return host, path
    return "", ""


def _split_s3_host(host: str) -> Optional[tuple[str, str, str]]:
    """Return (bucket, region, style) or None. style is ``virtual`` or ``path``."""
    match = re.match(
        r"^(?P<name>.+)\.s3\.(?P<region>[a-z0-9][a-z0-9\-]{0,31})\.amazonaws\.com$",
        host,
    )
    if match and _name_ok(match.group("name"), _S3_NAME):
        return match.group("name"), match.group("region"), "virtual"
    if host.endswith(".s3.amazonaws.com"):
        name = host[: -len(".s3.amazonaws.com")]
        if _name_ok(name, _S3_NAME):
            return name, "", "virtual"
    match = re.match(r"^s3\.(?P<region>[a-z0-9][a-z0-9\-]{0,31})\.amazonaws\.com$", host)
    if match:
        return "", match.group("region"), "path"
    if host == "s3.amazonaws.com":
        return "", "", "path"
    return None


def _bare_name(record: Dict[str, Any]) -> str:
    raw = str(record.get("bucket") or record.get("asset") or "").strip().lower()
    if ":" in raw and raw.split(":", 1)[0] in {
        "s3", "aws", "gcs", "gcp", "azure", "blob", "spaces", "oss",
    }:
        raw = raw.split(":", 1)[1]
    raw = raw.strip().strip("/")
    if "/" in raw:
        return ""
    return raw


def _provider_of(record: Dict[str, Any]) -> str:
    provider = str(record.get("provider") or "").strip().lower()
    service = str(record.get("service") or "").strip().lower()
    token = provider or service
    if token in {"aws", "s3", "amazon"}:
        return "aws"
    if token in {"gcp", "gcs", "google"}:
        return "gcs"
    if token in {"azure", "blob"}:
        return "azure"
    if token in {"digitalocean", "spaces", "dos", "do"}:
        return "spaces"
    if token in {"alibaba", "aliyun", "oss", "ali"}:
        return "oss"
    return ""


def resolve_target(record: Any) -> Target:
    """Turn a recon row into a listing target, or raise BucketError.

    The host is taken only when it is a known storage hostname. Anything else
    is ignored, so a poisoned endpoint cannot be fetched.
    """
    if not isinstance(record, dict):
        raise BucketError("That bucket record is not valid.")
    host, path = _host_of(record)
    region = str(record.get("region") or "").strip().lower()
    if region and not _REGION.match(region):
        region = ""
    provider = _provider_of(record)
    bare = _bare_name(record)

    if host:
        s3 = _split_s3_host(host)
        if s3 is not None:
            name, host_region, style = s3
            if style == "path":
                segment = path.strip("/").split("/", 1)[0] if path.strip("/") else ""
                name = name or segment or bare
            if not _name_ok(name, _S3_NAME):
                raise BucketError("That S3 bucket name is not valid.")
            use_region = host_region or region
            return Target(
                kind="s3", provider="aws", bucket=name, region=use_region,
                label=_label("aws", name, host),
            )
        if host.endswith(".storage.googleapis.com"):
            name = host[: -len(".storage.googleapis.com")]
            if _name_ok(name, _GCS_NAME):
                return Target(kind="gcs", provider="gcs", bucket=name, label=_label("gcs", name, host))
        if host == "storage.googleapis.com":
            name = path.strip("/").split("/", 1)[0] if path.strip("/") else bare
            if _name_ok(name, _GCS_NAME):
                return Target(kind="gcs", provider="gcs", bucket=name, label=_label("gcs", name, host))
        if host.endswith(".blob.core.windows.net"):
            account = host[: -len(".blob.core.windows.net")]
            container = path.strip("/").split("/", 1)[0] if path.strip("/") else ""
            if not container and "/" in str(record.get("bucket") or ""):
                container = str(record.get("bucket") or "").split("/", 1)[1].split("/")[0]
            target = _azure_target(account, container, host)
            if target:
                return target
        match = _DO_HOST.match(host)
        if match and _name_ok(match.group("name"), _S3_NAME):
            return Target(
                kind="s3", provider="spaces", bucket=match.group("name"),
                region=match.group("region"), host=host,
                label=_label("spaces", match.group("name"), host),
            )
        match = _OSS_HOST.match(host)
        if match and _name_ok(match.group("name"), _S3_NAME):
            return Target(
                kind="s3", provider="oss", bucket=match.group("name"),
                region=match.group("region"), host=host,
                label=_label("oss", match.group("name"), host),
            )

    if provider == "aws" or (not provider and bare and _name_ok(bare, _S3_NAME)):
        if not _name_ok(bare, _S3_NAME):
            raise BucketError("That S3 bucket name is not valid.")
        return Target(kind="s3", provider="aws", bucket=bare, region=region, label=_label("aws", bare, ""))
    if provider == "gcs":
        if not _name_ok(bare, _GCS_NAME):
            raise BucketError("That GCS bucket name is not valid.")
        return Target(kind="gcs", provider="gcs", bucket=bare, label=_label("gcs", bare, ""))
    if provider == "azure":
        account, container = _azure_names(record, bare)
        target = _azure_target(account, container, "")
        if target:
            return target
        raise BucketError("That Azure bucket needs an account and a container.")
    if provider == "spaces":
        raise BucketError("That DigitalOcean Space has no region host, so it cannot be listed.")
    if provider == "oss":
        raise BucketError("That Alibaba OSS bucket has no region host, so it cannot be listed.")
    raise BucketError(
        "This is not a supported public share. Browse works for anonymous "
        "S3, GCS, Azure Blob, DigitalOcean Spaces, and Alibaba OSS."
    )


def _azure_names(record: Dict[str, Any], bare: str) -> tuple[str, str]:
    raw = str(record.get("bucket") or "").strip().lower()
    if "/" in raw:
        account, container = raw.split("/", 1)
        return account.split("/")[0], container.split("/")[0]
    endpoint = str(record.get("endpoint") or "")
    if "/" in endpoint and ".blob.core.windows.net" in endpoint.lower():
        host, _, path = endpoint.lower().partition("/")
        account = host.split(".")[0]
        return account, path.split("/")[0]
    return bare, ""


def _azure_target(account: str, container: str, host: str) -> Optional[Target]:
    account = (account or "").strip().lower()
    container = (container or "").strip()
    if not _AZ_ACCOUNT.match(account) or not _AZ_CONTAINER.match(container):
        return None
    label_host = host or (account + ".blob.core.windows.net/" + container)
    return Target(
        kind="azure", provider="azure", bucket=account + "/" + container,
        account=account, container=container, label=_label("azure", account + "/" + container, label_host),
    )


def _label(provider: str, bucket: str, host: str) -> str:
    if host:
        return host.split("/")[0] + (("/" + host.split("/", 1)[1]) if "/" in host else "")
    return provider + ":" + bucket


def _s3_base(target: Target) -> str:
    if target.host:
        return "https://" + target.host + "/"
    bucket = target.bucket
    region = target.region
    if "." in bucket:
        if region:
            return "https://s3." + region + ".amazonaws.com/" + quote(bucket, safe="") + "/"
        return "https://s3.amazonaws.com/" + quote(bucket, safe="") + "/"
    if region:
        return "https://" + bucket + ".s3." + region + ".amazonaws.com/"
    return "https://" + bucket + ".s3.amazonaws.com/"


def _object_url(target: Target, key: str) -> str:
    quoted = "/".join(quote(part, safe="") for part in key.split("/"))
    if target.kind == "gcs":
        return (
            "https://storage.googleapis.com/download/storage/v1/b/"
            + quote(target.bucket, safe="") + "/o/" + quote(key, safe="") + "?alt=media"
        )
    if target.kind == "azure":
        return (
            "https://" + target.account + ".blob.core.windows.net/"
            + quote(target.container, safe="") + "/" + quoted
        )
    return _s3_base(target) + quoted


def _collapse(prefix: str, folders: list[str], files: list[dict]) -> list[dict]:
    """One folder level. A key the provider returned under a deeper path becomes
    a folder, which is what a delimiter listing would have done."""
    entries: Dict[str, dict] = {}
    for folder in folders:
        if not folder.startswith(prefix):
            continue
        rest = folder[len(prefix):].strip("/")
        if not rest or "/" in rest:
            rest = rest.split("/", 1)[0]
        if not rest or rest in (".", ".."):
            continue
        path = prefix + rest + "/"
        entries[path] = {"kind": "dir", "name": rest, "path": path}
    for item in files:
        key = str(item.get("key") or "")
        if not key.startswith(prefix):
            continue
        rest = key[len(prefix):]
        if not rest:
            continue
        if "/" in rest:
            name = rest.split("/", 1)[0]
            if not name or name in (".", ".."):
                continue
            path = prefix + name + "/"
            entries.setdefault(path, {"kind": "dir", "name": name, "path": path})
            continue
        size = _size(item.get("size"))
        modified = str(item.get("modified") or "")[:10]
        entries[key] = {
            "kind": "file",
            "name": rest,
            "path": key,
            "size": size,
            "modified": modified,
            "preview": preview_hint(rest),
        }
    rows = list(entries.values())
    rows.sort(key=lambda row: (0 if row["kind"] == "dir" else 1, row["name"].lower()))
    return rows


def _size(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def preview_hint(name: str) -> str:
    ext = os.path.splitext(str(name or "").lower())[1]
    if ext in _IMAGE_EXT:
        return "image"
    if ext in _TEXT_EXT:
        return "text"
    return "file"


def _parse_s3(text: str, prefix: str) -> tuple[list[dict], str, bool]:
    xml = _strip_ns(text or "")
    if "<Error" in xml and "<Code" in xml:
        code = _xml_tag(xml, "Code")
        if code in {"AccessDenied", "AllAccessDisabled", "SignatureDoesNotMatch"}:
            raise BucketError("This share is not anonymously listable.", 403)
        if code in {"NoSuchBucket", "NoSuchKey"}:
            raise BucketError("The bucket was not found.", 404)
        if code:
            raise BucketError("The bucket refused the anonymous listing (" + code + ").", 502)
    folders = [_xml_tag(blob, "Prefix") for blob in _COMMON_RE.findall(xml)]
    files = []
    for blob in _CONTENTS_RE.findall(xml):
        files.append({
            "key": _xml_tag(blob, "Key"),
            "size": _xml_tag(blob, "Size"),
            "modified": _xml_tag(blob, "LastModified"),
        })
    token = _xml_tag(xml, "NextContinuationToken")
    truncated = _xml_tag(xml, "IsTruncated").lower() == "true" or bool(token)
    return _collapse(prefix, folders, files), token, truncated


def _parse_azure(text: str, prefix: str) -> tuple[list[dict], str, bool]:
    xml = _strip_ns(text or "")
    if "<Error" in xml and "<Code" in xml:
        code = _xml_tag(xml, "Code")
        if code in {"AuthenticationFailed", "AuthorizationFailure"}:
            raise BucketError("This share is not anonymously listable.", 403)
        if code in {"ContainerNotFound", "ResourceNotFound"}:
            raise BucketError("The bucket was not found.", 404)
        if code:
            raise BucketError("The bucket refused the anonymous listing (" + code + ").", 502)
    folders = [_xml_tag(blob, "Name") for blob in _BLOBPREFIX_RE.findall(xml)]
    files = []
    for blob in _BLOB_RE.findall(xml):
        files.append({
            "key": _xml_tag(blob, "Name"),
            "size": _xml_tag(blob, "Content-Length"),
            "modified": _xml_tag(blob, "Last-Modified"),
        })
    token = _xml_tag(xml, "NextMarker")
    return _collapse(prefix, folders, files), token, bool(token)


def _parse_gcs(payload: Any, prefix: str) -> tuple[list[dict], str, bool]:
    if not isinstance(payload, dict):
        raise BucketError("The bucket returned a listing that could not be read.", 502)
    error = payload.get("error")
    if isinstance(error, dict):
        status = int(error.get("code") or 502)
        if status in {401, 403}:
            raise BucketError("This share is not anonymously listable.", 403)
        if status == 404:
            raise BucketError("The bucket was not found.", 404)
        raise BucketError("The bucket refused the anonymous listing.", 502)
    folders = [str(item) for item in (payload.get("prefixes") or [])]
    files = []
    for item in payload.get("items") or []:
        if not isinstance(item, dict):
            continue
        files.append({
            "key": item.get("name") or "",
            "size": item.get("size") or "",
            "modified": item.get("updated") or "",
        })
    token = str(payload.get("nextPageToken") or "")
    return _collapse(prefix, folders, files), token, bool(token)


def _region_from(response: Any, text: str) -> str:
    headers = getattr(response, "headers", {}) or {}
    region = str(headers.get("x-amz-bucket-region") or headers.get("X-Amz-Bucket-Region") or "").strip().lower()
    if region and _REGION.match(region):
        return region
    match = re.search(r"<Region>([a-z0-9][a-z0-9\-]{0,31})</Region>", _strip_ns(text or ""))
    if match:
        return match.group(1)
    return ""


def list_prefix(
    target: Target,
    prefix: str = "",
    continuation: str = "",
    *,
    proxies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> dict:
    prefix = clean_prefix(prefix)
    continuation = clean_cursor(continuation)
    attempted_region = False
    while True:
        response = _list_once(target, prefix, continuation, proxies=proxies, headers=headers)
        status = int(getattr(response, "status_code", 0) or 0)
        text = str(getattr(response, "text", "") or "")
        if (
            target.kind == "s3" and not target.host and not attempted_region
            and status in {301, 302, 307, 400}
        ):
            region = _region_from(response, text)
            _close(response)
            if region and region != target.region:
                target.region = region
                attempted_region = True
                continue
            raise BucketError("The bucket redirected and did not name a region.", 502)
        try:
            if status in {401, 403}:
                raise BucketError("This share is not anonymously listable.", 403)
            if status == 404:
                raise BucketError("The bucket was not found.", 404)
            if status != 200:
                raise BucketError("The bucket returned HTTP " + str(status) + " for an anonymous listing.", 502)
            if target.kind == "gcs":
                try:
                    payload = response.json()
                except Exception as exc:
                    raise BucketError("The bucket returned a listing that could not be read.", 502) from exc
                entries, token, truncated = _parse_gcs(payload, prefix)
            elif target.kind == "azure":
                entries, token, truncated = _parse_azure(text, prefix)
            else:
                entries, token, truncated = _parse_s3(text, prefix)
        finally:
            _close(response)
        return {
            "ok": True,
            "prefix": prefix,
            "entries": entries[:LIST_PAGE],
            "continuation": token if truncated else "",
            "truncated": bool(truncated),
            "label": target.label,
            "provider": target.provider,
        }


def _list_once(target, prefix, continuation, *, proxies, headers):
    hdrs = dict(headers or {})
    if target.kind == "gcs":
        url = (
            "https://storage.googleapis.com/storage/v1/b/"
            + quote(target.bucket, safe="") + "/o"
        )
        params = {
            "delimiter": "/",
            "maxResults": str(LIST_PAGE),
            "fields": "items(name,size,updated),prefixes,nextPageToken",
        }
        if prefix:
            params["prefix"] = prefix
        if continuation:
            params["pageToken"] = continuation
        return http_request("GET", url, params=params, headers=hdrs, proxies=proxies, timeout=LIST_TIMEOUT)
    if target.kind == "azure":
        url = (
            "https://" + target.account + ".blob.core.windows.net/"
            + quote(target.container, safe="")
        )
        params = {
            "restype": "container",
            "comp": "list",
            "delimiter": "/",
            "maxresults": str(LIST_PAGE),
        }
        if prefix:
            params["prefix"] = prefix
        if continuation:
            params["marker"] = continuation
        hdrs.setdefault("x-ms-version", "2020-10-02")
        return http_request("GET", url, params=params, headers=hdrs, proxies=proxies, timeout=LIST_TIMEOUT)
    params = {
        "list-type": "2",
        "delimiter": "/",
        "max-keys": str(LIST_PAGE),
        "prefix": prefix,
    }
    if continuation:
        params["continuation-token"] = continuation
    return http_request(
        "GET", _s3_base(target), params=params, headers=hdrs,
        proxies=proxies, timeout=LIST_TIMEOUT,
    )


def preview_object(
    target: Target,
    key: str,
    *,
    proxies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> dict:
    key = clean_key(key)
    if preview_hint(key) == "image":
        return {
            "ok": True, "kind": "image", "path": key, "name": key.split("/")[-1],
            "size": 0, "text": "", "truncated": False,
        }
    hdrs = dict(headers or {})
    hdrs["Range"] = "bytes=0-" + str(PREVIEW_BYTES - 1)
    response = http_request(
        "GET", _object_url(target, key), headers=hdrs, proxies=proxies,
        timeout=LIST_TIMEOUT, stream=True,
    )
    try:
        status = int(getattr(response, "status_code", 0) or 0)
        if status in {401, 403}:
            raise BucketError("This object is not anonymously readable.", 403)
        if status == 404:
            raise BucketError("The object was not found.", 404)
        if status not in {200, 206}:
            raise BucketError("The bucket returned HTTP " + str(status) + " for this object.", 502)
        got = _read_limited(response, PREVIEW_BYTES + 1)
        resp_headers = getattr(response, "headers", {}) or {}
        content_type = str(resp_headers.get("Content-Type") or resp_headers.get("content-type") or "")
        total = _content_length(resp_headers)
        truncated = len(got) > PREVIEW_BYTES or (total is not None and total > PREVIEW_BYTES)
        sample = got[:PREVIEW_BYTES]
        name = key.split("/")[-1]
        if b"\x00" in sample[:8192] and preview_hint(name) != "text" and not _is_text_type(content_type):
            return {
                "ok": True, "kind": "file", "path": key, "name": name,
                "size": total if total is not None else len(got),
                "text": "", "truncated": False,
            }
        if preview_hint(name) != "text" and not _is_text_type(content_type) and not _looks_text(sample):
            return {
                "ok": True, "kind": "file", "path": key, "name": name,
                "size": total if total is not None else len(got),
                "text": "", "truncated": False,
            }
        text = sample.decode("utf-8", "replace")
        return {
            "ok": True,
            "kind": "text",
            "path": key,
            "name": name,
            "size": total if total is not None else len(got),
            "text": scrub_preview(text),
            "truncated": truncated,
        }
    finally:
        _close(response)


def download_object(
    target: Target,
    key: str,
    *,
    proxies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> dict:
    """Spool an anonymous object up to DOWNLOAD_MAX. The caller closes ``spool``."""
    key = clean_key(key)
    response = http_request(
        "GET", _object_url(target, key), headers=dict(headers or {}),
        proxies=proxies, timeout=GET_TIMEOUT, stream=True,
    )
    spool = None
    try:
        status = int(getattr(response, "status_code", 0) or 0)
        if status in {401, 403}:
            raise BucketError("This object is not anonymously readable.", 403)
        if status == 404:
            raise BucketError("The object was not found.", 404)
        if status != 200:
            raise BucketError("The bucket returned HTTP " + str(status) + " for this object.", 502)
        resp_headers = getattr(response, "headers", {}) or {}
        declared = _content_length(resp_headers)
        if declared is not None and declared > DOWNLOAD_MAX:
            raise BucketError("This object is larger than 200 MB. It was not downloaded.", 413)
        spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
        total = 0
        for chunk in _iter_chunks(response):
            if not chunk:
                continue
            total += len(chunk)
            if total > DOWNLOAD_MAX:
                raise BucketError("This object is larger than 200 MB. It was not downloaded.", 413)
            spool.write(chunk)
        spool.seek(0)
        content_type = str(resp_headers.get("Content-Type") or resp_headers.get("content-type") or "")
        held = spool
        spool = None
        return {
            "spool": held,
            "size": total,
            "content_type": content_type.split(";")[0].strip().lower(),
            "name": key.split("/")[-1] or "download",
            "key": key,
        }
    finally:
        _close(response)
        if spool is not None:
            spool.close()


def presentation(content_type: str, name: str, download: bool) -> tuple[str, str]:
    """Inline raster images only, and only when the extension agrees.
    HTML and everything else is an attachment of opaque bytes."""
    ext = os.path.splitext(str(name or "").lower())[1]
    ct = (content_type or "").split(";")[0].strip().lower()
    expected = _IMAGE_EXT.get(ext)
    if not download and expected and ct == expected:
        return ct, 'inline; filename="' + _safe_filename(name) + '"'
    return "application/octet-stream", 'attachment; filename="' + _safe_filename(name) + '"'


def _safe_filename(name: str) -> str:
    base = str(name or "download").replace("\\", "/").split("/")[-1]
    base = re.sub(r'[\r\n\0"<>]', "_", base)
    base = re.sub(r"[^A-Za-z0-9._ -]", "_", base)[:180]
    return base or "download"


def scrub_preview(text: str) -> str:
    try:
        from site_clone_analyze import scrub
        return scrub(text or "")
    except Exception:
        return text or ""


def _is_text_type(content_type: str) -> bool:
    ct = (content_type or "").split(";")[0].strip().lower()
    if not ct:
        return False
    if ct.startswith(_TEXT_CT_PREFIX) or ct in _TEXT_CT:
        return True
    return ct.endswith("+json") or ct.endswith("+xml")


def _looks_text(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample[:8192]:
        return False
    text = sample[:4096].decode("utf-8", "replace")
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return printable / max(1, len(text)) > 0.9


def _content_length(headers: Any) -> Optional[int]:
    raw = headers.get("Content-Length") if hasattr(headers, "get") else None
    if raw is None:
        raw = headers.get("content-length") if hasattr(headers, "get") else None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _read_limited(response: Any, limit: int) -> bytes:
    got = bytearray()
    for chunk in _iter_chunks(response):
        if not chunk:
            continue
        got.extend(chunk)
        if len(got) >= limit:
            break
    return bytes(got[:limit])


def _iter_chunks(response: Any):
    iterator = getattr(response, "iter_content", None)
    if callable(iterator):
        yield from iterator(65536)
        return
    body = getattr(response, "content", None)
    if body is None:
        text = getattr(response, "text", "") or ""
        body = text.encode("utf-8")
    if body:
        yield body


def _close(response: Any) -> None:
    close = getattr(response, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def public_net_error(exc: BaseException) -> str:
    """Drop proxy URLs, including userinfo, before a message reaches the browser."""
    msg = re.sub(r"(?i)(socks5h?|socks4a?|https?)://[^\s'\"\\]+", "proxy", str(exc or ""))
    msg = re.sub(r"\s+", " ", msg).strip()
    low = msg.lower()
    if "timed out" in low or "timeout" in low:
        return "The bucket did not answer in time through the proxy."
    if not msg:
        return "The bucket could not be reached."
    return "The bucket could not be reached. " + msg[:180]


def request_headers(opsec: Any) -> Dict[str, str]:
    ua = ""
    if isinstance(opsec, dict):
        ua = str(opsec.get("user_agent") or "")
    ua = re.sub(r"[\r\n]", "", ua).strip()
    if not ua or len(ua) > 400:
        ua = _DEFAULT_UA
    return {"User-Agent": ua, "Accept": "*/*"}


def campaign_proxies(body: Any) -> tuple[Optional[Dict[str, str]], bool]:
    """The operator proxy for this call, and whether the kill switch is on.

    Raises BucketError when the switch is on and the proxy is missing or not
    accepting connections. Does not install a process-wide requests patch.
    """
    from spotter_proxy import (
        kill_switch_from_body,
        proxy_is_reachable,
        proxy_url_from_spec,
        proxies_dict,
    )
    spec = body.get("proxy") if isinstance(body, dict) else None
    url = proxy_url_from_spec(spec)
    proxies = proxies_dict(url) if url else None
    kill = kill_switch_from_body(body)
    if kill and not proxies:
        raise BucketError("Kill switch is on and no proxy is established.", 403)
    if kill and proxies:
        sample = next(iter(proxies.values()))
        if not proxy_is_reachable(sample):
            raise BucketError("Kill switch is on and the proxy is not accepting connections.", 403)
    return proxies, kill


def http_request(method: str, url: str, *, params=None, headers=None, proxies=None, timeout=None, stream=False):
    if TRANSPORT is not None:
        try:
            return TRANSPORT(
                method, url, params=params, headers=headers, proxies=proxies,
                timeout=timeout, stream=stream,
            )
        except BucketError:
            raise
        except Exception as exc:
            raise BucketError(public_net_error(exc), 502) from None
    import requests
    session = requests.Session()
    session.trust_env = False
    try:
        return session.request(
            method, url, params=params, headers=headers, proxies=proxies,
            timeout=timeout, stream=stream, allow_redirects=False,
        )
    except Exception as exc:
        session.close()
        raise BucketError(public_net_error(exc), 502) from None
