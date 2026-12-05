"""
spotter_proxy.py — Centralized proxy resolution for all SPOTTER outbound traffic.

Resolves the effective proxy URL from (first hit wins):
  1. Explicit proxy_url parameter (from workflow envelope)
  2. SPOTTER_PROXY_URL env var (container-level default)
  3. BUCKET_PROBE_PROXY env var (legacy fallback)
  4. Empty string (direct connection)

Also provides helpers for building proxies dicts and extracting DNS resolvers
from the opsec envelope.

A SOCKS URL that uses local DNS (`socks5://`, `socks4://`) is rewritten to the
remote-DNS form (`socks5h://`, `socks4a://`) before it is handed to requests.
PySocks resolves the target name on this host for the forms without the `h`/`a`.

`install_egress_guard` forces that proxy onto every external request made
through `requests` in this process. Internal compose names, loopback, and
private addresses are left alone. An empty proxy is a no-op: a campaign that
did not ask to be proxied stays direct. Callers that must skip the campaign
proxy (Shodan/FOFA Bypass Proxy) pass `proxies={}` — an omitted or other
value is overwritten.

Usage:
    from spotter_proxy import resolve_proxy, proxies_dict, install_guard_from_body

    proxy_url = resolve_proxy(explicit=body.get("proxy_url"))
    proxies = proxies_dict(proxy_url)
    install_guard_from_body(requests, body)
    requests.get(url, proxies=proxies, timeout=10)
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse


def resolve_proxy(explicit: Optional[str] = None) -> str:
    """Return the effective proxy URL.

    Resolution order (first non-empty wins):
      1. explicit — caller-supplied value (typically from the workflow envelope)
      2. SPOTTER_PROXY_URL — container-level default
      3. BUCKET_PROBE_PROXY — legacy per-source fallback
      4. "" — direct connection
    """
    for candidate in (
        explicit,
        os.environ.get("SPOTTER_PROXY_URL"),
        os.environ.get("BUCKET_PROBE_PROXY"),
    ):
        val = (candidate or "").strip()
        if val:
            return val
    return ""


_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$", re.DOTALL)

# Same set the task runners put in NO_PROXY. A name missing from the env must
# still stay off the campaign proxy, or a call to the Tor client itself would
# be sent back into Tor.
_DEFAULT_NO_PROXY = (
    "site-clone-api,flowsint-api,flowsint-api-prod,flowsint-neo4j-prod,vllm,"
    "llm-gateway,maigret-api,linkedin-api,ssh-tunnel-api,spotter-auth,n8n,"
    "spotter-ui,spotter-caddy,127.0.0.1,localhost,.flowsint_net"
)


def coerce_remote_dns(url: Optional[str]) -> str:
    """Rewrite a local-DNS SOCKS scheme to the remote-DNS equivalent.

    `socks5://` resolves the target on this host. `socks5h://` resolves it at
    the proxy. `socks4://` / `socks4a://` are the same pair. Other schemes,
    including an already-remote one, are returned unchanged apart from
    lowercasing the scheme.
    """
    raw = (url or "").strip()
    if not raw:
        return ""
    match = _SCHEME_RE.match(raw)
    if not match:
        return raw
    scheme = match.group(1).lower()
    rest = match.group(2)
    if scheme == "socks5":
        return "socks5h:" + rest
    if scheme == "socks4":
        return "socks4a:" + rest
    if scheme in ("socks5h", "socks4a"):
        return scheme + ":" + rest
    return raw


def proxies_dict(proxy_url: Optional[str] = None, *, explicit: Optional[str] = None) -> Optional[Dict[str, str]]:
    """Return a requests-compatible proxies dict, or None for direct.

    Accepts either a pre-resolved proxy_url or an explicit value to resolve.
    SOCKS URLs are coerced to remote DNS first.
    """
    url = proxy_url if proxy_url is not None else resolve_proxy(explicit)
    url = coerce_remote_dns(url)
    if not url:
        return None
    return {"http": url, "https": url}


def proxy_url_from_spec(proxy: Any) -> str:
    """Campaign envelope (`proxy` object on a webhook body) to one URL.

    An explicit `socks_url` of `socks5://` is rewritten. Parts without a URL
    are built as `socks5h://` directly. Empty means the caller asked for a
    direct connection.
    """
    if not isinstance(proxy, dict) or not proxy:
        return ""
    if proxy.get("enabled") is False:
        return ""
    ptype = str(proxy.get("type") or "").strip().lower()
    if ptype in ("", "none"):
        return ""
    if ptype == "http":
        return str(proxy.get("http_url") or "").strip()
    if ptype in ("socks5", "socks", "tor"):
        direct = str(proxy.get("socks_url") or "").strip()
        if direct:
            return coerce_remote_dns(direct)
        socks = proxy.get("socks") if isinstance(proxy.get("socks"), dict) else {}
        host = str(socks.get("host") or "").strip()
        port = str(socks.get("port") or "").strip()
        if not host or not port:
            return ""
        user = str(socks.get("username") or "").strip()
        password = str(socks.get("password") or "")
        auth = ""
        if user:
            auth = quote(user, safe="")
            if password:
                auth += ":" + quote(password, safe="")
            auth += "@"
        return f"socks5h://{auth}{host}:{port}"
    return ""


def _no_proxy_suffixes() -> List[str]:
    raw = ",".join((
        os.environ.get("NO_PROXY") or "",
        os.environ.get("no_proxy") or "",
        _DEFAULT_NO_PROXY,
    ))
    names: List[str] = []
    seen = set()
    for part in raw.split(","):
        name = part.strip().lower().lstrip(".")
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def url_needs_proxy(url: Any) -> bool:
    """True when this URL must ride the campaign proxy.

    Single-label names are compose service names. Private, loopback, link-local,
    reserved, and multicast addresses stay on the Docker network. Everything
    else — a dotted public name or a public IP — is external.
    """
    try:
        host = urlparse(str(url)).hostname
    except ValueError:
        return False
    if not host:
        return False
    host = host.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr is None and "." not in host:
        return False
    if addr is not None and (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_reserved or addr.is_multicast or addr.is_unspecified
    ):
        return False
    for name in _no_proxy_suffixes():
        if host == name or host.endswith("." + name):
            return False
    return True


def install_egress_guard(requests_mod: Any, proxies: Optional[Dict[str, str]]) -> None:
    """Force `proxies` onto every external `requests` call in this process.

    No-op when there is no proxy, or when `requests_mod` has no Session
    (the offline workflow smokes stub the module). A second call replaces
    the proxy the first call installed. Internal URLs are not touched, and
    `trust_env` is left as the caller set it so an empty campaign envelope
    can still honour `SPOTTER_PROXY_URL`.

    Each n8n code node runs in its own subprocess, so the patch does not
    leak into the next workflow.
    """
    if not proxies:
        return
    forced: Dict[str, str] = {}
    for key, value in proxies.items():
        coerced = coerce_remote_dns(str(value or ""))
        if coerced:
            forced[str(key)] = coerced
    if not forced:
        return
    session_cls = getattr(requests_mod, "Session", None)
    original = getattr(session_cls, "request", None) if session_cls is not None else None
    if original is None or not callable(original):
        return
    session_cls._spotter_egress_proxies = forced
    if getattr(original, "_spotter_egress_guard", False):
        return

    def guarded(self, method, url, *args, **kwargs):
        current = getattr(session_cls, "_spotter_egress_proxies", None)
        # An explicit empty dict is the operator bypass (Configuration →
        # Shodan/FOFA Bypass Proxy). Omitting proxies, or passing the campaign
        # dict, is forced onto the campaign proxy so a forgotten kwargs cannot
        # leak the host IP. Target probes must never pass {}.
        if current and url_needs_proxy(url) and kwargs.get("proxies") != {}:
            kwargs["proxies"] = current
        return original(self, method, url, *args, **kwargs)

    guarded._spotter_egress_guard = True
    session_cls.request = guarded


def install_guard_from_body(requests_mod: Any, body: Any) -> Optional[Dict[str, str]]:
    """Install the guard from a webhook body. Returns the proxies dict or None."""
    spec = body.get("proxy") if isinstance(body, dict) else None
    proxies = proxies_dict(proxy_url_from_spec(spec))
    install_egress_guard(requests_mod, proxies)
    return proxies


def resolve_dns_resolvers(opsec_cfg: Any) -> List[str]:
    """Extract DNS resolvers from the opsec envelope.

    Returns an empty list when the envelope carries none, so callers can
    unconditionally iterate without a None check.
    """
    if not isinstance(opsec_cfg, dict):
        return []
    raw = opsec_cfg.get("dns_resolvers") or []
    if not isinstance(raw, list):
        return []
    return [str(r).strip() for r in raw if str(r or "").strip()]
