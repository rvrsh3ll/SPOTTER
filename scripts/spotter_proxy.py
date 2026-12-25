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
proxy (Configuration → OSINT egress → Bypass Proxy) pass `proxies={}` — an omitted or other
value is overwritten.

`kill_switch` changes that. While it is set, an external URL with no proxy,
or with a proxy that is not accepting connections, raises `EgressBlocked`
instead of leaving from this host. The empty-dict bypass does not override it.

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
import socket
from typing import Any, Dict, List, Optional, Tuple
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
    "site-clone-api,bucket-browser-api,flowsint-api,flowsint-api-prod,flowsint-neo4j-prod,vllm,"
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


def module_proxies(stem: str, proxy_url: Optional[str] = None) -> Optional[Dict[str, str]]:
    """Proxies dict for one third-party vendor.

    `stem` is `FLARE`, `FLARE_ENABLED`, or `FLARE_BYPASS_PROXY`. When that
    vendor's Bypass Proxy switch is on and a proxy would otherwise be used,
    returns {} so the egress guard leaves the call direct. The kill switch
    still refuses that empty dict. No proxy, or the switch off, returns the
    normal dict (None when there is nothing to attach). Unknown stems stay
    on the proxy. Never raises.
    """
    url = "" if proxy_url is None else str(proxy_url)
    base = proxies_dict(url)
    if not base:
        return None
    try:
        import spotter_settings as st
        bypass = bool(st.proxy_bypass(stem))
    except Exception:
        return base
    return {} if bypass else base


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


class EgressBlocked(RuntimeError):
    """Kill switch is on and this request would leave without a live proxy."""


def kill_switch_from_body(body: Any) -> bool:
    """True when a webhook body armed the Infrastructure kill switch.

    The dashboard sends a top-level flag and copies it onto `opsec`, because
    Site Clone forwards the opsec object and the other workflows forward the
    body. Either one is enough. A missing flag stays off.
    """
    if not isinstance(body, dict):
        return False
    if body.get("kill_switch") is True:
        return True
    opsec = body.get("opsec")
    return isinstance(opsec, dict) and opsec.get("kill_switch") is True


def proxy_endpoint(proxy_url: Optional[str]) -> Tuple[str, int]:
    """Host and port of a proxy URL. Port 0 means the URL did not name one."""
    raw = (proxy_url or "").strip()
    if not raw:
        return "", 0
    parts = urlparse(raw if "://" in raw else "//" + raw)
    host = parts.hostname or ""
    try:
        port = int(parts.port or 0)
    except ValueError:
        return host, 0
    if host and not port:
        scheme = (parts.scheme or "").lower()
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 8080
        else:
            port = 1080
    return host, port


def proxy_is_reachable(proxy_url: Optional[str], timeout: float = 1.5) -> bool:
    """True when the proxy process accepts a TCP connection.

    This checks the proxy, not the target. A closed port is 'not established':
    the caller must not fall through to a direct connection.
    """
    host, port = proxy_endpoint(proxy_url)
    if not host or port < 1 or port > 65535:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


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


_KILL_NO_PROXY = "Kill switch is on and no proxy is established"
_KILL_DOWN = "Kill switch is on and the proxy is not accepting connections"
_KILL_BYPASS = "Kill switch is on; a direct connection is refused"


def install_egress_guard(
    requests_mod: Any,
    proxies: Optional[Dict[str, str]],
    *,
    kill_switch: bool = False,
) -> None:
    """Force `proxies` onto every external `requests` call in this process.

    No-op when there is no proxy and the kill switch is off, or when
    `requests_mod` has no Session (the offline workflow smokes stub the
    module). A second call replaces the proxy the first call installed.
    An empty proxy does not clear a guard already installed, unless this
    call also arms the kill switch — that call must block, not keep the
    previous proxy. Internal URLs are not touched, and `trust_env` is left
    as the caller set it so an empty campaign envelope can still honour
    `SPOTTER_PROXY_URL` while the switch is off.

    With the kill switch on, an external URL raises `EgressBlocked` when
    no proxy was given, the proxy port is closed, or the caller passed
    `proxies={}` (a vendor Bypass Proxy switch). The request is not sent.

    Each n8n code node runs in its own subprocess, so the patch does not
    leak into the next workflow.
    """
    if not proxies and not kill_switch:
        return
    forced: Dict[str, str] = {}
    for key, value in (proxies or {}).items():
        coerced = coerce_remote_dns(str(value or ""))
        if coerced:
            forced[str(key)] = coerced
    block = ""
    if kill_switch and not forced:
        block = _KILL_NO_PROXY
    elif kill_switch:
        sample = next(iter(forced.values()))
        if not proxy_is_reachable(sample):
            block = _KILL_DOWN
    session_cls = getattr(requests_mod, "Session", None)
    original = getattr(session_cls, "request", None) if session_cls is not None else None
    if original is None or not callable(original):
        return
    session_cls._spotter_egress_proxies = forced or None
    session_cls._spotter_kill_switch = bool(kill_switch)
    session_cls._spotter_proxy_block = block
    if getattr(original, "_spotter_egress_guard", False):
        return

    def guarded(self, method, url, *args, **kwargs):
        current = getattr(session_cls, "_spotter_egress_proxies", None)
        kill = bool(getattr(session_cls, "_spotter_kill_switch", False))
        reason = getattr(session_cls, "_spotter_proxy_block", "") or ""
        # An explicit empty dict is the operator bypass (Configuration →
        # OSINT egress → Bypass Proxy). The kill switch closes that hole: a
        # direct hop is the leak the switch exists to stop. Omitting
        # proxies, or passing the campaign dict, is forced onto the proxy
        # so a forgotten kwargs cannot leak the host IP.
        if url_needs_proxy(url) and kill:
            if reason:
                raise EgressBlocked(reason)
            if not current:
                raise EgressBlocked(_KILL_NO_PROXY)
            if kwargs.get("proxies") == {}:
                raise EgressBlocked(_KILL_BYPASS)
        if current and url_needs_proxy(url) and kwargs.get("proxies") != {}:
            kwargs["proxies"] = current
        return original(self, method, url, *args, **kwargs)

    guarded._spotter_egress_guard = True
    session_cls.request = guarded


def install_guard_from_body(requests_mod: Any, body: Any) -> Optional[Dict[str, str]]:
    """Install the guard from a webhook body. Returns the proxies dict or None."""
    spec = body.get("proxy") if isinstance(body, dict) else None
    proxies = proxies_dict(proxy_url_from_spec(spec))
    install_egress_guard(
        requests_mod, proxies, kill_switch=kill_switch_from_body(body),
    )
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
