#!/usr/bin/env python3
"""Offline checks for remote-DNS coercion and the requests egress guard.

No network. A SOCKS URL without the remote-DNS marker must never be what a
client actually connects with, and a campaign proxy must be attached to a
public URL while a compose service name stays direct.

    python3 scripts/smoke_spotter_proxy.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import spotter_proxy  # noqa: E402
from spotter_proxy import (  # noqa: E402
    EgressBlocked,
    coerce_remote_dns,
    install_egress_guard,
    install_guard_from_body,
    kill_switch_from_body,
    proxies_dict,
    proxy_url_from_spec,
    url_needs_proxy,
)


_failures = 0


def check(cond: bool, label: str, detail=None) -> None:
    global _failures
    if cond:
        print(f"  ok  {label}")
        return
    _failures += 1
    print(f"  FAIL  {label}" + (f": {detail!r}" if detail is not None else ""))


def test_coerce() -> None:
    print("\n── coerce")
    check(coerce_remote_dns("socks5://proxy:1080") == "socks5h://proxy:1080", "socks5 becomes socks5h")
    check(coerce_remote_dns("SOCKS5://user:p@ss@h:1") == "socks5h://user:p@ss@h:1", "scheme case is normalised")
    check(coerce_remote_dns("socks5h://h:1") == "socks5h://h:1", "socks5h stays")
    check(coerce_remote_dns("socks4://h:1") == "socks4a://h:1", "socks4 becomes socks4a")
    check(coerce_remote_dns("http://h:8080") == "http://h:8080", "http is left alone")
    check(proxies_dict("socks5://h:1") == {"http": "socks5h://h:1", "https": "socks5h://h:1"},
          "proxies_dict coerces")
    spec = {"enabled": True, "type": "socks5", "socks_url": "socks5://edge:1080"}
    check(proxy_url_from_spec(spec) == "socks5h://edge:1080", "envelope socks_url is rewritten")
    built = proxy_url_from_spec({"type": "tor", "socks": {"host": "ssh-tunnel-api", "port": "9050"}})
    check(built == "socks5h://ssh-tunnel-api:9050", "parts are built as socks5h", built)


def test_guard() -> None:
    print("\n── guard")
    seen = []

    class _Session:
        def request(self, method, url, **kwargs):
            seen.append((url, kwargs))
            return kwargs

    class Mod:
        pass

    Mod.Session = _Session

    install_egress_guard(Mod, {"https": "socks5://proxy:1080", "http": "socks5://proxy:1080"})
    session = Mod.Session()
    external = session.request("GET", "https://dns.google/resolve?name=example.com")
    internal = session.request("GET", "http://flowsint-api-prod:5001/health")
    private = session.request("GET", "http://10.1.2.3/x")
    check(external.get("proxies", {}).get("https") == "socks5h://proxy:1080",
          "a public URL is forced onto the campaign proxy", external)
    check("proxies" not in internal, "a compose name is not proxied", internal)
    check("proxies" not in private, "a private address is not proxied", private)
    check(url_needs_proxy("https://api.flare.io/tokens/generate") is True, "flare is external")
    check(url_needs_proxy("http://ssh-tunnel-api:9050") is False, "the tor client is not external")
    install_egress_guard(Mod, None)
    # An empty proxy does not clear a guard already installed in this process.
    # Code nodes do not share a process. A second real proxy replaces the first.
    install_egress_guard(Mod, {"https": "socks5://other:1080", "http": "socks5://other:1080"})
    replaced = session.request("GET", "https://api.shodan.io/dns/domain/example.com")
    check(replaced.get("proxies", {}).get("https") == "socks5h://other:1080",
          "a later install replaces the proxy", replaced)
    bypassed = session.request("GET", "https://api.shodan.io/api-info", proxies={})
    check(bypassed.get("proxies") == {},
          "an explicit empty proxies dict is the operator bypass and is not overwritten",
          bypassed)
    omitted = session.request("GET", "https://api.shodan.io/api-info")
    check(omitted.get("proxies", {}).get("https") == "socks5h://other:1080",
          "omitting proxies still forces the campaign proxy", omitted)


def _fresh_mod():
    class _Session:
        def request(self, method, url, **kwargs):
            return kwargs

    class Mod:
        pass

    Mod.Session = _Session
    return Mod


def test_kill_switch() -> None:
    print("\n── kill switch")
    check(kill_switch_from_body({"kill_switch": True}) is True, "top-level true arms the switch")
    check(kill_switch_from_body({"opsec": {"kill_switch": True}}) is True, "opsec.kill_switch arms the switch")
    check(kill_switch_from_body({"kill_switch": "true"}) is False, "a string is not the flag")
    check(kill_switch_from_body({}) is False, "a missing flag stays off")
    check(kill_switch_from_body(None) is False, "a non-dict body stays off")

    probed = []
    original = spotter_proxy.proxy_is_reachable

    def _probe(url, timeout=1.5):
        probed.append(url)
        return _probe.up

    _probe.up = False
    spotter_proxy.proxy_is_reachable = _probe
    try:
        off = _fresh_mod()
        install_egress_guard(off, {"https": "socks5://proxy:1080", "http": "socks5://proxy:1080"})
        check(probed == [], "the switch off does not probe the proxy", probed)
        sent = off.Session().request("GET", "https://example.com/")
        check(sent.get("proxies", {}).get("https") == "socks5h://proxy:1080",
              "the switch off still forces the proxy", sent)

        blocked = _fresh_mod()
        install_egress_guard(blocked, {"https": "socks5://other:1080"})
        install_egress_guard(blocked, None, kill_switch=True)
        try:
            blocked.Session().request("GET", "https://example.com/")
            check(False, "no proxy with the switch on raises")
        except EgressBlocked as exc:
            check(str(exc) == "Kill switch is on and no proxy is established",
                  "an empty proxy is refused", str(exc))
        internal = blocked.Session().request("GET", "http://flowsint-api-prod:5001/health")
        check("proxies" not in internal, "an internal URL still proceeds", internal)

        down = _fresh_mod()
        install_egress_guard(down, {"https": "socks5://down:1080", "http": "socks5://down:1080"},
                             kill_switch=True)
        check(probed and probed[-1] == "socks5h://down:1080",
              "a closed proxy is probed after remote-DNS coercion", probed)
        try:
            down.Session().request("GET", "https://api.flare.io/tokens/generate")
            check(False, "a closed proxy raises")
        except EgressBlocked as exc:
            check("not accepting connections" in str(exc), "a closed proxy is refused", str(exc))

        _probe.up = True
        up = _fresh_mod()
        install_egress_guard(up, {"https": "socks5://edge:1080", "http": "socks5://edge:1080"},
                             kill_switch=True)
        forced = up.Session().request("GET", "https://example.com/")
        check(forced.get("proxies", {}).get("https") == "socks5h://edge:1080",
              "an open proxy is used", forced)
        try:
            up.Session().request("GET", "https://api.shodan.io/api-info", proxies={})
            check(False, "the bypass dict raises while the switch is on")
        except EgressBlocked as exc:
            check("direct connection is refused" in str(exc),
                  "Shodan/FOFA bypass is refused", str(exc))
        home = up.Session().request("GET", "http://neo4j:7474/")
        check("proxies" not in home, "the graph stays direct while the switch is on", home)

        body = _fresh_mod()
        install_guard_from_body(body, {"kill_switch": True, "proxy": {"type": "none"}})
        try:
            body.Session().request("GET", "https://example.com/")
            check(False, "install_guard_from_body honours the flag")
        except EgressBlocked as exc:
            check("no proxy is established" in str(exc),
                  "a body with the flag and no proxy is refused", str(exc))
    finally:
        spotter_proxy.proxy_is_reachable = original


def main() -> int:
    test_coerce()
    test_guard()
    test_kill_switch()
    if _failures:
        print(f"\n{_failures} failed")
        return 1
    print("\nall passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
