#!/usr/bin/env python3
"""Offline checks for Configuration third-party module switches.

Stubs the settings registry. Nothing here contacts Neo4j or a vendor.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import certcreep  # noqa: E402
import flare_client  # noqa: E402
import hh_client  # noqa: E402
import spotter_settings as ss  # noqa: E402
from spotter_proxy import module_proxies  # noqa: E402


def fail(msg: str) -> None:
    raise SystemExit(msg)


def main() -> None:
    original = ss.read_settings
    saved_env = os.environ.get("FLARE_ENABLED")
    try:
        ss.read_settings = lambda: {}
        os.environ.pop("FLARE_ENABLED", None)
        if not ss.module_enabled("FLARE_ENABLED"):
            fail("default must stay on")
        if not ss.module_enabled("NOT_A_REAL_MODULE"):
            fail("an unknown name must stay on")
        if ss.module_skip_reason("FLARE_ENABLED"):
            fail("an enabled module must not produce a skip reason")

        os.environ["FLARE_ENABLED"] = "0"
        if ss.module_enabled("FLARE_ENABLED"):
            fail("env 0 must turn the module off when nothing is saved")
        reason = ss.module_skip_reason("FLARE_ENABLED")
        if "disabled in Configuration" not in reason or "Flare.io" not in reason:
            fail(f"skip reason should name the module: {reason!r}")
        try:
            ss.require_module("FLARE_ENABLED")
            fail("require_module must raise when the module is off")
        except ss.ModuleDisabled as exc:
            if "Flare.io" not in str(exc):
                fail(f"ModuleDisabled should name Flare.io: {exc}")

        os.environ["FLARE_ENABLED"] = "1"
        ss.read_settings = lambda: {"FLARE_ENABLED": 0}
        if ss.module_enabled("FLARE_ENABLED"):
            fail("a saved 0 must beat an env pin of 1")

        ss.read_settings = lambda: {"FLARE_ENABLED": 1}
        os.environ["FLARE_ENABLED"] = "0"
        if not ss.module_enabled("FLARE_ENABLED"):
            fail("a saved 1 must beat an env pin of 0")

        # CertCreep must not call its HTTP callback when CT is off.
        ss.read_settings = lambda: {"CT_ENABLED": 0}
        calls: list = []
        out = certcreep.collect(
            "example.com",
            request=lambda *args, **kwargs: calls.append(args) or (_ for _ in ()).throw(
                AssertionError("request callback ran")
            ),
        )
        if calls:
            fail("disabled CertCreep called its request callback")
        if out.get("records"):
            fail("disabled CertCreep returned records")
        if not any("disabled in Configuration" in str(e) for e in out.get("errors") or []):
            fail(f"disabled CertCreep must say so: {out!r}")

        # Flare client must not POST when Flare is off.
        ss.read_settings = lambda: {"FLARE_ENABLED": 0}
        posts: list = []

        def _post(*args, **kwargs):
            posts.append(args)
            raise AssertionError("flare post ran")

        original_post = flare_client.requests.post
        flare_client.requests.post = _post
        try:
            client = flare_client.FlareClient(api_key="smoke-key")
            try:
                client._refresh_token()
                fail("disabled Flare client should refuse before the token request")
            except RuntimeError as exc:
                if "disabled in Configuration" not in str(exc):
                    fail(f"Flare refusal should name Configuration: {exc}")
        finally:
            flare_client.requests.post = original_post
        if posts:
            fail("disabled Flare client posted")

        # Bypass Proxy is off unless the operator turns that vendor on.
        ss.read_settings = lambda: {}
        os.environ.pop("HH_BYPASS_PROXY", None)
        kept = module_proxies("HH", "socks5://127.0.0.1:9050")
        if kept != {"http": "socks5h://127.0.0.1:9050", "https": "socks5h://127.0.0.1:9050"}:
            fail(f"bypass off must keep the campaign proxy: {kept!r}")
        if module_proxies("HH", "") is not None:
            fail("no proxy URL must stay direct without pretending a bypass happened")
        if ss.proxy_bypass("NOT_A_REAL_MODULE"):
            fail("an unknown module must stay on the proxy")
        ss.read_settings = lambda: {"HH_BYPASS_PROXY": 1}
        if module_proxies("HH", "socks5://127.0.0.1:9050") != {}:
            fail("a saved bypass must be an empty proxies dict")
        os.environ["HH_BYPASS_PROXY"] = "1"
        ss.read_settings = lambda: {"HH_BYPASS_PROXY": 0}
        if module_proxies("HH_ENABLED", "socks5://127.0.0.1:9050") == {}:
            fail("a saved 0 must beat an env pin of 1")
        client = hh_client.HHClient(mode="scrape", proxy_url="socks5://127.0.0.1:9050")
        # The saved 0 above is still in force, so the client keeps the proxy.
        if client.proxies == {}:
            fail("HH client must honour a saved bypass of 0")
        ss.read_settings = lambda: {"HH_BYPASS_PROXY": 1}
        direct = hh_client.HHClient(mode="scrape", proxy_url="socks5://127.0.0.1:9050")
        if direct.proxies != {}:
            fail(f"HH client must skip the proxy when its switch is on: {direct.proxies!r}")
    finally:
        ss.read_settings = original
        if saved_env is None:
            os.environ.pop("FLARE_ENABLED", None)
        else:
            os.environ["FLARE_ENABLED"] = saved_env
    print("module gate checks passed")


if __name__ == "__main__":
    main()
