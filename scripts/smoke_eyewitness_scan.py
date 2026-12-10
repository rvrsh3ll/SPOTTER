#!/usr/bin/env python3
"""Offline checks for the Active-tab EyeWitness scanner. No browser, no network."""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import eyewitness_scan as ew

checks = 0
failures = 0


def ok(cond, label, extra=""):
    global checks, failures
    checks += 1
    if cond:
        print("  ok   ", label)
        return
    failures += 1
    print("  FAIL ", label, extra)


def main():
    urls = ew.normalize_targets([
        "https://vpn.example.com",
        "vpn.example.com",
        "http://203.0.113.9:8080",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://user:secret@vpn.example.com/admin",
        "not a url",
        "https://app.example.com/a",
    ])
    ok(urls[0] == "https://vpn.example.com", "https URL kept", urls)
    ok("http://203.0.113.9:8080" in urls, "non-default http port kept", urls)
    ok("https://app.example.com/a" in urls, "path kept", urls)
    ok(len(urls) == 3, "dupes, scripts, userinfo, and junk drop", urls)
    ok(urls[1] == "https://vpn.example.com" or "vpn.example.com" not in urls[1:],
       "a bare domain does not duplicate the https URL", urls)

    capped = ew.normalize_targets(["https://h%s.example.com" % i for i in range(100)])
    ok(len(capped) == 80, "the list stops at 80", len(capped))

    opts = ew.normalize_options({"timeout": 1, "threads": 99, "respectOpsec": "false"})
    ok(opts["timeout"] == 5 and opts["threads"] == 4 and opts["respect_opsec"] is False,
       "timeout, threads, and respect OPSEC are clamped", opts)

    argv = ew.eyewitness_argv("/opt/ew/EyeWitness.py", Path("urls.txt"), Path("out"), ew.normalize_options(None), "Test UA")
    joined = " ".join(argv)
    ok("--no-prompt" in argv and "--no-dns" in argv and "--web" in argv, "multi mode flags", joined)
    ok("--proxy-ip" not in joined and "--proxy-port" not in joined,
       "Chromium is not given EyeWitness proxy flags", joined)
    ok("--user-agent" in argv and "Test UA" in argv, "OPSEC user agent is passed", joined)
    ok("--threads" in argv and argv[argv.index("--threads") + 1] == "2", "default threads is 2", argv)

    blocked = ew.run_scan(
        ["https://example.com"], Path("/tmp/does-not-run"),
        options={"respect_opsec": False}, kill_switch=True,
        proxy={"type": "socks5", "host": "10.0.0.8", "port": 9050},
    )
    ok(blocked.get("status") == "failed" and "Respect OPSEC" in (blocked.get("error") or ""),
       "kill switch refuses a direct scan", blocked.get("error"))
    ok("secret" not in str(blocked), "a refusal does not echo a secret")

    no_proxy = ew.run_scan(
        ["https://example.com"], Path("/tmp/does-not-run"),
        options={"respect_opsec": True}, kill_switch=True, proxy={"enabled": False},
    )
    ok("no proxy" in (no_proxy.get("error") or "").lower(),
       "kill switch refuses a scan with no proxy", no_proxy.get("error"))

    with tempfile.TemporaryDirectory(prefix="spotter-ew-") as tmp:
        job = Path(tmp)
        missing = ew.run_scan(
            ["https://example.com", "javascript:alert(1)"],
            job,
            options={"respect_opsec": True, "timeout": 5, "threads": 1},
            proxy={"type": "socks5", "host": "10.0.0.8", "port": 9050},
            python_path=str(job / "missing.py"),
        )
        ok(missing.get("status") == "failed" and "not installed" in (missing.get("error") or ""),
           "a missing EyeWitness binary fails before a scan", missing.get("error"))
        conf = (job / "proxychains.conf").read_text(encoding="utf-8")
        ok("proxy_dns" in conf and "10.0.0.8" in conf and "9050" in conf,
           "OPSEC writes a remote-DNS proxychains hop", conf)
        ok("localnet 127.0.0.0/255.0.0.0" in conf and "localnet ::1/128" in conf,
           "proxychains leaves ChromeDriver's localhost port unproxied", conf)
        ok((job / "urls.txt").read_text(encoding="utf-8").strip() == "https://example.com",
           "only the cleaned URL is written", (job / "urls.txt").read_text(encoding="utf-8"))
        ok("page source" not in str(missing) and "out" not in (missing.get("log_tail") or "x"),
           "the missing-binary result has no page body")

    print("\n%s: %d/%d checks" % ("FAILED" if failures else "PASSED", checks - failures, checks))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
