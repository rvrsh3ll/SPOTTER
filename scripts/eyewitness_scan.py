#!/usr/bin/env python3
"""Run EyeWitness against a URL list and leave a normal output directory.

The Active tab sends web targets here. This does not fetch them itself
when the kill switch is on and no proxy is available. Upstream EyeWitness
applies --proxy-ip to its header collector only; Chromium still connects
directly. The scan is therefore wrapped in proxychains (proxy_dns) and
--proxy-ip is not passed, so the browser and the header fetch share one hop
and DNS is not resolved on the Docker resolver. Loopback stays off that
proxy so ChromeDriver can accept Selenium on 127.0.0.1.

Output is an EyeWitness multi-mode directory (Requests.csv, screens/).
The parser in eyewitness_parser reads that directory. Page source stays
on disk under the job and is not returned to the caller.
"""
from __future__ import annotations

import os
import re
import select
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from site_clone import kill_switch_block
from site_clone_dns import normalize_proxy, write_proxychains_conf

EYEWITNESS_PY = os.environ.get("EYEWITNESS_PY") or "/opt/eyewitness/Python/EyeWitness.py"
MAX_URLS = 80
DEFAULTS = {
    "timeout": 20,
    "threads": 2,
    "respect_opsec": True,
}


def normalize_options(options: dict[str, Any] | None) -> dict[str, Any]:
    src = options if isinstance(options, dict) else {}
    out = dict(DEFAULTS)
    try:
        timeout = int(src.get("timeout", out["timeout"]))
    except (TypeError, ValueError):
        timeout = out["timeout"]
    try:
        threads = int(src.get("threads", out["threads"]))
    except (TypeError, ValueError):
        threads = out["threads"]
    out["timeout"] = min(60, max(5, timeout))
    out["threads"] = min(4, max(1, threads))
    respect = src.get("respect_opsec", src.get("respectOpsec", True))
    if isinstance(respect, str):
        respect = respect.strip().lower() not in {"0", "false", "no", "off"}
    out["respect_opsec"] = bool(respect)
    return out


def _clean_url(value: str) -> str:
    raw = str(value or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    if not re.match(r"^https?://", raw, re.I):
        if re.match(r"^[\w.-]+\.[A-Za-z]{2,}(:\d+)?(/.*)?$", raw) and "@" not in raw:
            raw = "https://" + re.sub(r"^www\.", "", raw, flags=re.I)
        else:
            return ""
    if len(raw) > 500:
        return ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    if parsed.username or parsed.password:
        return ""
    return raw


def normalize_targets(values: Any, *, limit: int = MAX_URLS) -> list[str]:
    """HTTP(S) URLs and bare domains. Credentials, other schemes, and dupes drop."""
    if isinstance(values, str):
        parts = re.split(r"[\s,;]+", values)
    elif isinstance(values, (list, tuple)):
        parts = []
        for item in values:
            parts.extend(re.split(r"[\s,;]+", str(item or "")))
    else:
        parts = []
    out: list[str] = []
    seen: set[str] = set()
    cap = min(MAX_URLS, max(1, int(limit or MAX_URLS)))
    for part in parts:
        url = _clean_url(part)
        if not url:
            continue
        key = url.rstrip("/").lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
        if len(out) >= cap:
            break
    return out


def _user_agent(opsec: dict[str, Any] | None) -> str:
    if not isinstance(opsec, dict):
        return ""
    raw = str(opsec.get("user_agent") or "")
    raw = "".join(ch if ch >= " " else " " for ch in raw.replace("\r", " ").replace("\n", " "))
    raw = re.sub(r" {2,}", " ", raw).strip()
    return raw[:400]


def eyewitness_argv(
    python_path: str,
    urls_file: Path,
    out_dir: Path,
    options: dict[str, Any],
    user_agent: str = "",
    log_path: Path | None = None,
) -> list[str]:
    """EyeWitness multi mode. No --proxy-ip: Chromium would ignore it."""
    argv = [
        "python3", python_path,
        "--web",
        "-f", str(urls_file),
        "-d", str(out_dir),
        "--no-prompt",
        "--no-dns",
        "--timeout", str(options["timeout"]),
        "--threads", str(options["threads"]),
        "--max-retries", "0",
        "--width", "1366",
        "--height", "768",
    ]
    if log_path is not None:
        argv.extend(["--selenium-log-path", str(log_path)])
    if user_agent:
        argv.extend(["--user-agent", user_agent])
    return argv


def command_prefix(job_dir: Path, proxy: dict[str, Any] | None, respect: bool) -> tuple[list[str], str]:
    """proxychains prefix when OPSEC has a usable proxy. Otherwise a direct run."""
    if not respect:
        return [], "direct"
    flat = normalize_proxy(proxy if isinstance(proxy, dict) else None)
    if not flat:
        return [], "direct"
    conf = write_proxychains_conf(job_dir, flat)
    return ["proxychains4", "-q", "-f", str(conf)], "proxychains"


def _terminate(proc: subprocess.Popen, grace: float = 2.0) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (OSError, ProcessLookupError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _count_screens(out_dir: Path) -> int:
    screens = out_dir / "screens"
    if not screens.is_dir():
        return 0
    n = 0
    try:
        for name in os.listdir(screens):
            if name.lower().endswith(".png"):
                n += 1
    except OSError:
        return n
    return n


def _csv_missing_reason(log_text: str, fallback: str) -> str:
    """Name the ChromeDriver failure when the report was never written."""
    low = log_text.lower()
    if "can not connect to the service" in low and "chromedriver" in low:
        return fallback + ". ChromeDriver did not accept a connection on localhost"
    return fallback


def _tail(text: str, limit: int = 1500) -> str:
    text = text.replace("\x00", "")
    if len(text) <= limit:
        return text
    return text[-limit:]


def run_scan(
    urls: list[str],
    job_dir: Path,
    *,
    options: dict[str, Any] | None = None,
    opsec: dict[str, Any] | None = None,
    proxy: dict[str, Any] | None = None,
    kill_switch: bool = False,
    python_path: str | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
    on_proc: Callable[[subprocess.Popen], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run one EyeWitness list. Returns a public summary, never page bodies."""
    opts = normalize_options(options)
    targets = normalize_targets(urls)
    started = time.time()

    def _done(extra: dict[str, Any]) -> dict[str, Any]:
        base = {
            "ok": False,
            "url_count": len(targets),
            "screenshots": 0,
            "requests_csv": False,
            "elapsed_seconds": round(time.time() - started, 1),
            "options": opts,
            "warnings": [],
        }
        base.update(extra)
        return base

    blocked = kill_switch_block(
        proxy if isinstance(proxy, dict) else None,
        {"respect_opsec": opts["respect_opsec"]},
        kill_switch=kill_switch,
        opsec=opsec if isinstance(opsec, dict) else None,
    )
    if blocked:
        message = blocked.replace("Site Clone", "EyeWitness").replace("download", "scan")
        return _done({"error": message, "status": "failed"})
    if not targets:
        return _done({"error": "no http(s) URLs to scan", "status": "failed"})

    job_dir = Path(job_dir)
    job_dir.mkdir(parents=True, exist_ok=True)
    out_dir = job_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    urls_file = job_dir / "urls.txt"
    urls_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
    urls_file.chmod(0o600)

    try:
        prefix, via = command_prefix(job_dir, proxy, opts["respect_opsec"])
    except ValueError as exc:
        return _done({"error": str(exc)[:300], "status": "failed"})

    py = python_path or EYEWITNESS_PY
    if not Path(py).is_file():
        return _done({
            "error": "EyeWitness is not installed in the scanner container",
            "status": "failed",
            "via": via,
        })

    log_path = job_dir / "eyewitness.log"
    driver_log = job_dir / "chromedriver.log"
    argv = prefix + eyewitness_argv(
        py, urls_file, out_dir, opts, _user_agent(opsec), driver_log,
    )
    env = os.environ.copy()
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env.pop(key, None)
    env["DISPLAY"] = env.get("DISPLAY") or ":99"
    env["CHROME_HEADLESS"] = "1"
    env["CHROME_NO_SANDBOX"] = "1"

    budget = min(3600, opts["timeout"] * len(targets) + 90)
    try:
        proc = subprocess.Popen(
            argv, cwd=str(job_dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=env, start_new_session=True, bufsize=0,
        )
    except FileNotFoundError:
        missing = prefix[0] if prefix else "python3"
        return _done({"error": "%s is not installed in the scanner container" % missing, "status": "failed", "via": via})
    if on_proc:
        on_proc(proc)

    chunks: list[bytes] = []
    timed_out = False
    cancelled = False
    deadline = time.time() + budget
    captured = 0
    try:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        while proc.poll() is None:
            if cancel_check and cancel_check():
                cancelled = True
                _terminate(proc)
                break
            if time.time() > deadline:
                timed_out = True
                _terminate(proc)
                break
            ready, _, _ = select.select([fd], [], [], 1.0)
            if not ready:
                if progress_cb:
                    try:
                        progress_cb({
                            "stage": "scan", "done": captured, "total": len(targets), "via": via,
                        })
                    except KeyboardInterrupt:
                        cancelled = True
                        _terminate(proc)
                        break
                continue
            try:
                blob = os.read(fd, 65536)
            except OSError:
                blob = b""
            if not blob:
                continue
            chunks.append(blob)
            text = blob.decode("utf-8", "replace")
            captured += text.count("Captured screenshot")
            if progress_cb and "screenshot" in text.lower():
                try:
                    progress_cb({
                        "stage": "scan", "done": captured, "total": len(targets), "via": via,
                    })
                except KeyboardInterrupt:
                    cancelled = True
                    _terminate(proc)
                    break
        # Drain anything left after exit.
        if proc.stdout:
            while True:
                ready, _, _ = select.select([fd], [], [], 0.2)
                if not ready:
                    break
                try:
                    blob = os.read(fd, 65536)
                except OSError:
                    break
                if not blob:
                    break
                chunks.append(blob)
    finally:
        try:
            log_path.write_bytes(b"".join(chunks)[-200_000:])
        except OSError:
            pass

    screenshots = _count_screens(out_dir)
    has_csv = (out_dir / "Requests.csv").is_file()
    log_text = b"".join(chunks).decode("utf-8", "replace")
    if cancelled:
        status, err = "cancelled", "cancelled"
        ok = False
    elif timed_out and screenshots == 0 and not has_csv:
        status, err = "failed", _csv_missing_reason(
            log_text, "EyeWitness exceeded the time budget before it wrote a report",
        )
        ok = False
    elif proc.returncode not in (0, None) and not has_csv:
        status, err = "failed", _csv_missing_reason(
            log_text, "EyeWitness exited %s before it wrote Requests.csv" % proc.returncode,
        )
        ok = False
    elif not has_csv:
        status, err = "failed", _csv_missing_reason(
            log_text, "EyeWitness did not write Requests.csv",
        )
        ok = False
    else:
        status, err = "done", ""
        ok = True
    warnings: list[str] = []
    if via == "direct" and opts["respect_opsec"]:
        warnings.append("No campaign proxy is configured, so this scan connected directly.")
    if timed_out and status == "done":
        warnings.append("The time budget ended the scan before every URL finished.")
    return _done({
        "ok": ok,
        "status": status,
        "error": err,
        "screenshots": screenshots,
        "requests_csv": has_csv,
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "via": via,
        "warnings": warnings,
        "log_tail": _tail(log_text),
        "output_dir": "out",
    })
