#!/usr/bin/env python3
"""Run HTTrack with operator caps and the campaign OPSEC envelope, then analyze.

Intended to run inside the site-clone-api container (Debian + httrack), or
anywhere `httrack` is on PATH. Never prints secrets. Only http(s) start URLs
are accepted.

HTTrack flags used (see httrack --help). 3.49 does not take the next
argv token as the value of a short option: `httrack URL -r 2` mirrors a
second URL named "2". Numeric values are glued on (`-r2`, `--max-time=300`).
  -rN             max recursion depth
  -%eN            external depth (0 = stay on start host)
  -s0 / -s2       ignore / follow robots.txt
  -TN             I/O timeout seconds
  --max-time=N    overall job time
  -MN             max mirror size in bytes
  -#LN            max number of links (not --max-files, which is a byte cap)
  -F UA           User-Agent
  -P host:port    HTTP proxy (OPSEC off only; bookworm HTTrack 3.49.4
                  leaks HTTPS DNS/connect with -P, so OPSEC uses proxychains4)
  -%f             keep original filenames
SOCKS/TOR and OPSEC HTTP proxies are applied via proxychains4 with proxy_dns.
OPSEC DNS routing (per-job resolv.conf, DoH stub, fail-closed policy) lives in
site_clone_dns.py; see that module's docstring for the per-mode table.
"""
from __future__ import annotations

import json
import os
import re
import select
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from site_clone_analyze import analyze_clone_outputs
from site_clone_deobfuscate import deobfuscate_tree
from site_clone_dns import (
    filter_preflight_answers,
    normalize_proxy,
    plan_job_dns,
    preflight_resolve,
    probe_origin,
    public_dns,
    start_stub,
    stop_stub,
    write_proxychains_conf,
)
from site_clone_ocr import ocr_tree

DEFAULTS = {
    "max_depth": 2,
    "connect_timeout": 20,
    "max_time": 300,
    "max_bytes": 100 * 1024 * 1024,
    "max_files": 2000,
    "same_host": True,
    "robots": True,
    "include_images": True,
    "include_js": True,
    "include_css": True,
    "include_other": True,
    "external": "none",  # none | same_registrable | all
    "respect_opsec": True,
    "allow_docker_dns": False,
    "deobfuscate": True,
    "deobf_timeout": 180,
    "ocr": True,
    "ocr_timeout": 15,
    "ocr_max_images": 40,
    "ocr_max_image_bytes": 8 * 1024 * 1024,
    "ocr_max_pdf_pages": 5,
}

ALLOWED_SCHEMES = {"http", "https"}
SAFE_JOB = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
MAX_URL = 2048
# HTTrack 3.49.x exits immediately with "* User-agent length too long" when
# -F exceeds ~120 characters (some builds 128). The previous 256-char slice
# was still too long for typical OPSEC UAs.
HTTRACK_UA_MAX = 120
HTTRACK_SHORT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) "
    "Gecko/20100101 Firefox/128.0"
)


def sanitize_url(url: str) -> str:
    url = (url or "").strip()
    if not url or len(url) > MAX_URL:
        raise ValueError("URL is empty or too long")
    scheme_m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", url)
    if scheme_m and scheme_m.group(1).lower() not in ALLOWED_SCHEMES:
        raise ValueError("only http and https URLs can be cloned")
    if "://" not in url:
        url = "https://" + url
    p = urlparse(url)
    if p.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("only http and https URLs can be cloned")
    if not p.netloc or p.netloc.startswith("."):
        raise ValueError("URL has no host")
    host = p.hostname or ""
    # Block obviously local/metadata targets; operator can still clone a LAN
    # host if they use a real hostname.
    if host.lower() in {"169.254.169.254", "metadata.google.internal"}:
        raise ValueError("that host is not allowed")
    return p.geturl()


def _int(v: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


def _bool(v: Any, default: bool) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in {"1", "true", "yes", "on"}
    if v is None:
        return default
    return bool(v)


def normalize_options(opts: dict[str, Any] | None) -> dict[str, Any]:
    o = dict(DEFAULTS)
    src = opts or {}
    # Accept both snake_case (API) and camelCase (frontend).
    aliases = {
        "max_depth": ("maxDepth", "max_depth"),
        "connect_timeout": ("connectTimeout", "connect_timeout"),
        "max_time": ("maxTime", "max_time"),
        "max_bytes": ("maxBytes", "max_bytes"),
        "max_files": ("maxFiles", "max_files"),
        "same_host": ("sameHost", "same_host"),
        "robots": ("robots", "followRobots", "follow_robots"),
        "include_images": ("includeImages", "include_images"),
        "include_js": ("includeJs", "include_js"),
        "include_css": ("includeCss", "include_css"),
        "include_other": ("includeOther", "include_other"),
        "external": ("external",),
        "respect_opsec": ("respectOpsec", "respect_opsec"),
        "allow_docker_dns": ("allowDockerDns", "allow_docker_dns",
                             "allowDockerDNS"),
        "deobfuscate": ("deobfuscate", "deobfuscateJs", "deobfuscate_js",
                        "deobfuscateJavascript"),
        "deobf_timeout": ("deobfTimeout", "deobfuscateTimeout", "deobf_timeout",
                          "deobfuscate_timeout"),
        "ocr": ("ocr", "ocrImages", "ocr_images"),
        "ocr_timeout": ("ocrTimeout", "ocr_timeout"),
        "ocr_max_images": ("ocrMaxImages", "ocr_max_images"),
        "ocr_max_image_bytes": ("ocrMaxImageBytes", "ocr_max_image_bytes"),
        "ocr_max_pdf_pages": ("ocrMaxPdfPages", "ocr_max_pdf_pages"),
    }
    for key, names in aliases.items():
        for n in names:
            if n in src and src[n] is not None:
                o[key] = src[n]
                break
    o["max_depth"] = _int(o["max_depth"], 2, 0, 8)
    o["connect_timeout"] = _int(o["connect_timeout"], 20, 3, 120)
    o["max_time"] = _int(o["max_time"], 300, 15, 3600)
    o["max_bytes"] = _int(o["max_bytes"], DEFAULTS["max_bytes"], 1024 * 1024, 2 * 1024 * 1024 * 1024)
    o["max_files"] = _int(o["max_files"], 2000, 10, 20000)
    o["same_host"] = _bool(o["same_host"], True)
    o["robots"] = _bool(o["robots"], True)
    for k in ("include_images", "include_js", "include_css", "include_other",
              "respect_opsec", "deobfuscate", "ocr"):
        o[k] = _bool(o[k], True)
    o["allow_docker_dns"] = _bool(o["allow_docker_dns"], False)
    o["deobf_timeout"] = _int(o["deobf_timeout"], 180, 15, 1800)
    o["ocr_timeout"] = _int(o["ocr_timeout"], 15, 3, 120)
    o["ocr_max_images"] = _int(o["ocr_max_images"], 40, 1, 400)
    o["ocr_max_image_bytes"] = _int(
        o["ocr_max_image_bytes"], 8 * 1024 * 1024, 32_768, 64 * 1024 * 1024)
    o["ocr_max_pdf_pages"] = _int(o["ocr_max_pdf_pages"], 5, 1, 20)
    ext = str(o.get("external") or "none").lower().replace("-", "_")
    if ext not in {"none", "same_registrable", "all"}:
        ext = "none"
    o["external"] = ext
    return o


def _registrable(host: str) -> str:
    parts = (host or "").lower().rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def sanitize_httrack_ua(user_agent: str) -> tuple[str, str]:
    """Return (ua for HTTrack -F, warning or "").

    HTTrack 3.49.x rejects a User-Agent longer than HTTRACK_UA_MAX and
    writes "* User-agent length too long" to the log, then exits with no
    files. Control characters are stripped. When the OPSEC UA is too long
    a short browser-like UA is substituted (not mid-string truncated).
    """
    raw = (user_agent or "").replace("\r", " ").replace("\n", " ")
    raw = "".join(ch if ch >= " " else " " for ch in raw)
    raw = re.sub(r" {2,}", " ", raw).strip()
    if not raw:
        return "", ""
    if len(raw) <= HTTRACK_UA_MAX:
        return raw, ""
    short = HTTRACK_SHORT_UA
    warn = "OPSEC User-Agent truncated for HTTrack (%d→%d chars)" % (
        len(raw), len(short),
    )
    return short, warn


def collect_httrack_logs(job_dir: Path, mirror: Path | None = None) -> str:
    """Join captured stdout (job_dir/httrack.log) and HTTrack's own log files.

    HTTrack only writes mirror/hts-log.txt after a project starts. A
    start-up rejection (for example a too-long User-Agent) appears only
    in the stdout capture at the job root.
    """
    paths = [
        Path(job_dir) / "httrack.log",
        Path(job_dir) / "hts-log.txt",
    ]
    if mirror is not None:
        paths.extend([
            Path(mirror) / "hts-log.txt",
            Path(mirror) / "hts-err.txt",
        ])
    chunks: list[str] = []
    seen: set[str] = set()
    for path in paths:
        try:
            resolved = str(path.resolve())
        except OSError:
            resolved = str(path)
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if text.strip():
            chunks.append(text)
    return "\n".join(chunks)


_HTTRACK_NOISE = re.compile(
    r"^(?:"
    r"HTTrack\d|httrack\s|mirroring\s|Mirror launched|WARNING!|"
    r"It might be a good idea|Information, Warnings|"
    r"note:\s|such as username|do not share these|"
    r"\(httrack\s"
    r")",
    re.I,
)


def _useful_httrack_lines(text: str) -> list[str]:
    """Drop HTTrack's command echo and privacy banner. Keep real events."""
    lines = []
    for raw in (text or "").splitlines():
        ln = raw.strip()
        if not ln or _HTTRACK_NOISE.match(ln):
            continue
        low = ln.lower()
        if "sensitive information" in low or "bypassing security limits" in low:
            continue
        lines.append(ln[:240])
    return lines


def httrack_log_tail(text: str, max_lines: int = 8, max_chars: int = 500) -> str:
    lines = _useful_httrack_lines(text)
    if not lines:
        return ""
    tail = lines[-max_lines:]
    out = " | ".join(tail)
    if len(out) > max_chars:
        out = out[-max_chars:]
    return out.strip()


def _log_tail_is_only_the_cap(tail: str) -> bool:
    if not tail:
        return True
    for part in tail.split("|"):
        low = part.strip().lower()
        if not low:
            continue
        if "seconds passed" in low or "giving up" in low or "exit requested" in low:
            continue
        return False
    return True


def classify_httrack_failure(
    exit_code: int | None,
    timed_out: bool,
    log_text: str,
    used_proxy: bool = False,
) -> str:
    """Human-readable reason when HTTrack wrote no files, including a log tail."""
    low = (log_text or "").lower()
    tail = httrack_log_tail(log_text)
    stalled = bool(re.search(r"more than \d+ seconds passed|giving up", low))
    has_specific = bool(re.search(
        r"user-agent length too long|disallowed by robots|forbidden by robots|"
        r"\b403\b|access denied|connection refused|connect refused|"
        r"network is unreachable|no route to host|could not connect|"
        r"unable to connect|connect failed|unrecognized option|unknown option|"
        r"invalid option|certificate|handshake",
        low,
    ))
    # A proxy connect that never sends bytes looks like a clean max-time
    # give-up: no HTTP status, no per-link error, then our SIGKILL (-9).
    if (timed_out or stalled) and used_proxy and not has_specific:
        prefix = (
            "no data from the site via the SOCKS/TOR proxy before the time cap. "
            "The connection was accepted and then stalled. "
            "Pick another Tor exit country in Infrastructure and retry"
        )
    elif timed_out:
        prefix = "clone timed out or hit a cap"
    elif "user-agent length too long" in low:
        summary = (
            "HTTrack rejected the User-Agent as too long "
            "(limit is %d characters). SPOTTER substitutes a short browser "
            "User-Agent when the OPSEC UA exceeds that limit"
            % HTTRACK_UA_MAX
        )
        prefix = "HTTrack fetched no files: " + summary
    elif re.search(r"disallowed by robots|forbidden by robots", low):
        summary = (
            "the site disallowed this crawler in robots.txt. "
            "Uncheck Follow robots.txt and retry, or use an Infrastructure "
            "User-Agent the site allows"
        )
        prefix = "HTTrack fetched no files: " + summary
    elif re.search(r"\b403\b|access denied|forbidden", low):
        summary = (
            "the site returned HTTP 403. Try a different Infrastructure "
            "User-Agent, or the TOR/proxy exit may be blocked"
        )
        prefix = "HTTrack fetched no files: " + summary
    elif re.search(r"connection refused|connect refused", low):
        if used_proxy:
            summary = (
                "connection refused via the SOCKS/TOR proxy. Check that the "
                "tunnel or Tor client is running and the SOCKS port is up"
            )
        else:
            summary = "connection refused"
        prefix = "HTTrack fetched no files: " + summary
    elif re.search(
        r"network is unreachable|no route to host|could not connect|"
        r"unable to connect|connect failed",
        low,
    ):
        if used_proxy:
            summary = "could not connect through the SOCKS/TOR proxy"
        else:
            summary = "could not connect to the site"
        prefix = "HTTrack fetched no files: " + summary
    elif re.search(r"unrecognized option|unknown option|invalid option", low):
        prefix = "HTTrack fetched no files: HTTrack rejected a command-line option"
    elif re.search(r"ssl|certificate|handshake", low):
        prefix = "HTTrack fetched no files: TLS/SSL handshake failed"
    elif re.search(r"timed? ?out", low):
        prefix = "HTTrack fetched no files: the connection timed out"
    else:
        prefix = "HTTrack fetched no files"

    # -9 / -15 are the cap's own SIGKILL / SIGTERM, not an HTTrack crash.
    if exit_code not in (None, 0, -9, -15):
        prefix = prefix + " (exit %s)" % exit_code
    if tail and not _log_tail_is_only_the_cap(tail):
        prefix = prefix.rstrip(".") + ". Last log: " + tail
    return prefix[:800]


def build_httrack_argv(url: str, out_dir: Path, options: dict[str, Any],
                       user_agent: str = "", proxy: dict[str, Any] | None = None) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    # Short options must carry their value in the same argv element. A bare
    # number is another URL: the supercam.aero jobs mirrored "2", "20",
    # "104857600" and "0" and then sat on those sockets.
    argv = [
        "httrack", url,
        "-O", str(out_dir),
        "-r%s" % options["max_depth"],
        "-T%s" % options["connect_timeout"],
        "--max-time=%s" % options["max_time"],
        "-M%s" % options["max_bytes"],
        "-s2" if options["robots"] else "-s0",
        "-c8",
        "-q",
        "-%f",
        "--disable-security-limits",
        # --max-files is `mN`, the max byte length of a non-HTML file, not a
        # file count. -#L is the link cap. The loop below also enforces both.
        "-#L%s" % options["max_files"],
    ]

    if options["same_host"] and options["external"] == "none":
        argv += ["-%e0"]
    elif options["external"] == "same_registrable":
        host = urlparse(url).hostname or ""
        root = _registrable(host)
        if root:
            argv += ["-%e1", "+*." + root + "/*"]
        else:
            argv += ["-%e0"]
    else:
        argv += ["-%e1"]

    # Exclude classes the operator turned off. HTTrack filters are suffix-based.
    if not options["include_images"]:
        argv += ["-*.png", "-*.jpg", "-*.jpeg", "-*.gif", "-*.webp", "-*.svg", "-*.ico", "-*.bmp"]
    if not options["include_js"]:
        argv += ["-*.js", "-*.mjs", "-*.map"]
    if not options["include_css"]:
        argv += ["-*.css"]
    if not options["include_other"]:
        argv += ["-*.pdf", "-*.doc", "-*.docx", "-*.xls", "-*.xlsx", "-*.zip", "-*.mp4", "-*.mp3"]

    ua, _ua_warn = sanitize_httrack_ua(user_agent)
    if ua:
        argv += ["-F", ua]

    if proxy and proxy.get("host"):
        typ = str(proxy.get("type") or "http").lower()
        if typ in {"http", "https"}:
            auth = ""
            if proxy.get("username"):
                # HTTrack's -P is host:port; credentials go via http://user:pass@host:port
                # in some builds. Prefer the URL form when creds exist.
                user = str(proxy.get("username") or "")
                pw = str(proxy.get("password") or "")
                hostport = "%s:%s" % (proxy["host"], int(proxy.get("port") or 8080))
                argv += ["-P", ("%s:%s@%s" % (user, pw, hostport)) if user else hostport]
            else:
                argv += ["-P", "%s:%s" % (proxy["host"], int(proxy.get("port") or 8080))]
    return argv


def _socks_proxy(proxy: dict[str, Any] | None) -> dict[str, Any] | None:
    """Back-compat helper: flatten then keep SOCKS/TOR only."""
    flat = normalize_proxy(proxy)
    if flat and flat["type"] in {"socks5", "tor"}:
        return flat
    return None


def _write_proxychains_conf(job_dir: Path, proxy: dict[str, Any]) -> Path:
    return write_proxychains_conf(job_dir, normalize_proxy(proxy) or proxy)


def count_tree_files(root: Path) -> tuple[int, int]:
    n, b = 0, 0
    if not root.is_dir():
        return 0, 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "hts-cache"]
        for name in filenames:
            # hts-* is HTTrack's own log/cache. *.tmp is an unfinished
            # download; counting it makes a killed mirror look successful.
            if name.startswith("hts-") or name.endswith(".tmp"):
                continue
            p = Path(dirpath) / name
            try:
                st = p.stat()
            except OSError:
                continue
            n += 1
            b += st.st_size
    return n, b



def _public_ocr(ocr_meta: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "ok", "enabled", "available", "engine", "version", "lang",
        "files_considered", "files_ocrd", "pages_ocrd", "skipped",
        "timed_out", "truncated", "caps",
    )
    return {k: ocr_meta[k] for k in keys if k in ocr_meta}


def _analyze_job(
    url: str,
    job_dir: Path,
    mirror: Path,
    options: dict[str, Any],
    progress_cb: Any = None,
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    """Deobfuscate JS, OCR images, then analyze the raw and recovered trees."""
    warnings: list[str] = []
    deobf_dir = job_dir / "deobf"
    deobf_meta: dict[str, Any] = {
        "ok": True, "enabled": bool(options.get("deobfuscate")),
        "available": False, "tool": "webcrack", "version": "",
        "warnings": [],
    }
    if options.get("deobfuscate"):
        deobf_opts = dict(options)
        # Under OPSEC, webcrack must not have the container network. The
        # site-clone-deobf worker (network_mode: none) is required; if it is
        # not running the step is skipped (fail-closed) and analysis continues.
        deobf_opts["require_isolated_network"] = bool(options.get("respect_opsec"))
        deobf_opts["job_dir"] = str(job_dir)
        deobf_meta = deobfuscate_tree(mirror, deobf_dir, deobf_opts, progress_cb=progress_cb)
        warnings.extend(deobf_meta.get("warnings") or [])
    elif deobf_dir.exists():
        # A previous run may have left files; do not reuse them if the
        # operator turned deobfuscation off for this job.
        deobf_dir = None  # type: ignore[assignment]
    ocr_dir = job_dir / "ocr"
    ocr_meta: dict[str, Any] = {
        "ok": True, "enabled": bool(options.get("ocr")),
        "available": False, "engine": "tesseract", "version": "",
        "warnings": [],
    }
    if options.get("ocr"):
        ocr_meta = ocr_tree(mirror, ocr_dir, options, progress_cb=progress_cb)
        warnings.extend(ocr_meta.get("warnings") or [])
    elif ocr_dir.exists():
        # A previous run may have left text; do not mine it if OCR is off.
        ocr_dir = None  # type: ignore[assignment]
    report = analyze_clone_outputs(
        mirror,
        deobf_dir if options.get("deobfuscate") and deobf_dir and deobf_dir.is_dir() else None,
        url,
        deobf_meta if options.get("deobfuscate") else None,
        ocr_dir if options.get("ocr") and ocr_dir and ocr_dir.is_dir() else None,
    )
    report["deobfuscation"] = {k: deobf_meta.get(k) for k in (
        "ok", "enabled", "available", "tool", "version", "pinned",
        "files_considered", "files_deobfuscated", "files_unpacked",
        "sourcemaps_applied", "skipped", "timed_out", "isolated_network",
    ) if k in deobf_meta or k in {"ok", "enabled", "available", "tool", "version"}}
    report["ocr"] = _public_ocr(ocr_meta)
    report["warnings"] = warnings
    return report, deobf_meta, warnings


def _terminate_process_group(proc: subprocess.Popen, grace: float = 2.0) -> None:
    """Stop a start_new_session child. SIGTERM, then SIGKILL after grace."""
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


def _drain_stdout(stdout, chunks: list[bytes]) -> bool:
    """Read buffered stdout without blocking. True when the pipe is at EOF."""
    if stdout is None:
        return True
    fd = stdout.fileno()
    while True:
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            return False
        except OSError:
            return True
        if not chunk:
            return True
        chunks.append(chunk)


def _wait_clone_process(
    proc: subprocess.Popen,
    mirror: Path,
    options: dict[str, Any],
    started: float,
    progress_cb: Any,
    output_chunks: list[bytes],
    grace: float = 15.0,
    poll_seconds: float = 0.5,
    extra: dict[str, Any] | None = None,
) -> bool:
    """Wait for HTTrack. A silent pipe must not postpone the wall-clock kill.

    readline() blocks until a newline. After HTTrack logs "giving up" it can
    sit forever on a Tor socket and write nothing, so the deadline behind
    that read never runs. select() plus a non-blocking drain wakes on silence.
    Returns True when the job was stopped for time or size.
    """
    timed_out = False
    deadline = started + float(options["max_time"]) + grace
    stdout = proc.stdout
    eof = stdout is None
    if stdout is not None:
        os.set_blocking(stdout.fileno(), False)
    while True:
        if proc.poll() is not None:
            if not eof:
                _drain_stdout(stdout, output_chunks)
            break
        now = time.time()
        if now >= deadline:
            timed_out = True
            _terminate_process_group(proc)
            if not eof:
                _drain_stdout(stdout, output_chunks)
            break
        remaining = deadline - now
        if stdout is not None and not eof:
            wait = min(poll_seconds, max(0.05, remaining))
            ready, _, _ = select.select([stdout], [], [], wait)
            if ready:
                eof = _drain_stdout(stdout, output_chunks)
        else:
            time.sleep(min(poll_seconds, max(0.05, remaining)))
        files, nbytes = count_tree_files(mirror)
        if progress_cb:
            try:
                payload = {
                    "files": files, "bytes": nbytes,
                    "elapsed": int(time.time() - started),
                }
                if extra:
                    payload.update(extra)
                progress_cb(payload)
            except KeyboardInterrupt:
                _terminate_process_group(proc)
                raise
            except Exception:
                pass
        if files > options["max_files"] or nbytes > options["max_bytes"]:
            timed_out = True
            _terminate_process_group(proc)
            if not eof:
                _drain_stdout(stdout, output_chunks)
            break
    if proc.poll() is None:
        _terminate_process_group(proc)
    return timed_out


def kill_switch_block(
    proxy: dict[str, Any] | None,
    options: dict[str, Any] | None = None,
    *,
    kill_switch: bool = False,
    opsec: dict[str, Any] | None = None,
) -> str:
    """Empty when a clone may contact the target. Otherwise the refusal.

    Armed from the explicit flag or from opsec.kill_switch. The running
    site-clone API forwards the opsec object on every start, so a bind-mounted
    copy of this module enforces the switch without a new image.
    """
    armed = bool(kill_switch) or (
        isinstance(opsec, dict) and opsec.get("kill_switch") is True
    )
    if not armed:
        return ""
    opts = normalize_options(options)
    if not normalize_proxy(proxy if isinstance(proxy, dict) else None):
        return "Kill switch is on and no proxy is established"
    if not opts.get("respect_opsec"):
        return (
            "Kill switch is on. Site Clone requires Respect OPSEC so the "
            "download uses the proxy."
        )
    return ""


def call_log_row(
    tool: str, target: str, status: str, detail: str = "", via: str = "",
) -> dict[str, Any]:
    """One timestamped external call. No secrets and no response bodies."""
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": str(tool or "")[:40],
        "target": str(target or "")[:300],
        "status": str(status or "")[:32],
        "detail": str(detail or "")[:240],
        "via": str(via or "")[:80],
    }


def run_clone(
    url: str,
    job_dir: str | Path,
    options: dict[str, Any] | None = None,
    opsec: dict[str, Any] | None = None,
    proxy: dict[str, Any] | None = None,
    progress_cb: Any = None,
    kill_switch: bool = False,
) -> dict[str, Any]:
    """Execute HTTrack, analyze the tree, return a job result dict (no secrets)."""
    url = sanitize_url(url)
    calls: list[dict[str, Any]] = []

    def _log(tool: str, status: str, detail: str = "", via: str = "",
             target: str | None = None) -> None:
        calls.append(call_log_row(
            tool, url if target is None else target, status, detail, via,
        ))

    def _done(payload: dict[str, Any]) -> dict[str, Any]:
        out = dict(payload)
        out["call_log"] = list(calls)
        return out

    def _beat(payload: dict[str, Any]) -> None:
        if not progress_cb:
            return
        body = dict(payload)
        body["call_log"] = list(calls)
        try:
            progress_cb(body)
        except Exception:
            pass

    def _via(info: dict[str, Any] | None) -> str:
        if not isinstance(info, dict):
            return ""
        return str(info.get("label") or info.get("via") or "")

    options = normalize_options(options)
    blocked = kill_switch_block(proxy if isinstance(proxy, dict) else None, options,
                                kill_switch=kill_switch, opsec=opsec if isinstance(opsec, dict) else None)
    if blocked:
        _log("site-clone", "blocked", blocked, via="kill-switch")
        return _done({
            "ok": False,
            "blocked": True,
            "error": blocked,
            "url": url,
            "options": {k: options[k] for k in DEFAULTS},
        })
    job_dir = Path(job_dir)
    mirror = job_dir / "mirror"
    mirror.mkdir(parents=True, exist_ok=True)
    log_path = job_dir / "httrack.log"

    ua = ""
    ua_warn = ""
    if options["respect_opsec"] and opsec:
        ua, ua_warn = sanitize_httrack_ua(str(opsec.get("user_agent") or ""))

    httrack = shutil.which("httrack")
    pre_populated = mirror.exists() and any(mirror.iterdir())
    if not httrack:
        # Still analyze if a tree was pre-populated (unit tests, retries).
        # No live lookups happen, so the OPSEC DNS policy is not applied.
        if pre_populated:
            report, deobf_meta, warnings = _analyze_job(url, job_dir, mirror, options, progress_cb)
            return _done({
                "ok": True, "url": url, "skipped_httrack": True,
                "analysis": report, "deobfuscation": report.get("deobfuscation") or deobf_meta,
                "ocr": report.get("ocr") or {},
                "warnings": warnings,
                "options": {k: options[k] for k in DEFAULTS},
            })
        return _done({"ok": False, "error": "httrack is not installed in this container", "url": url})

    plan = plan_job_dns(url, job_dir, options, opsec, proxy)
    dns = public_dns(plan)
    _beat({"stage": "dns", "dns": dns})
    if not plan.get("ok"):
        _log("dns", "failed", plan.get("error") or "OPSEC DNS cannot be routed", via=_via(dns))
        return _done({
            "ok": False,
            "error": plan.get("error") or "OPSEC DNS cannot be routed",
            "url": url,
            "options": {k: options[k] for k in DEFAULTS},
            "dns": dns,
        })

    # Under OPSEC, HTTP proxies go through proxychains (proxy_dns), not HTTrack
    # -P: bookworm's HTTrack 3.49.4 still resolves and dials HTTPS origins itself.
    argv_proxy = plan.get("proxy") if plan.get("use_httrack_p") else None
    argv = build_httrack_argv(url, mirror, options, user_agent=ua, proxy=argv_proxy)

    env = os.environ.copy()
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("ALL_PROXY", None)
    env.pop("http_proxy", None)
    env.pop("https_proxy", None)
    env.pop("all_proxy", None)
    # Don't leak proxy credentials into the child environment beyond proxychains conf.

    stub_proc = None
    started = time.time()
    try:
        if plan.get("stub"):
            try:
                stub_proc = start_stub(plan["stub"], user_agent=ua)
            except RuntimeError as e:
                err = (
                    "OPSEC DNS cannot be routed: the local DoH/DNS stub failed to start "
                    "(%s). Enable Allow Docker DNS (leaks lookups) or fix the "
                    "configured resolvers."
                ) % (str(e)[:200],)
                dns = public_dns(plan, preflight_ok=False, preflight_error=str(e)[:240])
                _log("dns", "failed", str(e)[:240], via=_via(dns), target=str(plan.get("host") or url))
                return _done({
                    "ok": False, "error": err, "url": url,
                    "options": {k: options[k] for k in DEFAULTS},
                    "dns": dns,
                })

        ok_pf, answers, pf_err = preflight_resolve(plan.get("host") or "", plan.get("prefix") or [], env=env)
        published, bogus_err = filter_preflight_answers(
            answers, use_proxychains=bool(plan.get("use_proxychains")),
        )
        if bogus_err:
            # Non-proxychains path returned only multicast/reserved IPs.
            # proxychains-ng 224.0.0.0/8 stubs are filtered out, not errors.
            dns = public_dns(plan, answers=published, preflight_ok=False,
                             preflight_error=bogus_err)
            _log("dns-preflight", "failed", bogus_err, via=_via(dns),
                 target=str(plan.get("host") or url))
            _beat({"stage": "dns", "dns": dns, "files": 0, "bytes": 0,
                   "elapsed": int(time.time() - started)})
            return _done({
                "ok": False, "error": bogus_err, "url": url,
                "options": {k: options[k] for k in DEFAULTS},
                "dns": dns, "warnings": [ua_warn] if ua_warn else [],
            })
        dns = public_dns(plan, answers=published, preflight_ok=ok_pf, preflight_error=pf_err)
        _log(
            "dns-preflight",
            "done" if ok_pf else "failed",
            pf_err or (", ".join(published[:4]) if published else "no answers"),
            via=_via(dns),
            target=str(plan.get("host") or url),
        )
        _beat({"stage": "dns", "dns": dns, "files": 0, "bytes": 0,
               "elapsed": int(time.time() - started)})

        # Only the proxychains path needs this. There, a SOCKS connect that
        # then sends nothing looks live to HTTrack, so -T never fires and the
        # mirror waits out --max-time. Direct clones keep HTTrack's own timeout.
        if plan.get("use_proxychains"):
            _beat({"stage": "probe", "dns": dns, "files": 0, "bytes": 0,
                   "elapsed": int(time.time() - started)})
            probe_ok, probe_err = probe_origin(
                url, list(plan.get("prefix") or []),
                timeout=min(float(options["connect_timeout"]), 25.0),
                env=env, via=str(plan.get("via") or ""),
            )
            _log(
                "origin-probe",
                "done" if probe_ok else "failed",
                probe_err or "origin answered",
                via=_via(dns) or str(plan.get("via") or ""),
            )
        else:
            probe_ok, probe_err = True, ""
        if not probe_ok:
            warnings = [ua_warn] if ua_warn else []
            if pf_err:
                warnings.append("DNS preflight: " + pf_err)
            return _done({
                "ok": False, "error": probe_err, "url": url,
                "options": {k: options[k] for k in DEFAULTS},
                "dns": dns, "warnings": warnings,
                "files": 0, "bytes": 0,
                "elapsed_seconds": round(time.time() - started, 1),
            })

        cmd = list(plan.get("prefix") or []) + argv
        try:
            proc = subprocess.Popen(
                cmd, cwd=str(job_dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                env=env, start_new_session=True, bufsize=0,
            )
        except FileNotFoundError:
            _log("httrack", "failed", "httrack is not installed in this container", via=_via(dns))
            return _done({
                "ok": False, "error": "httrack is not installed in this container",
                "url": url, "dns": dns,
            })

        output_chunks: list[bytes] = []
        timed_out = False
        _log("httrack", "running", "mirror started", via=_via(dns))
        try:
            timed_out = _wait_clone_process(
                proc, mirror, options, started, progress_cb, output_chunks,
                extra={"dns": dns, "call_log": calls},
            )
        finally:
            try:
                log_path.write_bytes(b"".join(output_chunks)[-200_000:])
            except OSError:
                pass

        files, nbytes = count_tree_files(mirror)
        report, deobf_meta, warnings = _analyze_job(url, job_dir, mirror, options, progress_cb)
        warnings = list(warnings or [])
        if ua_warn:
            warnings.append(ua_warn)
        if pf_err:
            warnings.append("DNS preflight: " + pf_err)
        log_text = collect_httrack_logs(job_dir, mirror)
        log_tail = httrack_log_tail(log_text)
        used_proxy = bool(plan.get("use_proxychains") or plan.get("use_httrack_p"))
        if files > 0:
            err = None
        else:
            err = classify_httrack_failure(
                proc.returncode, timed_out, log_text, used_proxy=used_proxy,
            )
            # Also keep the last log lines in warnings so they stay visible
            # if a later step overwrites error, and on jobs that already
            # surface warnings on the card.
            if log_tail and log_tail not in err:
                warnings.append("HTTrack log: " + log_tail)
            elif log_tail and "Last log:" not in (err or ""):
                warnings.append("HTTrack log: " + log_tail)
        ht_status = "done" if files > 0 and not err and not timed_out else "failed"
        _log("httrack", ht_status, err or f"{files} files", via=_via(dns))
        return _done({
            "ok": report.get("ok", False) and files > 0,
            "url": url,
            "options": {k: options[k] for k in DEFAULTS},
            "exit_code": proc.returncode,
            "timed_out": timed_out,
            "files": files,
            "bytes": nbytes,
            "elapsed_seconds": round(time.time() - started, 1),
            "analysis": report,
            "deobfuscation": report.get("deobfuscation") or deobf_meta,
            "ocr": report.get("ocr") or {},
            "warnings": warnings,
            "dns": dns,
            "httrack_log_tail": log_tail or None,
            "error": err,
        })
    finally:
        if stub_proc is not None:
            stop_stub(stub_proc, plan.get("stub"))
