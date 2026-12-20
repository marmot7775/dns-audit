"""
DNS Security Auditor - FastAPI Server
======================================
GET  /api/audit?domain=example.com   -- run full audit (JSON)
GET  /api/audit/stream?domain=...    -- audit progress (SSE)
GET  /api/audit/{domain}/pdf         -- download PDF report
GET  /api/ct?domain=...              -- the Certificate Transparency card, asked again
GET  /api/step-check?domain=...      -- is one change-set record live (keeps nothing)
GET  /api/domain-age?domain=...      -- when a domain was registered (RDAP), for the Header Decoder
POST /api/usage                      -- usage and visit notes from the sister tools and this site's pages
GET  /api/health                     -- health check (DNS resolution, running commit)
GET  /                               -- serve frontend
GET  /static/*                       -- serve static assets

Usage:
    uvicorn server:app --host 127.0.0.1 --port 8000

    One worker only. nginx terminates TLS in front of this and proxies to
    loopback. See the "Single worker guard" section below before adding
    --workers or WEB_CONCURRENCY.
"""

import asyncio
import contextlib
import functools
import hashlib
import json
import logging
import logging.handlers
import os
import re
import secrets
import sys
import threading
import time
import uuid

import anyio.to_thread
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlsplit

from fastapi import FastAPI, Query, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

import dns.resolver
import dns.exception

from audit_engine import AUDIT_THREAD_CEILING, SCOPE_CHECKS, resolve_scope, retry_ct_card, run_full_audit
from audit_engine import DNSSEC_PROBE_NAMESERVERS
from config import (
    LOG_DIR, LOG_LEVEL, CACHE_TTL, CACHE_MAX_SIZE,
    RATE_LIMIT_MAX, RATE_LIMIT_WINDOW, RATE_LIMIT_MAX_IPS,
    MAX_CONCURRENT_AUDITS, CORS_ORIGINS,
    DOMAIN_PATTERN, SELECTOR_PATTERN,
    TRUSTED_PROXY_IPS, BUILD_SHA, ENVIRONMENT,
)
from dns_tools import _DNSSEC_NAMESERVERS, AUDIT_UPSTREAMS, normalize_domain
import plan_records
import step_check
from ua_classify import is_bot, ua_summary
import rdap_age
try:
    from pdf_report import generate_pdf
except ImportError:
    generate_pdf = None  # type: ignore[assignment]


# ============================================================
# Logging
# ============================================================

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("dns-auditor")

# Rotating error log -- directory is configurable via LOG_DIR env var
_log_dir = Path(LOG_DIR)

# Audit logger (GDPR-safe -- no raw IP, no geolocation). Configured below once
# the log directory is known to exist.
audit_logger = logging.getLogger("dns-auditor.audit")
audit_logger.propagate = False  # don't double-log to root
audit_logger.setLevel(logging.INFO)

# When the audit log last took a line, and how many writes it refused since
# start. A failed write never raises: logging.Handler.emit catches it and
# hands it to handleError, which prints a traceback to stderr and moves on, so
# the try/except around audit_logger.info caught nothing and the log could go
# quiet for days with no line in errors.log. /api/health reports both, so a
# monitor can see a silent log from outside.
_audit_log_state = {"last_write": None, "write_errors": 0}
_audit_log_state_lock = threading.Lock()


class _AuditFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler that records successful writes and logs failures."""

    def emit(self, record):
        self._write_failed = False
        super().emit(record)
        if not self._write_failed:
            with _audit_log_state_lock:
                _audit_log_state["last_write"] = time.time()

    def handleError(self, record):
        self._write_failed = True
        err = sys.exc_info()[1]
        with _audit_log_state_lock:
            _audit_log_state["write_errors"] += 1
        # ERROR, so it reaches errors.log and the journal, not stderr alone.
        log.error("Audit log write failed: %s", str(err)[:200])


try:
    _log_dir.mkdir(parents=True, exist_ok=True)
    error_file_handler = logging.handlers.RotatingFileHandler(
        str(_log_dir / "errors.log"),
        maxBytes=10_000_000,  # 10MB
        backupCount=5,
    )
    error_file_handler.setLevel(logging.ERROR)
    error_file_handler.setFormatter(logging.Formatter(
        '%(asctime)s %(levelname)s %(message)s'
    ))
    log.addHandler(error_file_handler)

    # Audit log: rotating, JSON-lines. Uses the logger's internal lock for
    # thread safety. Note: with multiple uvicorn workers, RotatingFileHandler
    # can still race during rotation (both processes may rename). Acceptable
    # at this scale; use ConcurrentLogHandler if strict correctness is needed.
    audit_handler = _AuditFileHandler(
        str(_log_dir / "audit.log"),
        maxBytes=10_000_000,
        backupCount=10,
    )
    audit_handler.setLevel(logging.INFO)
    audit_handler.setFormatter(logging.Formatter("%(message)s"))
    audit_logger.addHandler(audit_handler)
except PermissionError:
    log.warning("Cannot create log directory %s -- file logging disabled", _log_dir)

# Which servers every audit queries (Doc 100). Logged here rather than in
# dns_tools, which is imported before logging is configured, so an INFO line
# there would be dropped.
log.info("Audit nameservers: %s", ", ".join(AUDIT_UPSTREAMS))
# AUDIT_NAMESERVERS does not reach these: the DNSSEC check and its bogus-zone
# probe always ask fixed public resolvers (README, privacy page).
log.info("DNSSEC resolvers (fixed): %s; bogus-zone probe: %s",
         ", ".join(_DNSSEC_NAMESERVERS), ", ".join(DNSSEC_PROBE_NAMESERVERS))


# Thread headroom (Doc 102). The audit pools can hold AUDIT_THREAD_CEILING
# threads, and systemd caps the unit at TasksMax, read here from the cgroup.
# Below the ceiling plus ~100 for uvicorn, anyio, the stream threads and
# sentry, enough overlapping traffic reaches the cap and every audit fails
# until a restart. A warning, not a refusal to start: the site still works
# until the cap is reached.
_THREAD_OVERHEAD = 100
_PIDS_MAX = Path("/sys/fs/cgroup/system.slice/dns-auditor.service/pids.max")


def _check_thread_headroom(pids_max_path: Path = _PIDS_MAX) -> Optional[int]:
    """Warn when the unit's task limit is below what the pools can reach.

    Returns the limit read, or None when there is no numeric limit to read
    (no such file off the droplet, or "max" for unlimited).
    """
    try:
        raw = pids_max_path.read_text().strip()
    except OSError:
        return None
    if not raw.isdigit():
        return None
    limit = int(raw)
    needed = AUDIT_THREAD_CEILING + _THREAD_OVERHEAD
    if limit < needed:
        log.warning(
            "TasksMax %d is below the audit thread ceiling %d plus %d overhead (%d): "
            "raise TasksMax in the unit file or audits fail with \"can't start new thread\"",
            limit, AUDIT_THREAD_CEILING, _THREAD_OVERHEAD, needed,
        )
    return limit


_check_thread_headroom()


# ============================================================
# Single worker guard
# ============================================================

# This app is single worker by design, and it has to stay that way. Every
# piece of coordination state in this module is a plain module-level global,
# private to one process:
#
#   _rate_limits    (line 398)   per-IP rate limit table
#   _active_audits  (line 402)   concurrency budget
#   _inflight       (line 415)   single-flight audit registry
#   _cache          (line 532)   audit result cache
#   _health_cache   (line 1202)  health probe memo
#
# A second worker gets its own copy of all five, so none of them are global
# any more: the per-IP limit multiplies by the worker count, so does the
# concurrency cap, the same audit runs once per worker because neither can
# see the other's _inflight dict, and the health probe stops deduplicating
# its DNS lookup. Nothing raises and nothing logs at request time, so the
# start-up check below is the only signal anyone gets. Scaling out means
# moving all five to shared storage first. See CLAUDE.md, "Single worker by
# design", and the comment above ExecStart in deploy/dns-auditor.service.

def _parse_worker_flag(argv) -> Optional[int]:
    """Pull a worker count out of a uvicorn or gunicorn argv, or return None."""
    for i, arg in enumerate(argv):
        if arg in ("--workers", "-w") and i + 1 < len(argv):
            try:
                return int(argv[i + 1])
            except ValueError:
                return None
        if arg.startswith("--workers="):
            try:
                return int(arg.split("=", 1)[1])
            except ValueError:
                return None
    return None


def _detect_worker_count():
    """Return (count, source) for the configured worker count, else (None, "").

    Three places the number can come from: this process's own argv, the
    supervisor's argv (uvicorn and gunicorn respawn workers with a rewritten
    command line, so under spawn the flag only survives in the parent), and
    WEB_CONCURRENCY, which both servers honour without any flag at all.
    """
    count = _parse_worker_flag(sys.argv)
    if count is not None:
        return count, "workers flag on the command line"

    try:
        with open("/proc/%d/cmdline" % os.getppid(), "rb") as fh:
            parent_argv = fh.read().decode("utf-8", "replace").split("\0")
        count = _parse_worker_flag(parent_argv)
        if count is not None:
            return count, "workers flag on the supervising process"
    except OSError:
        pass

    raw = os.getenv("WEB_CONCURRENCY")
    if raw:
        try:
            return int(raw), "WEB_CONCURRENCY"
        except ValueError:
            return None, ""
    return None, ""


def _warn_if_multiple_workers() -> None:
    """Shout at start-up if this process is one of several workers."""
    count, source = _detect_worker_count()
    if count is None or count <= 1:
        return
    log.error(
        "MULTI WORKER START DETECTED (%s: %s). This app is single worker by "
        "design and its limits are no longer being enforced. The rate limit "
        "table, the concurrency budget, the single flight audit registry, "
        "the result cache and the health cache are all per process globals, "
        "so every worker keeps a private copy. Each IP now gets %s times the "
        "intended requests per window, %s times MAX_CONCURRENT_AUDITS can "
        "run at once, identical audits run side by side instead of sharing "
        "one result, and the health probe stops deduplicating its DNS "
        "lookup. Nothing else will report any of this. Run one worker, or "
        "move all five to shared storage first. See CLAUDE.md, section "
        "Single worker by design.",
        source, count, count, count,
    )


_warn_if_multiple_workers()


# ============================================================
# Audit log (GDPR-safe -- no raw IP, no geolocation)
# ============================================================

# Per-process salt for the visitor id. Generated fresh at start-up and never
# written anywhere, so nobody holding the log can brute-force a hash back to
# an IP -- the salt does not outlive the process.
_VID_SALT = secrets.token_bytes(32)


def _vid_day() -> str:
    """UTC date the visitor id is bucketed into."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _visitor_id(request: Request, day: Optional[str] = None) -> str:
    """Daily-rotating, salted, non-reversible visitor id.

    sha256(process salt | UTC date | client IP | user agent), truncated to
    12 hex chars. The IP is read here, hashed, and dropped: it is never
    written to the log and never held anywhere else. The date in the hashed
    material means the same visitor hashes to something different tomorrow,
    so the log can tell one heavy user from twenty light ones within a day
    without following anyone across days.
    """
    ip = _get_client_ip(request)
    ua = request.headers.get("User-Agent", "")
    material = b"|".join([
        _VID_SALT,
        (day or _vid_day()).encode("utf-8"),
        ip.encode("utf-8", "replace"),
        ua.encode("utf-8", "replace"),
    ])
    return hashlib.sha256(material).hexdigest()[:12]


def _referer_host(request: Request) -> Optional[str]:
    """Host of the Referer header, or None if there is not one.

    Only the host is kept: a full referer URL can carry private path and
    query data. Absent header means the field is omitted entirely rather
    than written as null.
    """
    ref = request.headers.get("Referer")
    if not ref:
        return None
    try:
        host = urlsplit(ref.strip()).hostname
    except ValueError:
        return None
    return host[:100] if host else None


# Result error codes that mean something other than "the audit broke".
_STATUS_BY_ERROR = {"timeout": "timeout", "cancelled": "abandoned"}


def _audit_status(result):
    """Map an audit result onto its (status, error code) pair."""
    err = result.get("error") if isinstance(result, dict) else None
    if not err:
        return "ok", None
    return _STATUS_BY_ERROR.get(err, "error"), err


def _aprf_log_state(result) -> Optional[str]:
    """The APRF card's state for the log: none, published, ignored or
    unavailable. None when the card did not run (scope, or an error)."""
    if not isinstance(result, dict):
        return None
    for card in result.get("draft_standards") or []:
        if card.get("name") == "APRF":
            return card.get("aprf_state")
    return None


def _joined_status(shared):
    """(status, error code) for a request that joined another's audit.

    The leader marks a preflight refusal with _refused, because the codes
    alone cannot tell it apart: "timeout" is both a preflight code and the
    audit's own wall-clock error.
    """
    if shared.get("_refused"):
        return "refused", shared.get("error")
    return _audit_status(shared)


def _joined_busy_refusal(shared) -> bool:
    """True when the audit this request joined was refused as busy.

    No audit ran, the same as a busy refusal of the request itself, which
    writes no log line, so the follower writes none either. It used to log
    status "error", counting a busy refusal as a failed audit only when
    someone had joined it.
    """
    return shared.get("error") == "server_busy"


def _log_audit(request: Request, domain: str, scope: Optional[str],
               duration: float, checks: int, source: str = "web",
               status: str = "ok", error: Optional[str] = None,
               aprf: Optional[str] = None, cached: bool = False):
    """Write a GDPR-safe JSON-lines audit log entry.

    Logged: domain, timestamp, scope, duration, check count, outcome
            (status, plus an error code when the outcome is not "ok";
            "refused" with the preflight code when the domain was turned
            away before the checks ran, or with server_busy or
            rate_limited, at most one such line per address and kind a
            minute), browser and OS family, whether
            the caller is a bot, source (web/sse/pdf), a daily-rotating
            visitor hash, the referring host if one was sent, the APRF
            card's state (none, published, ignored, unavailable) when that
            check ran, and cached: true when no audit ran for this request
            (a cache hit, or a request that joined an audit in flight).
    NOT logged: the raw user-agent string, IP address, geolocation,
            cookies, referring URL path, personal data.

    The bot flag is derived from the full user agent before ua_summary()
    reduces it to coarse labels. That order is load-bearing: the labels do
    not carry enough to tell a crawler from a person, so deriving the flag
    afterwards would classify every future audit as a bot.

    Fields are only ever added, never renamed or removed: the existing log
    holds entries with none of status/error/vid/ref/bot, so no reader may
    assume any of them is present. The ua field is an exception in value
    only, not in name: entries written before this change hold a truncated
    raw string, entries written after hold "<browser> / <OS>".
    """
    ua_raw = request.headers.get("User-Agent", "")
    bot = is_bot(ua_raw)
    entry = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "domain": domain,
        "scope": scope or "complete",
        "duration_s": duration,
        "checks": checks,
        "ua": ua_summary(ua_raw),
        "bot": bot,
        "source": source,
        "status": status,
        "vid": _visitor_id(request),
    }
    if status != "ok" and error:
        entry["error"] = error
    # Per card status is not otherwise logged; this one is, so APRF adoption
    # can be counted later. Present only when the check ran.
    if aprf:
        entry["aprf"] = aprf
    # Present only when true, so every older line and every fresh audit reads
    # the same as before. A reader counting audits run skips these lines.
    if cached:
        entry["cached"] = True
    ref = _referer_host(request)
    if ref:
        entry["ref"] = ref
    try:
        audit_logger.info(json.dumps(entry))
    except Exception as e:
        log.error("Audit log write failed: %s", e)


# ============================================================
# Error reporting (Sentry)
# ============================================================

# Local variable names that hold a visitor's IP, user agent or referer in
# this codebase, plus the Starlette request and ASGI scope, whose reprs
# include every header. Sentry captures locals on every stack frame, and its
# own denylist knows none of these names.
_SENTRY_PII_VARS = [
    "client_ip", "ip", "ua", "ua_raw", "ref", "user_agent",
    "request", "scope", "headers",
]


def _sentry_before_send(event, hint):
    """Keep only what a stack trace needs from the request.

    The SDK scrubs some headers when send_default_pii is off, but not
    CF-Connecting-IP, True-Client-IP or User-Agent, which Cloudflare and
    browsers send on every request. Drop every header, cookie and env value
    instead of trying to list them all.

    The URL and query string go too. They hold the domain as typed, before
    normalize_domain: "alice@example.com" is audited as example.com but
    would reach Sentry whole. The route template (the event's transaction)
    and the normalized domain in the log message say what failed.
    """
    request = event.get("request")
    if request:
        event["request"] = {"method": request["method"]} if "method" in request else {}

    # Framework frames (Starlette, FastAPI, anyio) hold the ASGI scope and
    # the raw path under names no denylist can keep up with. Their locals
    # rarely help debug this app, so only this app's own frames keep theirs,
    # and those are scrubbed by name above.
    for exc in (event.get("exception") or {}).get("values") or []:
        for frame in (exc.get("stacktrace") or {}).get("frames") or []:
            if not frame.get("in_app"):
                frame.pop("vars", None)
    event.pop("user", None)
    return event


def _init_sentry() -> bool:
    """Start Sentry when SENTRY_DSN is set. Tests, CI and local runs leave it
    unset, and then nothing is sent anywhere."""
    dsn = os.getenv("SENTRY_DSN", "").strip()
    if not dsn:
        return False

    import sentry_sdk
    from sentry_sdk.integrations.logging import LoggingIntegration
    from sentry_sdk.scrubber import (
        DEFAULT_DENYLIST,
        DEFAULT_PII_DENYLIST,
        EventScrubber,
    )

    sentry_sdk.init(
        dsn=dsn,
        environment=ENVIRONMENT,
        release=BUILD_SHA,
        send_default_pii=False,
        event_scrubber=EventScrubber(
            denylist=DEFAULT_DENYLIST + DEFAULT_PII_DENYLIST + _SENTRY_PII_VARS,
            recursive=True,
        ),
        before_send=_sentry_before_send,
        # The audit handlers catch their exceptions and log.error them with
        # exc_info, so ERROR records are the events. No INFO breadcrumbs:
        # the "Audit requested" lines carry the client IP.
        integrations=[LoggingIntegration(level=None, event_level=logging.ERROR)],
        traces_sample_rate=None,
    )
    log.info("Sentry error reporting enabled (environment=%s, release=%s)",
             ENVIRONMENT, BUILD_SHA)
    return True


_init_sentry()


# ============================================================
# App
# ============================================================

@contextlib.asynccontextmanager
async def _lifespan(_app):
    """Run the per-IP table sweep for as long as the process serves."""
    sweeper = asyncio.create_task(_sweep_ip_tables_forever())
    try:
        yield
    finally:
        sweeper.cancel()


app = FastAPI(
    lifespan=_lifespan,
    title="dns-audit.com",
    description=(
        "Comprehensive DNS and email security auditing API. "
        "Checks DMARC, SPF, DKIM, MX, MTA-STS, TLS-RPT, BIMI, DNSSEC, CAA, DANE, Nameservers, and Certificate Transparency."
    ),
    version="2.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Accept"],
)


# ============================================================
# Security headers middleware
# ============================================================

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Headers this app owns.

    X-Frame-Options and Referrer-Policy are deliberately not here: nginx sets
    both, at server level and again inside the /static/ block, so it covers
    every route including the static files that are served straight from disk
    and never reach this process. Setting them here as well only put each one
    on the wire twice. Framing is still blocked from this side by the CSP's
    frame-ancestors 'none'.

    Strict-Transport-Security is not here either. It used to be gated on
    request.url.scheme == "https". That scheme comes from nginx's
    X-Forwarded-Proto through uvicorn's proxy headers (see _get_client_ip),
    so it says nothing about the visitor's connection to the edge. The HSTS
    header users actually receive comes from the edge. If this app ever needs
    to send its own, gate it on a config value, not on the scheme.
    """

    CSP = (
        "default-src 'self'; "
        "font-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "script-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = self.CSP
        path = request.url.path
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif any(path.endswith(ext) for ext in ('.css', '.js', '.png', '.jpg', '.svg', '.woff2', '.woff', '.ico')):
            response.headers["Cache-Control"] = "public, max-age=14400"  # 4 hours
        elif path in ('/', '/dmarcbis', '/dnssec', '/about'):
            response.headers["Cache-Control"] = "public, max-age=300"  # 5 minutes for HTML
        return response

app.add_middleware(SecurityHeadersMiddleware)


class HeadAsGetMiddleware:
    """Answer HEAD on a page the way GET answers it, without the body.

    The page routes are GET only, so HEAD got 405 Method Not Allowed, and
    link checkers, uptime monitors, SEO tools and some link preview fetchers
    that send HEAD first saw every page as broken. RFC 9110 section 9.3.2:
    HEAD is GET without the content. The /api/ paths are left alone: a HEAD
    there must not start an audit.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope["type"] != "http" or scope["method"] != "HEAD"
                or scope["path"].startswith("/api/")):
            return await self.app(scope, receive, send)

        async def send_without_body(message):
            if message["type"] == "http.response.body":
                message = {**message, "body": b""}
            await send(message)

        return await self.app({**scope, "method": "GET"}, receive, send_without_body)


# Added last, so it runs first: every other layer sees an ordinary GET.
app.add_middleware(HeadAsGetMiddleware)


# ============================================================
# Rate limiting (in-memory, per-IP)
# ============================================================

_rate_limits: dict = defaultdict(list)
_rate_lock = threading.Lock()
# Step checks count against their own allowance, same window. Walking a change
# set is one uncached lookup per step, and drawing those from the audit
# allowance used it up before the re-audit and the PDF the plan ends on.
_step_limits: dict = defaultdict(list)
STEP_CHECK_RATE_MAX = 30
_RATE_LIMIT_MAX_IPS = RATE_LIMIT_MAX_IPS

_active_audits = 0
_active_audits_lock = threading.Lock()

# Busy (503) and rate limited (429) refusals write an audit line, status
# "refused", but at most one per address and kind per rate window: a client
# sending as fast as it can writes one line a minute, not one per request.
# Keyed by address in memory only (never logged); _sweep_ip_tables drops a key
# once its window has passed, and the table is capped like the rate table.
_refusal_logged: dict = {}


def _should_log_refusal(client_ip: str, kind: str, now: Optional[float] = None) -> bool:
    if now is None:
        now = time.time()
    key = f"{client_ip}|{kind}"
    with _rate_lock:
        last = _refusal_logged.get(key)
        if last is not None and now - last < RATE_LIMIT_WINDOW:
            return False
        if last is None and len(_refusal_logged) >= _RATE_LIMIT_MAX_IPS:
            return False
        _refusal_logged[key] = now
        return True


def _log_refusal(request: Request, client_ip: str, raw_domain: str,
                 raw_scope: Optional[str], source: str, kind: str) -> None:
    """One audit line for a busy or rate limited refusal, throttled.

    The domain is logged only when it validates; anything else is logged as
    an empty string, so a refusal never writes raw user input."""
    if not _should_log_refusal(client_ip, kind):
        return
    try:
        domain = _validate_domain(raw_domain)
    except HTTPException:
        domain = ""
    try:
        scope = _validate_scope(raw_scope)
    except HTTPException:
        scope = None
    _log_audit(request, domain, scope, 0.0, 0, source=source,
               status="refused", error=kind)
_MAX_CONCURRENT_AUDITS = MAX_CONCURRENT_AUDITS

# Shared by /api/audit and /api/audit/stream, so a slow domain gets the same
# ceiling either way. Cloudflare's origin timeout is 100s; giving the audit
# itself the whole budget below that leaves it holding a concurrency slot
# for those extra seconds while the client has already been given up on.
AUDIT_WALL_CLOCK_BUDGET = 90

# Audits currently running, keyed on cache_key, each holding an asyncio.Future
# that resolves to the audit result. Share a link and five people can click
# inside the twenty seconds before the first audit populates the cache: all
# five used to miss, reserve a slot, and run the same 13 checks against the
# same nameservers. Now the first arrival runs it and the rest await the same
# future. Guarded by _active_audits_lock; no await happens while it is held.
# /api/audit and the PDF endpoint share this registry because they key on the
# same audit, so a PDF request can join a JSON audit already in flight.
# /api/audit/stream stays out: each client needs its own progress stream.
_inflight: Dict[str, "asyncio.Future"] = {}


def _join_or_lead(cache_key: str):
    """Return (future, is_leader) for this cache key.

    The leader must resolve the future exactly once, in a finally, and pop the
    key. Anything else leaves every follower waiting forever.
    """
    with _active_audits_lock:
        existing = _inflight.get(cache_key)
        if existing is not None:
            return existing, False
        future = asyncio.get_running_loop().create_future()
        _inflight[cache_key] = future
        return future, True


def _release_inflight(cache_key: str, future, payload: Optional[Dict]) -> None:
    """Hand the result to the followers and clear the key.

    Called from the leader's finally, so it also runs when the leader is
    cancelled mid-request or returns 503. A payload of None means the leader
    produced nothing usable, and the followers get a plain error rather than
    waiting on a future that will never resolve.
    """
    with _active_audits_lock:
        if _inflight.get(cache_key) is future:
            del _inflight[cache_key]
    if future.done():
        return
    if payload is None:
        payload = {
            "checks": [],
            
            "vendors": [],
            "error": "server_error",
            "error_message": "Audit could not complete. Please try again.",
        }
    future.set_result(payload)


def _get_client_ip(request: Request) -> str:
    """Get real client IP behind nginx reverse proxy.

    Trust chain: Client -> Cloudflare -> nginx -> uvicorn
    nginx sets X-Real-IP from the connecting Cloudflare edge IP's
    CF-Connecting-IP header. That's trustworthy when nginx (a configured
    TRUSTED_PROXY_IPS peer) is the direct TCP peer -- but uvicorn can also
    be started bound to 0.0.0.0, where the header comes straight from
    whoever connects and rotating it would bypass the rate limit entirely.
    Only honor X-Real-IP when the direct peer is a trusted proxy; otherwise
    use the peer address itself.
    Client-sent headers like CF-Connecting-IP and X-Forwarded-For
    are NOT trusted directly (trivially spoofable for rate limit bypass).

    uvicorn's proxy headers are ON. They are uvicorn's default, and the
    unit file names them explicitly with --forwarded-allow-ips 127.0.0.1.
    An earlier version of this docstring said they were off; they never
    were. With them on, uvicorn rewrites request.client.host from
    X-Forwarded-For before this function runs, but only for a connection
    from 127.0.0.1, and it takes the rightmost address that is not a
    trusted proxy. nginx appends $remote_addr, which real_ip has already set
    from CF-Connecting-IP, so that rightmost address is the visitor's real
    IP and anything a client puts in its own X-Forwarded-For sits to the
    left of it and is ignored. peer_ip is then the visitor, which is not in
    TRUSTED_PROXY_IPS, so the X-Real-IP branch is skipped and the same
    address comes back. A direct connection from anywhere but loopback gets
    no rewriting at all. tests/test_proxy_headers_trust.py pins both.

    Turning the headers off would not change the IP this returns (nginx's
    X-Real-IP carries the same address), but it would make request.url
    http, and Starlette's trailing-slash redirects would then send visitors
    to http:// URLs. Leave them on.
    """
    peer_ip = request.client.host if request.client else None
    real_ip = request.headers.get("X-Real-IP")
    if real_ip and peer_ip in TRUSTED_PROXY_IPS:
        return real_ip.strip()
    return peer_ip or "unknown"


def _check_rate_limit(client_ip: str) -> bool:
    """Return True if the request is allowed, False if rate-limited."""
    return _rate_allowed(_rate_limits, client_ip, RATE_LIMIT_MAX)


def _rate_allowed(table: dict, client_ip: str, limit: int) -> bool:
    """One request against one per-IP table. An address with nothing left
    inside the window is removed by _sweep_ip_tables, not only when that
    address calls again."""
    now = time.time()
    with _rate_lock:
        # Evict stale entries if dict grows too large
        if len(table) > _RATE_LIMIT_MAX_IPS:
            stale = [
                ip for ip, ts_list in table.items()
                if not ts_list or now - ts_list[-1] > RATE_LIMIT_WINDOW
            ]
            for ip in stale:
                table.pop(ip, None)
            # If still too large, drop the half with the oldest last-seen timestamps
            if len(table) > _RATE_LIMIT_MAX_IPS:
                sorted_ips = sorted(
                    table.items(),
                    key=lambda kv: max(kv[1]) if kv[1] else 0,
                )
                drop_count = len(table) // 2
                for ip, _ in sorted_ips[:drop_count]:
                    table.pop(ip, None)

        # Prune old timestamps
        timestamps = [
            ts for ts in table[client_ip]
            if now - ts < RATE_LIMIT_WINDOW
        ]
        if not timestamps:
            # Clean up empty entries instead of keeping them
            table.pop(client_ip, None)
            table[client_ip] = [now]
            return True
        if len(timestamps) >= limit:
            table[client_ip] = timestamps
            return False
        timestamps.append(now)
        table[client_ip] = timestamps
    return True


def _step_check_allowed(client_ip: str) -> bool:
    """The step check's own allowance, so it never spends the audit's."""
    return _rate_allowed(_step_limits, client_ip, STEP_CHECK_RATE_MAX)


# ============================================================
# Simple in-memory cache (TTL-based)
# ============================================================

_cache: dict = {}
_cache_lock = threading.Lock()

# One number for two rules. A result whose essential lookups did not complete
# is kept this long, not CACHE_TTL, so "Run the audit again" is not answered
# with the same Not checked cards for five minutes. And a rerun the visitor
# asks for (fresh=1) gets a new audit once the cached result is this old.
# Younger than this, the cached result is served and marked cached, so the
# flag cannot be used to audit one domain over and over; every such request
# still spends a rate limit slot and takes a concurrency slot like any other.
CACHE_SHORT_TTL = 30

# The cards the summary is built on. One of these Not checked means the
# result says little; an optional lookup that did not answer (Certificate
# Transparency is the usual one) does not shorten the cache.
_ESSENTIAL_CARDS = {"DMARC", "SPF", "DKIM", "MX Records", "Nameservers"}


def _result_is_incomplete(result: dict) -> bool:
    # "not_enumerable" is DKIM with no selector found: the lookups finished
    # and a rerun would say the same, so it is not incomplete.
    return any(c.get("name") in _ESSENTIAL_CARDS and c.get("status") == "unavailable"
               and c.get("unavailable_kind") != "not_enumerable"
               for c in result.get("checks") or [])


def _get_cached(cache_key: str, fresh: bool = False) -> Optional[dict]:
    """The cached result, or None.

    fresh is the visitor asking for a rerun: an entry at least
    CACHE_SHORT_TTL old is passed over (and left for other readers until the
    new result replaces it), a younger one is served.
    """
    with _cache_lock:
        entry = _cache.get(cache_key)
        age = time.time() - entry["ts"] if entry else 0
        if entry and age < entry.get("ttl", CACHE_TTL):
            if fresh and age >= CACHE_SHORT_TTL:
                return None
            return entry["data"]
        # Expired -- clean up
        if entry:
            del _cache[cache_key]
    return None


def _store_result(cache_key: str, result: dict) -> None:
    """Cache a finished audit. An error is never cached (it may be
    transient), and an incomplete result only briefly."""
    if not isinstance(result, dict) or result.get("error"):
        return
    _set_cached(cache_key, result,
                ttl=CACHE_SHORT_TTL if _result_is_incomplete(result) else CACHE_TTL)


def _drop_cached_ct_unavailable(domain: str) -> None:
    """Forget this domain's cached audits whose Certificate Transparency card
    is Not checked. Called once a retry has an answer, so a reload and the
    PDF run again (the answer is in the engine's CT cache) and agree with
    the page, summary and plan included."""
    with _cache_lock:
        for key in [k for k in _cache if k.startswith(domain + ":")]:
            checks = _cache[key]["data"].get("checks") or []
            if any(c.get("name") == "Certificate Transparency"
                   and c.get("status") == "unavailable" for c in checks):
                del _cache[key]


def _set_cached(cache_key: str, data: dict, ttl: int = CACHE_TTL):
    with _cache_lock:
        _cache[cache_key] = {"data": data, "ts": time.time(), "ttl": ttl}
        # Evict oldest entries if cache grows too large
        if len(_cache) > CACHE_MAX_SIZE:
            oldest_keys = sorted(_cache, key=lambda k: _cache[k]["ts"])[:100]
            for key in oldest_keys:
                _cache.pop(key, None)


# ============================================================
# Domain validation
# ============================================================





def _validate_domain(domain: str) -> str:
    """Normalize and validate a domain string.

    Handles URLs, email addresses, trailing dots, ports, and IDN domains.
    """
    if not domain:
        raise HTTPException(status_code=400, detail="Domain parameter is required")

    d = normalize_domain(domain)

    if not d:
        raise HTTPException(status_code=400, detail="Invalid domain")

    # Length check before regex: caps regex CPU on pathological-length input.
    if len(d) > 253:
        raise HTTPException(status_code=400, detail="Domain name too long")

    if not DOMAIN_PATTERN.match(d):
        raise HTTPException(
            status_code=400,
            detail=f"'{d}' does not look like a valid domain name",
        )

    return d


def _validate_selector(selector: Optional[str], domain: str) -> Optional[str]:
    """Trim a DKIM selector and refuse one DNS cannot look up.

    Trimmed before validating: validating the trimmed value while caching
    and resolving the raw one lets "%20google" pass, poison its own cache
    key, and look up " google._domainkey.example.com". The name queried is
    <selector>._domainkey.<domain>, which has to fit in 253 characters too;
    a selector that passes SELECTOR_PATTERN alone could make a name dnspython
    refuses (NameTooLong), and the card then said "not found" in red.

    Lowercased too: DNS names are case insensitive and the audit gives the
    same card for any case, so google, Google and GOOGLE share one cache key
    and one in-flight audit instead of running three.
    """
    selector = selector.strip().lower() if selector else None
    if selector and not SELECTOR_PATTERN.match(selector):
        raise HTTPException(status_code=400, detail="Invalid DKIM selector. Use letters, digits, hyphens and underscores, with periods between parts.")
    if selector and len(selector) + len("._domainkey.") + len(domain) > 253:
        raise HTTPException(status_code=400, detail="Invalid DKIM selector: the full name would be longer than 253 characters.")
    return selector


def _validate_scope(scope: Optional[str]) -> Optional[str]:
    """Validate scope parameter. Returns None for default (complete).

    Legacy keys (Doc 103) come back as the scope they map to, so the cache
    key, the log and the result all carry the new key."""
    if not scope:
        return None
    try:
        return resolve_scope(scope.strip().lower())
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid scope '{scope}'. Valid scopes: {', '.join(SCOPE_CHECKS)}",
        )


# Preflight resolver, built once from the resolv.conf configuration dns_tools
# read at import, like every other resolver in the process.
from dns_tools import get_uncached_resolver
_preflight_resolver = get_uncached_resolver(5, lifetime=3)


def _dangling_alias_target(error: dns.resolver.NXDOMAIN, domain: str) -> Optional[str]:
    """The name a CNAME at `domain` points to, when the NXDOMAIN is the
    target's and not the domain's own. None for a plain NXDOMAIN, and for
    one raised without the responses dnspython's resolver attaches."""
    try:
        target = str(error.canonical_name).rstrip(".").lower()
    except Exception:
        return None
    if not target or target == domain.rstrip(".").lower():
        return None
    return target if DOMAIN_PATTERN.match(target) else None


def _preflight_dns_check(domain: str) -> Optional[Dict]:
    """Quick DNS existence check before running the full audit.

    Returns an error dict if the domain is clearly unreachable,
    or None if it looks OK (or ambiguous) and the audit should proceed.
    """
    _err_base = {
        "domain": domain,
        "checks": [],
        
    }
    try:
        try:
            _preflight_resolver.resolve(domain, "SOA")
        except dns.resolver.NoAnswer:
            _preflight_resolver.resolve(domain, "NS")
    except dns.resolver.NXDOMAIN as e:
        target = _dangling_alias_target(e, domain)
        if target:
            # The name itself is published: it is a CNAME whose target is
            # gone. "Does not exist, check the spelling" sent the reader to
            # look for a typo that is not there.
            return {
                **_err_base,
                "error": "domain_not_found",
                "error_message": (
                    f"'{domain}' is an alias (CNAME) for '{target}', and that name does not "
                    "exist in DNS. The alias points at nothing, so there is nothing to audit. "
                    "Fix or remove the CNAME at your DNS host, or audit the parent domain."
                ),
            }
        return {
            **_err_base,
            "error": "domain_not_found",
            "error_message": "This domain does not exist in DNS. Verify the spelling and try again.",
        }
    except dns.resolver.NoNameservers:
        return {
            **_err_base,
            "error": "dns_broken",
            "error_message": (
                f"The DNS servers for '{domain}' returned an error (SERVFAIL or REFUSED). "
                "The nameservers may be misconfigured or temporarily unreachable. "
                "Try again in a few minutes."
            ),
        }
    except dns.exception.Timeout:
        return {
            **_err_base,
            "error": "timeout",
            "error_message": (
                f"DNS queries for '{domain}' timed out. The nameservers may be "
                "slow or unreachable. Try again in a few minutes."
            ),
        }
    except dns.exception.DNSException:
        pass  # Ambiguous, let the full audit try
    return None


# ============================================================
# API Endpoint
# ============================================================

@app.get("/api/audit", tags=["Audit"])
async def audit_domain(
    request: Request,
    domain: str = Query(..., description="Domain to audit (e.g., example.com)"),
    selector: Optional[str] = Query(None, description="DKIM selector (e.g., google, s1)"),
    scope: Optional[str] = Query(None, description="Audit scope: deliverability, senders, email_security, complete (legacy keys still accepted)"),
    fresh: bool = Query(False, description="Ask for a new run rather than the cached result. Honoured once the cached result is 30 seconds old."),
):
    """
    Run a comprehensive DNS and email security audit.

    Returns:
    - Per-check pass/warn/fail status with priority fixes
    - Individual check results (DMARC, SPF, DKIM, MX, MTA-STS, TLS-RPT, BIMI, DNSSEC, CAA, DANE, Nameservers, CT)
    - Priority fixes
    - Detected email vendors
    """
    # Rate limiting
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip):
        _log_refusal(request, client_ip, domain, scope, "web", "rate_limited")
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please wait a minute before trying again."},
            headers={"Retry-After": str(RATE_LIMIT_WINDOW)},
        )

    domain = _validate_domain(domain)
    scope = _validate_scope(scope)
    # Normalize before validating. Validating the trimmed value while caching
    # and resolving the raw one lets "%20google" pass, poison its own cache
    # key, and look up " google._domainkey.example.com".
    selector = _validate_selector(selector, domain)
    request_id = str(uuid.uuid4())
    log.info("Audit requested: %s (scope=%s, rid=%s)", domain, scope or "complete", request_id)
    req_start = time.time()

    cache_key = f"{domain}:{selector or ''}:{scope or 'complete'}"

    # Check cache. fresh=1 passes over an entry only once it is
    # CACHE_SHORT_TTL old; see the comment on that constant.
    cached = _get_cached(cache_key, fresh=fresh)
    if cached:
        log.info("Cache hit: %s (rid=%s)", domain, request_id)
        # No audit ran, so the line says cached and carries no aprf: an
        # adoption count over aprf counts audits, not answers.
        log_status, log_error = _audit_status(cached)
        _log_audit(request, domain, scope, round(time.time() - req_start, 2),
                   len(cached.get("checks", [])), source="web",
                   status=log_status, error=log_error, cached=True)
        cached_with_rid = {**cached, "request_id": request_id, "cached": True}
        return JSONResponse(content=cached_with_rid)

    # Join an identical audit already running, rather than starting a second
    # one. A follower does no work, so it takes no concurrency slot.
    _audit_future, _is_leader = _join_or_lead(cache_key)
    if not _is_leader:
        log.info("Coalesced onto in-flight audit: %s (rid=%s)", domain, request_id)
        # shield: awaiting a Future directly propagates the awaiting task's
        # cancellation into the Future itself, so one follower giving up would
        # otherwise cancel the shared result for the leader and every other
        # follower.
        shared = await asyncio.shield(_audit_future)
        log_status, log_error = _joined_status(shared)
        if not _joined_busy_refusal(shared):
            _log_audit(request, domain, scope, round(time.time() - req_start, 2),
                       len(shared.get("checks", [])), source="web",
                       status=log_status, error=log_error, cached=True)
        # The leader can exit without a result: it returns 503 when the
        # concurrency budget is full, before _payload is ever set. Followers
        # then received the generic error dict with HTTP 200, telling them the
        # audit failed rather than that the server was busy and worth a retry.
        #
        # Read, never pop. _release_inflight resolves the future once and every
        # follower awaits that one dict object, so popping here served the first
        # follower its 503 and left every other follower reading the default
        # 200: an empty checks list under a success code, which renders as a
        # completed audit that found nothing. That is worse than the error it
        # replaced. The key is filtered out of the success body instead, so an
        # internal field never reaches a client.
        _status = shared.get("_http_status", 200)
        if _status != 200:
            return JSONResponse(
                status_code=_status,
                content={"detail": shared.get("error_message", "Audit failed")},
                headers={"Retry-After": "5"} if _status == 503 else None,
            )
        return JSONResponse(content={
            **{k: v for k, v in shared.items() if k not in ("_http_status", "_refused")},
            "request_id": request_id,
            "coalesced": True,
        })

    # Reserve a concurrent-audit slot atomically (DoS protection).
    # Shared with /api/audit/stream: both endpoints invoke the same
    # expensive run_full_audit(), so they draw from one global budget
    # rather than /api/audit being unbounded.
    global _active_audits
    _payload = None
    try:
        with _active_audits_lock:
            if _active_audits >= _MAX_CONCURRENT_AUDITS:
                # Hand the followers the same answer, not the generic
                # "Audit could not complete" that _release_inflight substitutes
                # for a missing payload. Busy is retryable; failed is not.
                _payload = {
                    "checks": [], "vendors": [],
                    "error": "server_busy",
                    "error_message": "Server is busy. Please try again in a moment.",
                    "_http_status": 503,
                }
                _log_refusal(request, client_ip, domain, scope, "web", "server_busy")
                return JSONResponse(
                    status_code=503,
                    content={"detail": "Server is busy. Please try again in a moment."},
                    headers={"Retry-After": "5"},
                )
            _active_audits += 1

        # Run audit (offloaded -- this is fully synchronous and would otherwise
        # block the event loop, stalling every other request on this worker).
        start = time.time()
        # The engine's own budgets sum far higher than this across a full
        # audit (six serial per-check timeouts, the Phase 2 batch,
        # fingerprinting, subdomain probing), so without this the request
        # could hold its slot well past the SSE endpoint's 90s cap on the
        # same domain -- and past Cloudflare's 100s origin timeout, meaning
        # the browser gets a 524 while this held the slot open regardless.
        audit_deadline = time.monotonic() + AUDIT_WALL_CLOCK_BUDGET
        try:
            # Pre-flight DNS check (offloaded -- this does blocking socket I/O).
            # It runs inside the reservation so a domain whose nameservers
            # blackhole traffic is bounded by the audit budget instead of tying
            # up an anyio thread that plain page loads draw from too.
            preflight_err = await anyio.to_thread.run_sync(_preflight_dns_check, domain)
            if preflight_err:
                log.info("Preflight failed for %s: %s", domain, preflight_err.get("error"))
                _log_audit(request, domain, scope, round(time.time() - start, 2), 0,
                           source="web", status="refused", error=preflight_err.get("error"))
                # Followers log their own line, refused too; the marker is
                # filtered out of what they send back.
                _payload = {**preflight_err, "_refused": True}
                return JSONResponse(content=preflight_err)

            try:
                result = await anyio.to_thread.run_sync(
                    functools.partial(run_full_audit, domain, dkim_selector=selector, scope=scope,
                                      deadline=audit_deadline)
                )
            except Exception as e:
                log.error("Audit failed for %s: %s", domain, str(e)[:200], exc_info=True)
                result = {
                    "domain": domain,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "checks": [],
                    
                    "vendors": [],
                    "error": "server_error",
                    "error_message": "Audit could not complete. Please try again.",
                }
        finally:
            with _active_audits_lock:
                _active_audits -= 1

        elapsed = round(time.time() - start, 2)
        log.info("Audit complete: %s -- %.2fs (rid=%s)", domain, elapsed, request_id)

        # Audit log (GDPR-safe). A failed audit must not read as ordinary
        # healthy usage: the outcome is carried on the entry itself.
        log_status, log_error = _audit_status(result)
        _log_audit(request, domain, scope,
                   elapsed, len(result.get("checks", [])), source="web",
                   status=log_status, error=log_error,
                   aprf=_aprf_log_state(result))

        # Cache result (errors are skipped, an incomplete result is kept briefly)
        _store_result(cache_key, result)

        result["request_id"] = request_id
        _payload = result
        return JSONResponse(content=result)
    finally:
        # Runs on every path out, including the 503 and a cancelled request,
        # so a follower is never left waiting on a future nobody resolves.
        _release_inflight(cache_key, _audit_future, _payload)


# ============================================================
# SSE Streaming Endpoint
# ============================================================

@app.get("/api/audit/stream", tags=["Audit"])
async def audit_stream(
    request: Request,
    domain: str = Query(..., description="Domain to audit"),
    selector: Optional[str] = Query(None, description="DKIM selector"),
    scope: Optional[str] = Query(None, description="Audit scope: deliverability, senders, email_security, complete (legacy keys still accepted)"),
    fresh: bool = Query(False, description="Ask for a new run rather than the cached result. Honoured once the cached result is 30 seconds old."),
):
    """Stream audit progress via Server-Sent Events."""
    global _active_audits
    client_ip = _get_client_ip(request)

    # Capacity peek BEFORE rate-limit check: if the server is at the concurrent
    # cap, reject without consuming a per-IP rate-limit slot. Otherwise an
    # attacker who pins the cap can drain rate-limit slots faster than honest
    # users. The actual reservation is still atomic below.
    if _active_audits >= _MAX_CONCURRENT_AUDITS:
        _log_refusal(request, client_ip, domain, scope, "sse", "server_busy")

        async def _busy_error():
            yield f"data: {json.dumps({'error': 'Server is busy. Please try again in a moment.'})}\n\n"
        return StreamingResponse(_busy_error(), media_type="text/event-stream")

    if not _check_rate_limit(client_ip):
        _log_refusal(request, client_ip, domain, scope, "sse", "rate_limited")

        async def _rate_error():
            yield f"data: {json.dumps({'error': 'Rate limit exceeded. Please wait a minute before trying again.'})}\n\n"
        return StreamingResponse(_rate_error(), media_type="text/event-stream")

    domain = _validate_domain(domain)
    scope = _validate_scope(scope)
    # Normalize before validating. Validating the trimmed value while caching
    # and resolving the raw one lets "%20google" pass, poison its own cache
    # key, and look up " google._domainkey.example.com".
    selector = _validate_selector(selector, domain)
    request_id = str(uuid.uuid4())
    log.info("SSE audit requested: %s (scope=%s, rid=%s)", domain, scope or "complete", request_id)
    req_start = time.time()

    cache_key = f"{domain}:{selector or ''}:{scope or 'complete'}"

    # Check cache -- if cached, send result immediately
    cached = _get_cached(cache_key, fresh=fresh)
    if cached:
        log.info("SSE cache hit: %s (rid=%s)", domain, request_id)
        log_status, log_error = _audit_status(cached)
        _log_audit(request, domain, scope, round(time.time() - req_start, 2),
                   len(cached.get("checks", [])), source="sse",
                   status=log_status, error=log_error, cached=True)
        async def _cached_stream():
            cached_result = {**cached, "request_id": request_id}
            yield f"data: {json.dumps({'done': True, 'result': cached_result, 'cached': True, 'request_id': request_id})}\n\n"
        return StreamingResponse(_cached_stream(), media_type="text/event-stream")

    # Reserve a concurrent-audit slot atomically (DoS protection)
    with _active_audits_lock:
        if _active_audits >= _MAX_CONCURRENT_AUDITS:
            async def _busy_error():
                yield f"data: {json.dumps({'error': 'Server is busy. Please try again in a moment.'})}\n\n"
            return StreamingResponse(_busy_error(), media_type="text/event-stream")
        _active_audits += 1

    # Everything from here to the StreamingResponse return has to release the
    # slot on failure. The normal release lives in _event_stream's finally,
    # which only runs once the generator is actually consumed, so any failure
    # before that point leaks the slot permanently. Thread.start raising
    # RuntimeError under thread exhaustion is the case that actually happens,
    # and eight of those leave every user with "Server is busy" until the
    # service is restarted.
    slot_held = True
    try:
        # Pre-flight DNS check (offloaded -- this does blocking socket I/O).
        # It runs inside the reservation so a domain whose nameservers
        # blackhole traffic is bounded by the audit budget instead of tying up
        # an anyio thread that plain page loads draw from too.
        preflight_err = await anyio.to_thread.run_sync(_preflight_dns_check, domain)
        if preflight_err:
            log.info("SSE preflight failed for %s: %s", domain, preflight_err.get("error"))
            _log_audit(request, domain, scope, round(time.time() - req_start, 2), 0,
                       source="sse", status="refused", error=preflight_err.get("error"))
            with _active_audits_lock:
                _active_audits -= 1
            slot_held = False

            async def _preflight_error():
                yield f"data: {json.dumps({'done': True, 'result': preflight_err})}\n\n"

            return StreamingResponse(_preflight_error(), media_type="text/event-stream")

        # Run audit in a background thread, streaming progress over an
        # asyncio.Queue. The old queue.Queue had to be polled from a worker
        # thread, so every open stream held one of the default executor's
        # threads (6 on a 2 vCPU box) to watch a queue that is empty almost
        # all the time.
        loop = asyncio.get_running_loop()
        progress_q: asyncio.Queue = asyncio.Queue()
        cancel_event = threading.Event()

        def _emit(msg):
            # Called from the audit thread. The stream's loop can already be
            # gone (client disconnected, worker shutting down); dropping the
            # message is right then, there is nobody left to receive it.
            try:
                loop.call_soon_threadsafe(progress_q.put_nowait, msg)
            except RuntimeError:
                pass

        def _progress_callback(step_name, completed, total):
            if cancel_event.is_set():
                raise InterruptedError("Audit cancelled: client disconnected")
            progress_pct = int((completed / total) * 100) if total else 0
            msg = {
                "step": step_name,
                "progress": progress_pct,
                "total_checks": total,
                "completed": completed,
            }
            # DKIM sub-progress: step_name like "DKIM:5" means 5 selectors found
            if ":" in str(step_name) and step_name.startswith("DKIM:"):
                count = step_name.split(":", 1)[1]
                msg["step"] = "DKIM"
                msg["detail"] = f"{count} found so far"
            _emit(msg)

        # The same budget /api/audit passes. _event_stream's 90s cutoff ends
        # the response, but this thread only sees cancel_event at its next
        # progress callback, so a check blocked between callbacks ran on
        # regardless. The deadline lets the engine stop itself.
        audit_deadline = time.monotonic() + AUDIT_WALL_CLOCK_BUDGET

        def _run_audit():
            # Note: the concurrency slot reserved above is released in
            # _event_stream's finally, not here. This thread can keep running
            # after the client disconnects (e.g. stuck in one slow blocking DNS
            # call with no progress_callback checkpoint in between), so tying
            # the release to this thread's completion would hold the slot open
            # long after the stream itself has closed.
            try:
                result = run_full_audit(domain, dkim_selector=selector, scope=scope,
                                        progress_callback=_progress_callback,
                                        deadline=audit_deadline)
                _emit({"_done": True, "_result": result})
            except InterruptedError:
                log.info("SSE audit cancelled (client disconnect): %s", domain)
                _emit({"_done": True, "_result": {"error": "cancelled"}})
            except Exception as e:
                log.error("SSE audit failed for %s: %s", domain, str(e)[:200], exc_info=True)
                error_result = {
                    "domain": domain,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "checks": [],
                    
                    "vendors": [],
                    "error": "server_error",
                    "error_message": "Audit could not complete. Please try again.",
                }
                _emit({"_done": True, "_result": error_result})

        sse_start_time = time.time()
        audit_thread = threading.Thread(target=_run_audit, daemon=True)
        audit_thread.start()

        async def _event_stream():
            global _active_audits
            outcome_logged = False
            # Nothing has been written to the socket yet, so the keepalive
            # clock starts with the stream itself.
            last_yield = time.time()
            try:
                while True:
                    if time.time() - sse_start_time > AUDIT_WALL_CLOCK_BUDGET:
                        log.warning("SSE stream exceeded %ds limit: %s", AUDIT_WALL_CLOCK_BUDGET, domain)
                        cancel_event.set()
                        timeout_result = {
                            "domain": domain,
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "checks": [],
                            
                            "vendors": [],
                            "error": "timeout",
                            "error_message": f"Audit exceeded the {AUDIT_WALL_CLOCK_BUDGET} second time limit. Please try again.",
                        }
                        _log_audit(request, domain, scope, 90.0, 0, source="sse",
                                   status="timeout", error="timeout")
                        outcome_logged = True
                        yield f"data: {json.dumps({'done': True, 'result': timeout_result})}\n\n"
                        return
                    try:
                        msg = await asyncio.wait_for(progress_q.get(), timeout=0.2)
                    except asyncio.TimeoutError:
                        # Between checks the stream would otherwise write
                        # nothing at all. Cloudflare closes a proxied
                        # connection that goes quiet, well before the 90s cap
                        # above can produce a graceful result, and the client's
                        # idle watchdog cannot tell a slow check from a dead
                        # socket. An SSE comment line fixes both: browsers
                        # ignore any line starting with a colon. Only when the
                        # stream has actually been silent, not on every 200ms
                        # poll.
                        if time.time() - last_yield > 10:
                            last_yield = time.time()
                            yield ": keepalive\n\n"

                        # Check if client disconnected
                        if await request.is_disconnected():
                            log.info("SSE client disconnected: %s", domain)
                            cancel_event.set()  # Signal audit thread to stop
                            # Log the abandonment. Without an entry here, a user
                            # who starts an audit and gives up looks exactly like
                            # a user who never visited at all.
                            _log_audit(request, domain, scope,
                                       round(time.time() - sse_start_time, 2), 0,
                                       source="sse", status="abandoned")
                            outcome_logged = True
                            return
                        continue

                    if "_done" in msg:
                        result = msg["_result"]
                        # Errors are skipped, an incomplete result is kept briefly
                        _store_result(cache_key, result)
                        elapsed = round(time.time() - sse_start_time, 2)
                        log.info("SSE audit complete: %s -- %.2fs",
                                 domain, elapsed)
                        # Audit log (GDPR-safe)
                        log_status, log_error = _audit_status(result)
                        _log_audit(request, domain, scope,
                                   elapsed, len(result.get("checks", [])), source="sse",
                                   status=log_status, error=log_error,
                                   aprf=_aprf_log_state(result))
                        outcome_logged = True
                        result["request_id"] = request_id
                        yield f"data: {json.dumps({'done': True, 'result': result, 'request_id': request_id})}\n\n"
                        return
                    else:
                        last_yield = time.time()
                        yield f"data: {json.dumps(msg)}\n\n"
            finally:
                cancel_event.set()  # Ensure thread stops if generator exits for any reason
                if not outcome_logged:
                    # The disconnect poll above is not the only way a stream ends
                    # early: uvicorn cancels the response task the moment the
                    # client goes away, which closes this generator without that
                    # poll ever running again. Logging the abandonment here too is
                    # what makes "user gave up" countable rather than invisible.
                    _log_audit(request, domain, scope,
                               round(time.time() - sse_start_time, 2), 0,
                               source="sse", status="abandoned")
                # Release the concurrency slot here, not when the background
                # thread finishes -- the stream ending (disconnect, completion,
                # or timeout) is what should free capacity for new clients.
                with _active_audits_lock:
                    _active_audits -= 1

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )
    except Exception as e:
        if slot_held:
            with _active_audits_lock:
                _active_audits -= 1
        log.error("SSE audit setup failed for %s: %s", domain, str(e)[:200], exc_info=True)

        async def _setup_error():
            yield f"data: {json.dumps({'error': 'Audit could not start. Please try again in a moment.'})}\n\n"

        return StreamingResponse(_setup_error(), media_type="text/event-stream")


# ============================================================
# PDF Report Endpoint
# ============================================================

@app.get("/api/ct", tags=["Audit"])
async def ct_retry(request: Request, domain: str = Query(..., description="Domain whose Certificate Transparency card to fetch again")):
    """The Certificate Transparency card alone, asked again.

    The results page calls this when an audit's CT card came back Not
    checked (crt.sh and Cert Spotter both silent), first by itself after a
    pause and then from the card's Try again button. Rate limited with
    /api/audit.
    """
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip):
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please wait a minute before trying again."},
            headers={"Retry-After": str(RATE_LIMIT_WINDOW)},
        )
    domain = _validate_domain(domain)
    # Bounded by the lookups' own timeouts: crt.sh (3 s + 5 s), then Cert
    # Spotter (3 s + 4 s).
    card = await anyio.to_thread.run_sync(retry_ct_card, domain)
    if card.get("status") != "unavailable":
        _drop_cached_ct_unavailable(domain)
    return card


@app.get("/api/step-check", tags=["Audit"])
async def step_check_endpoint(
    request: Request,
    domain: str = Query(..., description="The audited domain"),
    host: str = Query(..., max_length=253, description="The record's host name, the domain or a name under it"),
    type: str = Query(..., description="TXT, CNAME or 'A or CNAME'"),
    expect: Optional[str] = Query(None, max_length=step_check.MAX_EXPECT,
                                  description="The value the step published (for a delete, the value that must be gone)"),
    op: str = Query("add", description="add, replace or delete"),
):
    """Is the one record a change-set step published live?

    The results page calls this after the owner publishes a step. It does its
    own lookup on a resolver with no cache (not the audit cache, not the
    shared DNS answer cache), reads one name, and keeps nothing: no cache
    entry, no audit-log line. Rate limited by itself (STEP_CHECK_RATE_MAX
    per IP per window), apart from /api/audit.
    """
    client_ip = _get_client_ip(request)
    if not _step_check_allowed(client_ip):
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please wait a minute before trying again."},
            headers={"Retry-After": str(RATE_LIMIT_WINDOW)},
        )
    domain = _validate_domain(domain)
    if type not in step_check.TYPES:
        raise HTTPException(status_code=400, detail="type must be TXT, CNAME or 'A or CNAME'")
    if op not in ("add", "replace", "delete"):
        raise HTTPException(status_code=400, detail="op must be add, replace or delete")
    if not plan_records.is_under(host, domain):
        raise HTTPException(status_code=400, detail="host must be the domain or a name under it")
    try:
        result = await anyio.to_thread.run_sync(
            lambda: step_check.check(domain, host, type, expect, op))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    # A check answers for this moment only. No cache in front of it may keep it.
    return JSONResponse(content=result, headers={"Cache-Control": "no-store"})


def _pdf_error_response(data: dict) -> Response:
    """The PDF endpoint's answer when there is no audit to render.

    One mapping for every way the audit can arrive (run here, joined in
    flight): a domain that does not exist is the request's problem, 400.
    Everything else (the audit crashed or timed out, the server was busy,
    DNS did not answer) is not, and says so with 503 and Retry-After.
    """
    code = data.get("error")
    message = data.get("error_message") or "Audit could not complete. Please try again."
    if code == "domain_not_found":
        return Response(content=message, status_code=400, media_type="text/plain")
    return Response(
        content=message, status_code=503, media_type="text/plain",
        headers={"Retry-After": "5" if code == "server_busy" else "60"},
    )


# The Email Header Decoder (headers.dns-audit.com) may contact only this
# host and Cloudflare DNS, so its new-domain warning asks here for the
# registration date. Only that page may read the answer across origins; a
# plain GET with no custom headers needs no preflight. The domain is not
# logged (rdap_age.py keeps it in its result cache only).
_DOMAIN_AGE_ORIGINS = {"https://headers.dns-audit.com"}
_DOMAIN_AGE_PER_HOUR = 60


def _domain_age_allowed(client_ip: str) -> bool:
    """Counted in the usage notes' table under its own key, so the minute
    sweep the privacy page describes clears it too, and its allowance is
    its own."""
    now = time.time()
    key = (client_ip, "domain-age")
    with _usage_lock:
        if len(_usage_hits) > _RATE_LIMIT_MAX_IPS:
            _usage_hits.clear()
        hits = [t for t in _usage_hits[key] if now - t < _USAGE_WINDOW]
        if len(hits) >= _DOMAIN_AGE_PER_HOUR:
            _usage_hits[key] = hits
            return False
        hits.append(now)
        _usage_hits[key] = hits
        return True


@app.get("/api/domain-age", tags=["System"])
async def domain_age(request: Request, domain: str = Query(..., description="Domain whose registration date to read from RDAP")):
    """When the registered domain above `domain` was registered.

    Answers {"domain", "registered", "status"}: registered is YYYY-MM-DD
    with status "ok", or null with status "unavailable" when RDAP gave no
    clean date. 400 for a name that is not a domain, 429 past 60 an hour.
    """
    origin = request.headers.get("Origin", "")
    cors = {"Access-Control-Allow-Origin": origin, "Vary": "Origin"} if origin in _DOMAIN_AGE_ORIGINS else {"Vary": "Origin"}
    if not _domain_age_allowed(_get_client_ip(request)):
        return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded."},
                            headers={**cors, "Retry-After": "3600"})
    try:
        domain = _validate_domain(domain)
    except HTTPException as e:
        return JSONResponse(status_code=e.status_code, content={"detail": e.detail}, headers=cors)
    # Bounded by two fetches of FETCH_TIMEOUT each, plus a daily bootstrap fetch.
    result = await anyio.to_thread.run_sync(rdap_age.lookup, domain)
    return JSONResponse(content=result, headers={**cors, "Cache-Control": "public, max-age=3600"})


@app.get("/api/audit/{domain}/pdf", tags=["Audit"])
async def audit_pdf(
    request: Request,
    domain: str,
    scope: Optional[str] = Query("complete", description="Audit scope: deliverability, senders, email_security, complete (legacy keys still accepted)"),
    selector: Optional[str] = Query(None, description="DKIM selector"),
    appendix: bool = Query(True, description="Include Part 2, the technical appendix. The page's PDF button asks for 0, the report a client reads."),
):
    """
    Download a professional PDF audit report.

    Reuses cached audit data when available; otherwise runs a fresh audit.
    """
    if generate_pdf is None:
        raise HTTPException(status_code=503, detail="PDF generation unavailable (reportlab not installed)")

    # Rate limiting (shared with /api/audit)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip):
        _log_refusal(request, client_ip, domain, scope, "pdf", "rate_limited")
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please wait a minute before trying again."},
            headers={"Retry-After": str(RATE_LIMIT_WINDOW)},
        )

    domain = _validate_domain(domain)
    scope = _validate_scope(scope)
    # Normalize before validating. Validating the trimmed value while caching
    # and resolving the raw one lets "%20google" pass, poison its own cache
    # key, and look up " google._domainkey.example.com".
    selector = _validate_selector(selector, domain)
    log.info("PDF requested: %s (scope=%s)", domain, scope or "complete")
    req_start = time.time()

    cache_key = f"{domain}:{selector or ''}:{scope or 'complete'}"

    # Reserve a concurrent-audit slot atomically, the same budget /api/audit
    # and /api/audit/stream draw from. Without this the endpoint was bounded
    # only by the per-IP rate limit, and both the audit and the PDF render run
    # on anyio's default thread limiter (40 tokens) that Starlette also uses
    # for FileResponse. A handful of IPs, or one crawler following PDF links,
    # could exhaust that limiter and leave /, /about, /privacy and the article
    # pages queued behind full DNS audits with no audit at the cap at all.
    # The render is reserved too, not just the audit: a cached PDF still burns
    # a limiter token for CPU-bound rendering.
    global _active_audits
    with _active_audits_lock:
        if _active_audits >= _MAX_CONCURRENT_AUDITS:
            _log_refusal(request, client_ip, domain, scope, "pdf", "server_busy")
            return JSONResponse(
                status_code=503,
                content={"detail": "Server is busy. Please try again in a moment."},
                headers={"Retry-After": "5"},
            )
        _active_audits += 1

    _pdf_future = None
    _pdf_payload = None
    try:
        # Pre-flight DNS check (offloaded -- this does blocking socket I/O),
        # the same one /api/audit and the SSE stream run before their audits.
        # Doc 69: this route did not, so a domain that is not in DNS went
        # straight to the engine, which reads "answers nothing" as "publishes
        # nothing". Every check came back missing or not configured and the
        # result was a confident 13-page report, with the site name in the
        # footer of every page, telling the reader to publish DMARC and SPF
        # records on a domain that does not exist.
        #
        # It runs after the cache read, as on /api/audit and the stream: a
        # cached result already passed it, and refusing that result because
        # a fresh SOA query hiccupped turned a good audit into an error. Only
        # successful audits are cached, so a refused domain never takes a key.
        # It runs before _join_or_lead so it neither leads nor joins an
        # in-flight audit, and inside the reservation, so the finally below
        # releases the slot on the refusal path.
        cached = _get_cached(cache_key)
        if cached:
            data = cached
            log.info("PDF using cached data: %s", domain)
            log_status, log_error = _audit_status(cached)
            _log_audit(request, domain, scope, round(time.time() - req_start, 2),
                       len(cached.get("checks", [])), source="pdf",
                       status=log_status, error=log_error, cached=True)
        else:
            preflight_err = await anyio.to_thread.run_sync(_preflight_dns_check, domain)
            if preflight_err:
                log.info("PDF preflight failed for %s: %s", domain, preflight_err.get("error"))
                _log_audit(request, domain, scope, round(time.time() - req_start, 2), 0,
                           source="pdf", status="refused", error=preflight_err.get("error"))
                # A domain that does not exist is the request's problem; a
                # timeout or a broken nameserver is not, and says try again.
                transient = preflight_err.get("error") in ("timeout", "dns_broken")
                return Response(
                    content=preflight_err["error_message"],
                    status_code=503 if transient else 400,
                    media_type="text/plain",
                    headers={"Retry-After": "60"} if transient else None,
                )

            # Join an identical audit already in flight rather than running a
            # second one. Unlike /api/audit a follower here keeps its slot: it
            # still has a PDF to render, which is the CPU-bound half. The
            # registry is joined after the reservation on purpose, so the
            # leader always already holds a slot and cannot end up waiting on
            # followers that hold them all.
            _pdf_future, _is_leader = _join_or_lead(cache_key)
            if not _is_leader:
                log.info("PDF coalesced onto in-flight audit: %s", domain)
                data = await asyncio.shield(_pdf_future)
                _pdf_future = None  # a follower must not resolve or pop it
                log_status, log_error = _joined_status(data)
                if not _joined_busy_refusal(data):
                    _log_audit(request, domain, scope, round(time.time() - req_start, 2),
                               len(data.get("checks", [])), source="pdf",
                               status=log_status, error=log_error, cached=True)
                if data.get("error"):
                    return _pdf_error_response(data)
            else:
                start = time.time()
                # Same budget as /api/audit. Without it a slow domain requested
                # as a PDF held its slot past Cloudflare's 100s origin timeout.
                audit_deadline = time.monotonic() + AUDIT_WALL_CLOCK_BUDGET
                try:
                    data = await anyio.to_thread.run_sync(
                        functools.partial(run_full_audit, domain, dkim_selector=selector, scope=scope,
                                          deadline=audit_deadline)
                    )
                except Exception as e:
                    log.error("PDF audit failed for %s: %s", domain, str(e)[:200], exc_info=True)
                    _log_audit(request, domain, scope, round(time.time() - start, 2), 0,
                               source="pdf", status="error", error="server_error")
                    return _pdf_error_response({"error": "server_error"})
                elapsed = round(time.time() - start, 2)
                log.info("PDF audit complete: %s -- %.2fs", domain, elapsed)
                log_status, log_error = _audit_status(data)
                _log_audit(request, domain, scope, elapsed, len(data.get("checks", [])),
                           source="pdf", status=log_status, error=log_error,
                           aprf=_aprf_log_state(data))
                _store_result(cache_key, data)
                _pdf_payload = data

        # Check for audit errors
        if data.get("error"):
            return _pdf_error_response(data)

        # Generate PDF (offloaded -- rendering is CPU-bound synchronous work)
        try:
            # The default call stays one argument; only the short report
            # names the flag.
            pdf_bytes = await anyio.to_thread.run_sync(
                functools.partial(generate_pdf, data) if appendix
                else functools.partial(generate_pdf, data, appendix=False))
        except Exception as e:
            log.error("PDF generation failed for %s: %s", domain, str(e)[:200], exc_info=True)
            raise HTTPException(status_code=500, detail="PDF generation failed")
    finally:
        if _pdf_future is not None:
            _release_inflight(cache_key, _pdf_future, _pdf_payload)
        with _active_audits_lock:
            _active_audits -= 1

    safe_domain = re.sub(r'[^a-zA-Z0-9._-]', '', domain)
    filename = f"dns-audit-{safe_domain}{'-full' if appendix else ''}.pdf"
    return Response(
        content=bytes(pdf_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )



# ============================================================
# Health check
# ============================================================

# The health probe's DNS lookup is a real network round trip. Memoizing it
# keeps an uptime monitor on a 30 second interval from generating live DNS
# traffic on every hit.
_HEALTH_TTL = 30
_health_cache = {"ok": None, "expires": 0.0}
_health_cache_lock = threading.Lock()

# Positive answers can keep working while negative ones fail: on 2026-10-12
# every NXDOMAIN through the droplet's stub resolver timed out, DMARC, SPF and
# MX still answered, and MTA-STS, TLS-RPT and BIMI read "Not checked" on
# every audit (Doc 100). This probe asks the audit's own resolver for a name
# that does not exist. The zone is mozilla.org, not dns-audit.com, because
# Cloudflare answers a missing name with NOERROR and no records, never
# NXDOMAIN, so a dns-audit.com probe would not exercise the path that broke.
# Memoized for 60 seconds so uptime monitors add no DNS load.
_NEGATIVE_PROBE_TTL = 60
_NEGATIVE_PROBE_ZONE = "mozilla.org"
_negative_probe_cache = {"error": None, "expires": 0.0}


def _negative_lookup_probe() -> Optional[str]:
    """None when a nonexistent name comes back NXDOMAIN or NoAnswer, else the
    exception class name. One query inside a three second lifetime, split
    across the configured servers so each gets an attempt."""
    resolver = get_uncached_resolver(3, lifetime=3)
    name = f"health-{secrets.token_hex(4)}.{_NEGATIVE_PROBE_ZONE}"
    try:
        resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except Exception as e:
        return type(e).__name__
    # A resolver that invents a TXT answer for a random name did not give a
    # negative answer, so it is not a pass.
    return "UnexpectedPositiveAnswer"


# ============================================================
# Usage notes from the sister tools
# ============================================================

# The APRF Report Reader (aprf.dns-audit.com) and the Email Header Decoder
# (headers.dns-audit.com) do their work in the visitor's browser. After each
# use they send one note here, so their use shows in the same audit log and
# weekly report as an audit. A page may also send one visit note when it
# opens, so a visitor who leaves without reading anything is still counted. A note carries counts and a result, never what
# the visitor read: no report contents, no header text, and no domains.
_USAGE_TOOLS = {"aprf-reader", "header-decoder", "dns-audit"}
# This site's own pages send a visit note and nothing else: an audit already
# writes its own line. Until 2026-12-14 a visitor who read an article and ran
# no audit left no line at all, and the host that linked a visitor here was
# never recorded: an audit's own Referer is always this site.
_VISIT_ONLY_TOOLS = {"dns-audit"}



def _visit_pages() -> frozenset:
    """The paths a dns-audit visit note may name: the public pages in
    _SITE_PAGES, the list the sitemap is built from. A closed set, so a
    mistyped or private URL on the 404 page is never written to the log."""
    return frozenset(p["loc"].rstrip("/") or "/" for p in _SITE_PAGES)
_USAGE_COUNTS = ("reports", "streams", "warnings")
_HEADER_STATUSES = {"pass", "fail", "forwarded", "none", "error", "unknown"}
# How a read of one or more report files ended. "none" means the files held no
# report; "error" means the read threw. Both used to send no note at all, so a
# failure looked exactly like a page nobody opened.
_APRF_STATUSES = {"ok", "partial", "none", "error"}
# How a press of the reader's Check your record button ended: the record is in
# order, in order with something to look at, one a provider must ignore, not
# found, or the lookup did not finish. The same words an audit line uses for
# its aprf field, plus "look". The domain that was typed is never sent.
_APRF_CHECK_STATUSES = {"published", "look", "ignored", "none", "unavailable"}
# Why a file was not read, as a closed set of codes. The reader's own reason
# strings name the file and can quote the parse error; neither is sent here.
# "parse_failed" is the fall-through, and the one code that can mean a bug in
# the reader rather than a file that was wrong to begin with.
# too_deep and unsupported_format: the reader sends them since aprf-reader
# #109. A code not listed here is dropped from the note, not counted.
_SKIP_CODES = {"nested_archive", "encrypted", "too_large", "unpack_failed",
               "no_report_attached", "zip_too_many", "parse_failed",
               "too_deep", "unsupported_format"}
_USAGE_MAX_BODY = 4096
# Per IP and hour; a note past this is dropped, and audits are not affected
_USAGE_PER_HOUR = 120
# Visit notes count against their own allowance, so they cannot use up the
# slots a read note needs.
_USAGE_VISITS_PER_HOUR = 60
_USAGE_WINDOW = 3600
_usage_hits: dict = defaultdict(list)
_usage_lock = threading.Lock()


def _usage_allowed(client_ip: str, visit: bool = False) -> bool:
    now = time.time()
    key = (client_ip, "visit") if visit else client_ip
    limit = _USAGE_VISITS_PER_HOUR if visit else _USAGE_PER_HOUR
    with _usage_lock:
        if len(_usage_hits) > _RATE_LIMIT_MAX_IPS:
            _usage_hits.clear()
        hits = [t for t in _usage_hits[key] if now - t < _USAGE_WINDOW]
        if len(hits) >= limit:
            _usage_hits[key] = hits
            return False
        hits.append(now)
        _usage_hits[key] = hits
        return True


# How often the per-IP tables are swept. The privacy page gives this number.
_IP_SWEEP_INTERVAL = 60


def _sweep_ip_tables(now: Optional[float] = None) -> None:
    """Delete every request time that has fallen outside its window, and
    every address with none left, from all three per-IP tables. Without this
    an address stayed in memory until it called again or the process
    restarted, and the privacy page said otherwise."""
    if now is None:
        now = time.time()
    with _rate_lock:
        for table in (_rate_limits, _step_limits):
            _sweep_table(table, now, RATE_LIMIT_WINDOW)
        for key in [k for k, t in _refusal_logged.items() if now - t >= RATE_LIMIT_WINDOW]:
            del _refusal_logged[key]
    with _usage_lock:
        _sweep_table(_usage_hits, now, _USAGE_WINDOW)


def _sweep_table(table: dict, now: float, window: int) -> None:
    for key in list(table):
        kept = [t for t in table[key] if now - t < window]
        if kept:
            table[key] = kept
        else:
            del table[key]


async def _sweep_ip_tables_forever() -> None:
    while True:
        await asyncio.sleep(_IP_SWEEP_INTERVAL)
        try:
            _sweep_ip_tables()
        except Exception as e:
            log.warning("Per-IP table sweep failed: %s", e)


def _usage_entry(note: dict) -> Optional[dict]:
    """The log fields for a valid note, or None. Unknown fields are ignored."""
    tool = note.get("tool")
    if tool not in _USAGE_TOOLS:
        return None
    entry: dict = {"tool": tool}
    if note.get("sample") is True:
        entry["sample"] = True
    # The page that linked the visitor to the tool, host only. The request's own
    # Referer is the tool page itself, so the page sends this from document.referrer.
    ref = note.get("ref")
    if isinstance(ref, str) and DOMAIN_PATTERN.match(ref.lower()):
        entry["ref"] = ref.lower()
    # A visit note: the page was opened. Sent once per page load, before any
    # use, so a visitor who reads nothing still shows. It carries nothing past
    # the tool and the linking host, plus the page for this site's own notes;
    # any other field is ignored.
    if note.get("visit") is True:
        entry.pop("sample", None)
        entry["visit"] = True
        if tool in _VISIT_ONLY_TOOLS:
            page = note.get("page")
            if isinstance(page, str) and page.startswith("/"):
                page = page.rstrip("/") or "/"
                if page in _visit_pages():
                    entry["page"] = page
        return entry
    if tool in _VISIT_ONLY_TOOLS:
        return None
    if tool == "aprf-reader" and note.get("check") is True:
        # A record check: one word for how it ended, and nothing a read note
        # carries. The page looked nothing up for a built-in sample.
        status = note.get("status")
        if not isinstance(status, str) or status not in _APRF_CHECK_STATUSES:
            return None
        entry.pop("sample", None)
        entry["check"] = True
        entry["status"] = status
        return entry
    if tool == "aprf-reader":
        for k in _USAGE_COUNTS:
            v = note.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 10_000_000:
                return None
            entry[k] = v
        status = note.get("status")
        if not isinstance(status, str) or status not in _APRF_STATUSES:
            return None
        entry["status"] = status
        skips = note.get("skips")
        if isinstance(skips, dict):
            # Walk the closed set, not the submitted keys: an unknown code is
            # ignored rather than written, and the loop is bounded either way.
            counts = {}
            for code in sorted(_SKIP_CODES):
                n = skips.get(code)
                if isinstance(n, bool) or not isinstance(n, int) or not 0 < n <= 10_000_000:
                    continue
                counts[code] = n
            if counts:
                entry["skips"] = counts
        # A bare "skipped" total and signing "domains" came from the reader as
        # deployed before 3 November 2026. Neither is accepted now; like any
        # unknown field they are ignored, never written.
    else:
        status = note.get("status")
        if status not in _HEADER_STATUSES:
            return None
        entry["status"] = status
    return entry


@app.post("/api/usage", tags=["System"], status_code=204)
async def usage_note(request: Request):
    """One note per use of a sister tool, or per page opened here, written to the audit log.

    Sent as text/plain so the tool pages need no CORS preflight; the body
    is JSON all the same. Answers 204, or 400 for a note that does not fit
    the shape, or 429 past the hourly limit.
    """
    body = await request.body()
    if len(body) > _USAGE_MAX_BODY:
        return Response(status_code=400)
    try:
        note = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return Response(status_code=400)
    entry = _usage_entry(note) if isinstance(note, dict) else None
    if entry is None:
        return Response(status_code=400)
    if not _usage_allowed(_get_client_ip(request), visit=entry.get("visit") is True):
        return Response(status_code=429)
    ua_raw = request.headers.get("User-Agent", "")
    line = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "tool",
        **entry,
        "ua": ua_summary(ua_raw),
        "bot": is_bot(ua_raw),
        "vid": _visitor_id(request),
    }
    try:
        audit_logger.info(json.dumps(line))
    except Exception as e:
        log.error("Audit log write failed: %s", e)
    return Response(status_code=204)


def _audit_log_health() -> dict:
    """Seconds since the audit log last took a line, and failed writes since start.

    Reported, never folded into status: a quiet log on a quiet night is not a
    fault. The age is null until the first write after a restart. A monitor
    alerts when write errors climb, or when the age runs past a day.
    """
    with _audit_log_state_lock:
        last = _audit_log_state["last_write"]
        errors = _audit_log_state["write_errors"]
    age = None if last is None else int(time.time() - last)
    return {"audit_log_age_s": age, "audit_log_write_errors": errors}


@app.get("/api/health", tags=["System"])
async def health():
    """
    Health check endpoint for monitoring and load balancers.
    Returns 200 if the application and DNS resolution are functional.

    ``version`` is the short commit SHA of the running process, so a deploy
    can be confirmed from outside. Asset URLs cannot do that job: a commit
    that touches only Python leaves ?v= on the previous build, and a skipped
    systemctl restart then looks exactly like a successful one. Reported on
    the error response too, because knowing which build is unhealthy is the
    point of asking.
    """
    with _health_cache_lock:
        verdict = _health_cache["ok"] if time.time() < _health_cache["expires"] else None

    if verdict is None:
        try:
            # Offloaded: this is a blocking socket call, and the service runs a
            # single uvicorn worker, so running it inline froze the event loop
            # for the whole round trip and stalled every request in flight.
            await anyio.to_thread.run_sync(
                functools.partial(dns.resolver.resolve, "example.com", "A", lifetime=2)
            )
            verdict = True
        except Exception as e:
            log.error("Health check DNS resolution failed: %s", str(e)[:200])
            verdict = False
        with _health_cache_lock:
            _health_cache["ok"] = verdict
            _health_cache["expires"] = time.time() + _HEALTH_TTL

    with _health_cache_lock:
        fresh = time.time() < _negative_probe_cache["expires"]
        negative_error = _negative_probe_cache["error"] if fresh else None
    if not fresh:
        negative_error = await anyio.to_thread.run_sync(_negative_lookup_probe)
        if negative_error:
            log.error("Health check negative lookup failed: %s", negative_error)
        with _health_cache_lock:
            _negative_probe_cache["error"] = negative_error
            _negative_probe_cache["expires"] = time.time() + _NEGATIVE_PROBE_TTL
    # Reported, never folded into status: a resolver fault is not a reason to
    # restart the service, but it is a field to alert on.
    negative = {"negative_lookups": "failing" if negative_error else "ok"}
    if negative_error:
        negative["negative_lookups_error"] = negative_error

    # Doc 102: how close the process is to the audit pools' ceiling. Reported,
    # never folded into status.
    threads = {"threads": threading.active_count(), "thread_ceiling": AUDIT_THREAD_CEILING}
    audit_log = _audit_log_health()
    if verdict:
        return {"status": "ok", "dns_resolution": "working", **negative, **threads,
                **audit_log, "version": BUILD_SHA}
    return JSONResponse(
        content={"status": "error", **negative, **threads, **audit_log,
                 "version": BUILD_SHA},
        status_code=500,
    )


# ============================================================
# SEO: robots.txt & sitemap.xml
# ============================================================

@app.get("/robots.txt", response_class=PlainTextResponse, tags=["SEO"])
async def robots_txt():
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /api/\n"
        "Disallow: /docs\n"
        "Disallow: /redoc\n"
        # Cloudflare rewrites the footer address into a link under /cdn-cgi/
        # that only a browser can decode; a crawler following it gets a 404.
        "Disallow: /cdn-cgi/\n"
        "\n"
        "Sitemap: https://dns-audit.com/sitemap.xml\n"
    )


# Google Search Console ownership checks. Google fetches these files again
# from time to time, so each stays for as long as its property is verified.
# The name is tied to the Google account, so a second account means a second
# file.
_GOOGLE_VERIFICATIONS = (
    "google12ffad50ed279279.html",
    "googlee8d272ed3ebe2963.html",
)


def _google_verification_route(filename: str) -> None:
    @app.get(f"/{filename}", include_in_schema=False)
    async def google_site_verification():
        return Response(f"google-site-verification: {filename}\n",
                        media_type="text/html")


for _filename in _GOOGLE_VERIFICATIONS:
    _google_verification_route(_filename)


# ============================================================
# 404 handler
# ============================================================

@app.exception_handler(404)
async def not_found(request: Request, exc):
    """Serve a proper 404 page for non-API routes; JSON for API routes."""
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            status_code=404,
            content={"detail": "Endpoint not found"},
        )
    not_found_path = STATIC_DIR / "404.html"
    if not_found_path.exists():
        return FileResponse(str(not_found_path), status_code=404)
    return PlainTextResponse(
        "Page not found. Return to https://dns-audit.com/",
        status_code=404,
    )


# ============================================================
# Static files & frontend
# ============================================================

STATIC_DIR = Path(__file__).parent / "static"

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def index():
        return FileResponse(str(STATIC_DIR / "index.html"))

    @app.get("/articles", tags=["Pages"])
    @app.get("/articles/", tags=["Pages"])
    async def articles_index():
        return FileResponse(str(STATIC_DIR / "articles" / "index.html"))

    @app.get("/articles/dmarcbis", tags=["Pages"])
    async def articles_dmarcbis():
        return FileResponse(str(STATIC_DIR / "articles" / "dmarcbis.html"))

    @app.get("/articles/dnssec", tags=["Pages"])
    async def articles_dnssec():
        return FileResponse(str(STATIC_DIR / "articles" / "dnssec.html"))

    @app.get("/articles/dane", tags=["Pages"])
    async def articles_dane():
        return FileResponse(str(STATIC_DIR / "articles" / "dane.html"))

    @app.get("/articles/spf-lookups", tags=["Pages"])
    async def articles_spf_lookups():
        return FileResponse(str(STATIC_DIR / "articles" / "spf-lookups.html"))

    @app.get("/articles/p-reject", tags=["Pages"])
    async def articles_p_reject():
        return FileResponse(str(STATIC_DIR / "articles" / "p-reject.html"))

    @app.get("/articles/aprf", tags=["Pages"])
    async def articles_aprf():
        return FileResponse(str(STATIC_DIR / "articles" / "aprf.html"))

    @app.get("/articles/postmaster-tools", tags=["Pages"])
    async def articles_postmaster_tools():
        return FileResponse(str(STATIC_DIR / "articles" / "postmaster-tools.html"))

    @app.get("/dmarcbis", tags=["Pages"])
    async def dmarcbis_redirect():
        return RedirectResponse(url="/articles/dmarcbis", status_code=301)

    @app.get("/dnssec", tags=["Pages"])
    async def dnssec_redirect():
        return RedirectResponse(url="/articles/dnssec", status_code=301)

    @app.get("/dane", tags=["Pages"])
    async def dane_redirect():
        return RedirectResponse(url="/articles/dane", status_code=301)

    @app.get("/blog/dmarc-running-on-a-text-file", tags=["Pages"])
    async def dmarc_running_on_a_text_file():
        return RedirectResponse(url="/articles/dmarcbis", status_code=301)

    @app.get("/blog/dnssec-stopped-being-hard", tags=["Pages"])
    async def dnssec_stopped_being_hard():
        return RedirectResponse(url="/articles/dnssec", status_code=301)

    # Third of the three /blog/ slugs. It had no route and 404'd while the
    # other two redirected. The markdown that declared these canonicals is
    # gone now, and nginx logs show no real traffic to any of the three, but
    # the log window is two weeks and a 301 is cheaper than a dead link in
    # someone's old message.
    @app.get("/blog/the-dnssec-story-nobody-tells", tags=["Pages"])
    async def the_dnssec_story_nobody_tells():
        return RedirectResponse(url="/articles/dnssec", status_code=301)

    @app.get("/methodology", tags=["Pages"])
    async def methodology_redirect():
        return RedirectResponse(url="/about", status_code=301)

    @app.get("/about", tags=["Pages"])
    async def about():
        return FileResponse(str(STATIC_DIR / "about.html"))

    @app.get("/privacy", tags=["Pages"])
    async def privacy():
        return FileResponse(str(STATIC_DIR / "privacy.html"))

    @app.get("/SECURITY.md", tags=["Pages"])
    async def security_md_redirect():
        # An old home page and a Product Hunt listing linked this path.
        return RedirectResponse(url="/security", status_code=301)

    @app.get("/security", response_class=PlainTextResponse, tags=["Pages"])
    async def security_policy():
        security_path = Path(__file__).parent / "SECURITY.md"
        if security_path.exists():
            return security_path.read_text(encoding="utf-8")
        return "Security policy not available."

else:
    @app.get("/")
    async def index():
        return {"message": "DNS Security Auditor API. Put static files in ./static/"}


# Every public page, for the sitemap and llms.txt alike.
_SITE_PAGES = [
    {"loc": "/", "file": "index.html", "changefreq": "weekly", "priority": "1.0"},
    {"loc": "/articles/", "file": "articles/index.html", "changefreq": "weekly", "priority": "0.8"},
    {"loc": "/articles/dmarcbis", "file": "articles/dmarcbis.html", "changefreq": "monthly", "priority": "0.8"},
    {"loc": "/articles/dnssec", "file": "articles/dnssec.html", "changefreq": "monthly", "priority": "0.8"},
    {"loc": "/articles/dane", "file": "articles/dane.html", "changefreq": "monthly", "priority": "0.8"},
    {"loc": "/articles/spf-lookups", "file": "articles/spf-lookups.html", "changefreq": "monthly", "priority": "0.8"},
    {"loc": "/articles/p-reject", "file": "articles/p-reject.html", "changefreq": "monthly", "priority": "0.8"},
    {"loc": "/articles/aprf", "file": "articles/aprf.html", "changefreq": "monthly", "priority": "0.8"},
    {"loc": "/articles/postmaster-tools", "file": "articles/postmaster-tools.html", "changefreq": "monthly", "priority": "0.8"},
    {"loc": "/about", "file": "about.html", "changefreq": "monthly", "priority": "0.5"},
    {"loc": "/privacy", "file": "privacy.html", "changefreq": "yearly", "priority": "0.3"},
]


def _page_meta(file: str) -> Dict[str, str]:
    """Title, description and dateModified from a page's own HTML, so the
    sitemap and llms.txt can never disagree with what the page says."""
    try:
        html = (STATIC_DIR / file).read_text(encoding="utf-8")
    except OSError:
        return {}
    meta = {}
    m = re.search(r"<title>(.*?)</title>", html, re.S)
    if m:
        meta["title"] = m.group(1).strip().replace(" | dns-audit.com", "")
    m = re.search(r'<meta name="description" content="([^"]*)"', html)
    if m:
        meta["description"] = m.group(1)
    m = re.search(r'"dateModified":\s*"(\d{4}-\d{2}-\d{2})', html)
    if m:
        meta["modified"] = m.group(1)
    return meta


@app.get("/sitemap.xml")
async def sitemap():
    """Generate a simple sitemap for search engines."""
    base = "https://dns-audit.com"
    xml = '<?xml version="1.0" encoding="UTF-8"?>\n'
    xml += '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    for p in _SITE_PAGES:
        xml += "  <url>\n"
        xml += f"    <loc>{base}{p['loc']}</loc>\n"
        # Only a date the page itself states (an article's dateModified).
        modified = _page_meta(p["file"]).get("modified")
        if modified:
            xml += f"    <lastmod>{modified}</lastmod>\n"
        xml += f"    <changefreq>{p['changefreq']}</changefreq>\n"
        xml += f"    <priority>{p['priority']}</priority>\n"
        xml += "  </url>\n"
    xml += '</urlset>'
    return Response(content=xml, media_type="application/xml")


# The sister tools the site header links on every page. Each description is
# the meta description of that tool's own index page, copied as it stood on
# 2026-11-15; copy it again when the tool's page changes.
_SISTER_TOOLS = [
    ("Header Decoder", "https://headers.dns-audit.com/",
     "This free email header analyzer shows in one sentence why a message "
     "passed or failed SPF, DKIM, and DMARC, and what to fix."),
    ("APRF Reader", "https://aprf.dns-audit.com/",
     "Free APRF report reader. See whether your mail reaches the inbox, from "
     "the mailbox provider's own numbers: inbox and unwanted counts day by "
     "day, what changed, and a check against the draft standard. Free, no "
     "sign-up."),
]


@app.get("/llms.txt", response_class=PlainTextResponse, tags=["SEO"])
async def llms_txt():
    """A plain text map of the site for AI assistants (llmstxt.org): what
    the tool is, the tools, and every article with its own description."""
    base = "https://dns-audit.com"
    home = _page_meta("index.html")
    lines = [
        "# dns-audit.com",
        "",
        "> Free DNS and email security audit by Neil Anuskiewicz. Twelve checks "
        "(DMARC, SPF, DKIM, MX, MTA-STS, TLS-RPT, BIMI, DNSSEC, CAA, DANE, "
        "nameservers, Certificate Transparency) read from a domain's public "
        "records, with findings in plain language and copy-paste fixes.",
        "",
        "## Tools",
        "",
        f"- [{home.get('title', 'dns-audit.com')}]({base}/): {home.get('description', '')}",
    ]
    lines += [f"- [{name}]({url}): {desc}" for name, url, desc in _SISTER_TOOLS]
    lines += ["", "## Articles", ""]
    for p in _SITE_PAGES:
        if p["loc"].startswith("/articles/") and p["loc"] != "/articles/":
            meta = _page_meta(p["file"])
            lines.append(f"- [{meta.get('title', p['loc'])}]({base}{p['loc']}): "
                         f"{meta.get('description', '')}")
    lines += ["", "## About", "",
              f"- [About]({base}/about): who built the tool and why",
              f"- [Privacy]({base}/privacy): what an audit records"]
    return "\n".join(lines) + "\n"

