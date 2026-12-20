"""When a domain was registered, read from RDAP (RFC 9083), for the Email
Header Decoder's new-domain warning.

The decoder runs in the visitor's browser and may contact only
dns-audit.com and Cloudflare DNS, while RDAP answers come from whichever
registry runs a TLD. So the lookup happens here: IANA's bootstrap file
(RFC 9224) names the registry's RDAP server, and the registration event of
the domain object gives the date.

Anything short of a clean date is "unavailable", never a finding: a TLD
with no RDAP service, a registry that omits the event, a timeout. Nothing
here is logged, and the domain is kept only in the in-memory result cache.
"""
import threading
import time
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from audit_engine import _tld_extract
from checks_extra import _safe_fetch

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL = 24 * 3600
RESULT_TTL = 24 * 3600
RESULT_MAX = 5000
FETCH_TIMEOUT = 5.0
MAX_BOOTSTRAP_BYTES = 2_000_000
MAX_ANSWER_BYTES = 500_000

_lock = threading.Lock()
_bootstrap: Dict[str, str] = {}
_bootstrap_at = 0.0
_results: Dict[str, Tuple[float, dict]] = {}


def registered_domain(domain: str) -> str:
    """The name a registry holds: mail.shop.example.co.uk -> shop.example.co.uk."""
    ext = _tld_extract(domain)
    if not ext.suffix or not ext.domain:
        return ""
    return f"{ext.domain}.{ext.suffix}".lower()


def _get_json(url: str, max_bytes: int) -> Optional[dict]:
    """GET over https with the SSRF guard, following one https redirect."""
    for _ in range(2):
        if urlparse(url).scheme != "https":
            return None
        r = _safe_fetch(url, timeout=FETCH_TIMEOUT, headers={"Accept": "application/rdap+json, application/json"})
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"])
            continue
        if r.status_code != 200 or len(r.content) > max_bytes:
            return None
        data = r.json()
        return data if isinstance(data, dict) else None
    return None


def _load_bootstrap() -> Dict[str, str]:
    """TLD -> RDAP base URL, from IANA, refreshed daily. A failed refresh
    keeps the old table."""
    global _bootstrap, _bootstrap_at
    with _lock:
        if _bootstrap and time.time() - _bootstrap_at < BOOTSTRAP_TTL:
            return _bootstrap
    try:
        data = _get_json(BOOTSTRAP_URL, MAX_BOOTSTRAP_BYTES) or {}
    except (requests.exceptions.RequestException, ValueError):
        data = {}
    table: Dict[str, str] = {}
    for entry in data.get("services", []):
        if not (isinstance(entry, list) and len(entry) == 2):
            continue
        tlds, urls = entry
        base = next((u for u in urls if isinstance(u, str) and u.startswith("https://")), None)
        if not base:
            continue
        for tld in tlds:
            if isinstance(tld, str):
                table[tld.lower()] = base if base.endswith("/") else base + "/"
    with _lock:
        if table:
            _bootstrap, _bootstrap_at = table, time.time()
        return _bootstrap


def _registration_date(answer: dict) -> Optional[str]:
    for ev in answer.get("events", []) or []:
        if isinstance(ev, dict) and ev.get("eventAction") == "registration":
            raw = ev.get("eventDate")
            if not isinstance(raw, str):
                return None
            try:
                when = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return None
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            return when.astimezone(timezone.utc).date().isoformat()
    return None


def lookup(domain: str) -> dict:
    """{"domain", "registered" (YYYY-MM-DD or None), "status" ("ok" or
    "unavailable")}. domain is validated by the caller."""
    name = registered_domain(domain)
    out = {"domain": name or domain, "registered": None, "status": "unavailable"}
    if not name:
        return out
    now = time.time()
    with _lock:
        hit = _results.get(name)
        if hit and now - hit[0] < RESULT_TTL:
            return dict(hit[1])
    base = _load_bootstrap().get(name.rsplit(".", 1)[-1])
    if base:
        try:
            answer = _get_json(base + "domain/" + name, MAX_ANSWER_BYTES)
        except (requests.exceptions.RequestException, ValueError):
            answer = None
        date = _registration_date(answer) if answer else None
        if date:
            out.update(registered=date, status="ok")
    with _lock:
        if len(_results) >= RESULT_MAX:
            _results.clear()
        # A failure is cached too, so a registry that is down is not asked
        # again for every reader, but for an hour rather than a day.
        _results[name] = (now if out["status"] == "ok" else now - RESULT_TTL + 3600, out)
    return dict(out)
