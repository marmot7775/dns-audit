"""
DNS Snapshot Storage
====================
Lightweight SQLite-based storage for tracking changes to public DNS records
over time. Only stores a new snapshot when a record actually changes.

All data stored is publicly available DNS records.
No personal data, IP addresses, or user tracking.
"""

import hashlib
import logging
import os
import sqlite3
import threading
from typing import Any, Dict, List

log = logging.getLogger(__name__)

_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dns_snapshots.db")
_RETENTION_DAYS = 90

# Thread-local connections (SQLite is not thread-safe by default)
_local = threading.local()


def _get_conn() -> sqlite3.Connection:
    """Get a thread-local SQLite connection."""
    if not hasattr(_local, "conn") or _local.conn is None:
        _local.conn = sqlite3.connect(_DB_PATH, timeout=5)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _local.conn.execute("PRAGMA synchronous=NORMAL")
        _init_db(_local.conn)
    return _local.conn


def _init_db(conn: sqlite3.Connection):
    """Create the schema if it does not exist."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS dns_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            record_type TEXT NOT NULL,
            record_value TEXT NOT NULL,
            record_hash TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_domain_type
            ON dns_snapshots(domain, record_type);
        CREATE INDEX IF NOT EXISTS idx_timestamp
            ON dns_snapshots(timestamp);
    """)


def _hash(value: str) -> str:
    """SHA-256 hash of a record value for fast comparison."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def store_snapshot(domain: str, record_type: str, record_value: str):
    """Store a DNS record snapshot if it has changed since the last one.

    Does nothing if the latest snapshot for this domain+type has the same hash.
    """
    if not record_value:
        return
    domain = domain.lower().strip()
    record_type = record_type.lower().strip()
    h = _hash(record_value)

    try:
        conn = _get_conn()
        row = conn.execute(
            "SELECT record_hash FROM dns_snapshots "
            "WHERE domain = ? AND record_type = ? "
            "ORDER BY timestamp DESC, id DESC LIMIT 1",
            (domain, record_type),
        ).fetchone()

        if row and row["record_hash"] == h:
            return  # No change

        conn.execute(
            "INSERT INTO dns_snapshots (domain, record_type, record_value, record_hash) "
            "VALUES (?, ?, ?, ?)",
            (domain, record_type, record_value, h),
        )
        conn.commit()
    except Exception as e:
        log.debug("Snapshot store failed: %s", e)


def store_removal(domain: str, record_type: str):
    """Record that a type seen before is no longer published.

    Stored as an empty value. Does nothing when the type was never seen, or
    when the latest snapshot already says it is gone, so a removal is one
    row however many audits follow it.
    """
    domain = domain.lower().strip()
    record_type = record_type.lower().strip()
    try:
        conn = _get_conn()
        row = conn.execute(
            "SELECT record_value FROM dns_snapshots "
            "WHERE domain = ? AND record_type = ? "
            "ORDER BY timestamp DESC, id DESC LIMIT 1",
            (domain, record_type),
        ).fetchone()
        if not row or not row["record_value"]:
            return
        conn.execute(
            "INSERT INTO dns_snapshots (domain, record_type, record_value, record_hash) "
            "VALUES (?, ?, ?, ?)",
            (domain, record_type, "", _hash("")),
        )
        conn.commit()
    except Exception as e:
        log.debug("Snapshot removal store failed: %s", e)


def _completed(raw: Any) -> bool:
    """True when a check ran and its lookup finished. Only then does an
    absent record mean the record is not published."""
    if not isinstance(raw, dict) or not raw:
        return False
    # "error" is a verdict (no record, a broken record), not a failed lookup.
    if raw.get("status") == "unavailable":
        return False
    return not (raw.get("lookup_failed") or raw.get("timed_out")
                or raw.get("unavailable_reason") or raw.get("error"))


def _hostname(value: Any) -> str:
    """A hostname as stored: DNS names compare without regard to case."""
    return str(value or "").strip().lower().rstrip(".")


def store_audit_snapshots(domain: str, raw_results: Dict[str, Any]):
    """Store snapshots for all records discovered during an audit.

    Extracts records from the raw_results dict produced by audit checks.
    Several records at one name are stored together, sorted, so the order a
    resolver happened to answer in is not a change. A type this audit looked
    up and found nothing for is stored as a removal.
    """
    domain = domain.lower().strip()

    def _put(record_type: str, value: str, raw: Any):
        if value:
            store_snapshot(domain, record_type, value)
        elif _completed(raw) and not raw.get("malformed_record"):
            # A record that is published but cannot be read is not removed.
            store_removal(domain, record_type)

    def _txt(raw: Dict[str, Any], key: str = "record") -> str:
        several = raw.get("multiple_records")
        if several and len(several) > 1:
            return " | ".join(sorted(str(r) for r in several))
        return raw.get(key) or ""

    # DMARC
    dmarc = raw_results.get("dmarc") or {}
    _put("dmarc", _txt(dmarc), dmarc)

    # SPF
    spf = raw_results.get("spf") or {}
    _put("spf", _txt(spf), spf)

    # MX (join sorted MX hosts as a single string for hashing)
    mx = raw_results.get("mx") or {}
    mx_records = mx.get("records") or []
    mx_details = mx.get("mx_details") or []
    if mx_records:
        mx_str = "; ".join(sorted(str(r).lower() for r in mx_records))
    else:
        mx_str = "; ".join(sorted(_hostname(d.get("hostname")) for d in mx_details if d.get("hostname")))
    _put("mx", mx_str, mx)

    # DKIM (store each discovered selector's record). A selector probe
    # cannot prove a key is gone, so no removal is stored here.
    dkim = raw_results.get("dkim") or {}
    for sel in dkim.get("found_selectors", []):
        selector_name = sel.get("selector", "")
        record = sel.get("record", "")
        if selector_name and record:
            store_snapshot(domain, f"dkim:{selector_name}", record)

    # MTA-STS
    mta_sts = raw_results.get("mta_sts") or {}
    _put("mta-sts", mta_sts.get("txt_record") or "", mta_sts)

    # TLS-RPT
    tls_rpt = raw_results.get("tls_rpt") or {}
    _put("tls-rpt", _txt(tls_rpt), tls_rpt)

    # DANE (store per MX host, the host's TLSA RRset as one string)
    dane = raw_results.get("dane") or {}
    for tlsa in dane.get("tlsa_records", []):
        mx_host = _hostname(tlsa.get("mx_host"))
        record = "; ".join(sorted(r.get("raw", "") for r in tlsa.get("records") or []))
        if mx_host and record:
            store_snapshot(domain, f"dane:{mx_host}", record)

    # DNSSEC
    dnssec = raw_results.get("dnssec") or {}
    _put("dnssec", dnssec.get("dnskey_record") or "", dnssec)

    # CAA
    caa = raw_results.get("caa") or {}
    caa_str = "; ".join(sorted(
        c["raw"] if isinstance(c, dict) else str(c)
        for c in caa.get("records") or []
    ))
    _put("caa", caa_str, caa)

    # Nameservers. No removal: a domain with no nameservers does not resolve,
    # and an empty list here is a lookup that did not finish.
    ns = raw_results.get("nameservers") or {}
    ns_list = ns.get("nameservers") or []
    if ns_list:
        ns_str = "; ".join(sorted(
            _hostname(n["hostname"] if isinstance(n, dict) else n)
            for n in ns_list
        ))
        store_snapshot(domain, "nameservers", ns_str)


def get_all_history(domain: str, limit_per_type: int = 5) -> Dict[str, List[Dict]]:
    """Get change history for all record types for a domain.

    Returns a dict keyed by record_type, each containing a list of snapshots.
    """
    domain = domain.lower().strip()
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT record_type, record_value, record_hash, timestamp "
            "FROM dns_snapshots "
            "WHERE domain = ? "
            "ORDER BY record_type, timestamp DESC, id DESC",
            (domain,),
        ).fetchall()

        history: Dict[str, List[Dict]] = {}
        for r in rows:
            rt = r["record_type"]
            if rt not in history:
                history[rt] = []
            if len(history[rt]) < limit_per_type:
                history[rt].append({
                    "record_value": r["record_value"],
                    "record_hash": r["record_hash"],
                    "timestamp": r["timestamp"],
                })
        return history
    except Exception as e:
        log.debug("All history fetch failed: %s", e)
        return {}


def purge_old_snapshots():
    """Remove snapshots older than _RETENTION_DAYS days."""
    try:
        conn = _get_conn()
        conn.execute(
            "DELETE FROM dns_snapshots WHERE timestamp < datetime('now', ?)",
            (f"-{_RETENTION_DAYS} days",),
        )
        conn.commit()
    except Exception as e:
        log.debug("Purge failed: %s", e)
