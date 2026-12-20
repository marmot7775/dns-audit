"""
Audit Engine
=============
Orchestrates all security checks for a domain.
Each check runs independently -- if one fails, the others still complete.
Transforms every result into the card format the frontend and the PDF
render.
"""

import ipaddress
import logging
import os
import re
from urllib.parse import unquote
import secrets
import threading as _ct_threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape as _e
from typing import Any, Dict, List, Optional, Set, Tuple, TypedDict

log = logging.getLogger(__name__)

# Per-check timeout in seconds (prevents hung DNS queries from blocking the audit)
CHECK_TIMEOUT = 15

# Seconds the sender map (Sendermap) gets inside the audit's deadline, the
# fingerprinter's 8 s before it. Measured over tools' 20 step 1 domains on a
# warm and a cold cache: see the Sendermap step 2 commit. Since sending
# subdomains are mapped too (2026-10-28) a large domain's map can need 10 to
# 15 s; past this budget the domain-only map stands in (map_senders).
SENDER_MAP_BUDGET = 8

# CT (crt.sh) result cache -- 24-hour TTL because CT data rarely changes
# and crt.sh is frequently slow or unavailable. Expired entries are kept
# deliberately (see _get_stale_ct), so this is the one cache in the process
# that isn't bounded by its own TTL. Every other container here is
# capped -- _cache at CACHE_MAX_SIZE, _rate_limits at 10000 IPs,
# dns_tools's _PLAIN_CACHE and _DNSSEC_CACHE at 2000 and 1000 -- and this
# one grew without limit: a crawler walking a domain list, or organic
# traffic over time, holds every distinct domain it has ever seen until
# the process restarts.
class _CTCacheEntry(TypedDict):
    data: Dict[str, Any]
    timestamp: float


_ct_cache: Dict[str, _CTCacheEntry] = {}
_ct_cache_lock = _ct_threading.Lock()
CT_CACHE_TTL = 86400  # 24 hours
CT_CACHE_MAX_SIZE = 2000
# A crt.sh timeout is remembered for a short while in its own map, so a
# domain crt.sh cannot answer for does not make every audit in the next few
# minutes wait out the same timeout again. It lives apart from _ct_cache so
# it never overwrites a real past result, which _get_stale_ct still serves.
_ct_timeout_cache: Dict[str, _CTCacheEntry] = {}
CT_TIMEOUT_CACHE_TTL = 900  # 15 minutes
# Cert Spotter fallback: pages read, and the time all of them share.
CT_SPOTTER_MAX_PAGES = 3
CT_SPOTTER_BUDGET_S = 8.0


def _evict_oldest_cache_entries(cache: Dict[str, _CTCacheEntry]) -> None:
    if len(cache) <= CT_CACHE_MAX_SIZE:
        return
    oldest_keys = sorted(cache, key=lambda key: cache[key]["timestamp"])[:100]
    for key in oldest_keys:
        cache.pop(key, None)


def _get_cached_ct(domain: str) -> Optional[Dict[str, Any]]:
    with _ct_cache_lock:
        entry = _ct_cache.get(domain)
        if entry and (time.time() - entry['timestamp']) < CT_CACHE_TTL:
            return entry['data']
    return None


def _get_stale_ct(domain: str) -> Optional[Dict[str, Any]]:
    """Return stale cache entry if available (for fallback on timeout)."""
    with _ct_cache_lock:
        entry = _ct_cache.get(domain)
        if entry:
            return entry['data']
    return None


def _set_cached_ct(domain: str, data: Dict[str, Any]) -> None:
    with _ct_cache_lock:
        _ct_cache[domain] = {'data': data, 'timestamp': time.time()}
        # Evict the oldest entries once over the cap. Staleness is not
        # eviction here (see the module comment): an entry surviving under
        # the cap stays available to _get_stale_ct however old it is, the
        # same as before this cap existed.
        _evict_oldest_cache_entries(_ct_cache)


def _get_cached_ct_timeout(domain: str) -> Optional[Dict[str, Any]]:
    with _ct_cache_lock:
        entry = _ct_timeout_cache.get(domain)
        if entry and (time.time() - entry['timestamp']) < CT_TIMEOUT_CACHE_TTL:
            return dict(entry['data'])
    return None


def _set_cached_ct_timeout(domain: str, data: Dict[str, Any]) -> None:
    with _ct_cache_lock:
        _ct_timeout_cache[domain] = {
            'data': {**data, 'unavailable_reason': 'timeout_cached'},
            'timestamp': time.time(),
        }
        if len(_ct_timeout_cache) > CT_CACHE_MAX_SIZE:
            now = time.time()
            for key in [k for k, v in _ct_timeout_cache.items()
                        if now - v['timestamp'] >= CT_TIMEOUT_CACHE_TTL]:
                _ct_timeout_cache.pop(key, None)
            _evict_oldest_cache_entries(_ct_timeout_cache)


import dns.resolver
import dns.flags
import dns.exception
import dns.message
import dns.query
import dns.rdatatype
import dns.dnssec
import dns.name
import dns.rcode


def _is_private_ip(ip_str: str) -> bool:
    """Check if an IP address is private/loopback/reserved."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local
    except ValueError:
        return True  # Reject unparseable IPs

# Address space no resolver on the public internet can reach a nameserver
# in: private use (RFC 1918), loopback, link-local, shared address space
# (RFC 6598), "this network", and for IPv6 unique local, link-local, loopback
# and unspecified. The documentation ranges of RFC 5737 and RFC 3849 are left
# out on purpose: they never appear in a working zone, and this project's
# test zones are written in them.
_NS_UNROUTABLE_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
    "fc00::/7", "fe80::/10", "::1/128", "::/128",
))


def _ns_address_unroutable(ip_str: str) -> bool:
    """True when a nameserver address cannot be reached from the internet."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return any(addr.version == net.version and addr in net for net in _NS_UNROUTABLE_NETWORKS)


from checks_extra import check_mta_sts, check_tls_rpt, check_bimi
from mx_check import check_mx
import spf_syntax
from spf_recursive import (SPF_LOOKUP_LIMIT, is_broad_range, count_spf_lookups, effective_all, open_authorizations,
                           repair_spf_missing_spaces, terms_after_all)
from sendermap.model import Claim, Kind, Need, Role, SenderMap, Service, State, Tier
from sendermap.setup import WORDS as SETUP_WORDS
from sendermap_adapter import (MAP_THREADS, hosted_spf_service, map_dkim_providers,
                               map_senders, spf_hosts, spf_include)
from dkim_formatter import (DKIM_MULTIPLE_KEYS_TEXT, analyze_dkim_key_strength,
                            dkim_key_records, dkim_key_usable)
from anomaly_detector import detect_anomalies

from dmarc_tree_walk import dmarc_tree_walk
import tldextract
# ProtectHome=read-only on the prod systemd unit makes tldextract's
# default ~/.cache path unwritable, which crashes the DMARC check.
# Pin the cache under the working directory (in ReadWritePaths).
_tldextract_cache_dir = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".tldextract_cache"
)
# suffix_list_urls=() pins the bundled public suffix snapshot and takes
# the network off the audit hot path entirely. .tldextract_cache/ is
# gitignored, so without this the first lookup after every restart
# fetched the list over HTTPS, serialized behind a file lock across
# every concurrent audit. Public suffixes change on the order of weeks,
# so a snapshot that ships with the pinned version is close enough.
# cache_fetch_timeout is set anyway: it defaults to None, so if a future
# edit restores the URLs the fetch would once again hang without bound.
_tld_extract = tldextract.TLDExtract(
    cache_dir=_tldextract_cache_dir,
    suffix_list_urls=(),
    cache_fetch_timeout=3.0,
)
from spf_intelligence import smart_dkim_check, DKIM_WAVE_CHUNK as _DKIM_WAVE_CHUNK
from dns_tools import (
    is_spf_record,
    get_dnssec_resolver,
    is_dmarc_version_tag,
    version_tag_deviations,
)

from result_transformer import (
    transform_aprf,
    _registry_suffix,
    attach_reject_dkim_note,
    attach_what_this_is,
    PILL_ABSENT,
    PILL_FAIL,
    PILL_NOT_APPLICABLE,
    PILL_PASS,
    PILL_WARN,
    transform_dmarc,
    transform_spf,
    transform_dkim,
    transform_mx,
    transform_mta_sts,
    transform_tls_rpt,
    transform_bimi,
    transform_dnssec,
    transform_dane,
    transform_caa,
    transform_nameservers,
    transform_ct,
    build_security_roadmap,
    build_executive_summary,
    build_sender_requirements,
    build_subdomain_audit,
    build_change_detection,
    build_consistency_findings,
    _build_provider_intelligence,
    _lookup_unavailable_card,
    _split_dkim_selectors,
    _usable_dkim_selectors,
    ARTICLE_SPF_LOOKUPS,
    RFC9989_RETIRED_TAGS,
)
from dns_snapshots import store_audit_snapshots, get_all_history, purge_old_snapshots


# ============================================================
# Business Risk Vocabulary
# ============================================================
# Plain-English business-impact callouts for selected SPF/DKIM/DMARC findings.
# Audience: non-technical readers (executives, compliance, marketing).
# Style rules: max 25 words per sentence, no em-dashes, no scare tactics,
# second person ("your domain", "your customers"). Lead with consequence.

BUSINESS_RISK = {
    # ── SPF ──────────────────────────────────────────────────
    "SPF_NO_RECORD": (
        "Without SPF, receivers have no list of servers allowed to send as your "
        "domain. Mail claiming to be from you cannot be checked against one."
    ),
    "SPF_MULTIPLE_RECORDS": (
        "Multiple SPF records cause receivers to ignore all of them, so your "
        "legitimate mail fails authentication and may be marked as spam."
    ),
    "SPF_PERMERROR": (
        "With an SPF PermError no message passes SPF, so DMARC has only DKIM "
        "to rely on. Any sender that does not sign with an aligned DKIM key "
        "will fail DMARC."
    ),
    "SPF_PLUS_ALL": (
        "Authorizing every server on the internet means SPF passes for any "
        "server, including one sending mail that impersonates your domain."
    ),
    "SPF_NEUTRAL_ALL": (
        "?all gives unlisted servers a neutral result, which is not a pass, so "
        "it gives DMARC nothing. Receivers that use SPF alone get no signal."
    ),
    "SPF_NO_ALL": (
        "Without an all mechanism, receivers default to neutral and have no "
        "guidance to reject spoofed mail from your domain."
    ),
    # ── DMARC ────────────────────────────────────────────────
    "DMARC_NO_RECORD": (
        "No DMARC record means receivers have no guidance on what to do with "
        "unauthenticated mail. Google, Yahoo, and Microsoft (Outlook.com) require a DMARC record from senders "
        "of 5,000 or more messages a day to their users. They say non-compliant mail "
        "may be rate limited, blocked, or sent to spam."
    ),
    "DMARC_MULTIPLE_RECORDS": (
        "When multiple DMARC records exist, receivers ignore the policy entirely, "
        "so spoofing protections you intended to publish are not actually applied."
    ),
    "DMARC_P_NONE": (
        "DMARC monitoring-only mode collects reports but does not block anything. "
        "p=none requests no action, so each receiver applies only its own filtering "
        "to mail that fails."
    ),
    "DMARC_NO_RUA": (
        "Without aggregate reports you cannot see who is sending "
        "as your domain or whether their mail passes."
    ),
    "DMARC_PCT_LOW": (
        "Partial enforcement applies the published policy to only part of the "
        "failing mail. The rest gets the next weaker treatment, quarantine under "
        "p=reject and none under p=quarantine."
    ),
    "DMARC_TEST_MODE": (
        "Test mode signals receivers to apply a softer policy than published, so "
        "the policy in effect is the relaxed one, not the one you intended."
    ),
    "DMARC_PARSE_FAILURE": (
        "An unparseable DMARC record gives receivers no policy to apply, leaving "
        "your domain effectively unprotected against spoofing."
    ),
    # ── DKIM ─────────────────────────────────────────────────
    "DKIM_NO_KEYS_FOUND": (
        "Without DKIM, mail can be modified in transit and your domain reputation "
        "cannot accumulate. Receivers have less reason to trust your mail, "
        "increasing spam folder placement."
    ),
    "DKIM_SELECTOR_NOT_FOUND": (
        "If your DKIM selector is missing or misconfigured, receivers cannot "
        "verify your signatures and your mail is more likely to land in spam."
    ),
    "DKIM_WEAK_KEY": (
        "This key is below the RSA size RFC 8301 recommends and should be "
        "rotated to a 2048-bit RSA key."
    ),
    "DKIM_REVOKED_KEY": (
        "An empty p= tag is how RFC 6376 revokes a key. Leaving the record "
        "published is the correct way to retire one. A receiver that meets a "
        "delayed or replayed message then gets an explicit revocation, not a "
        "missing record. Nothing signs with this selector, and nothing needs "
        "doing about it."
    ),
    "DKIM_UNDECODABLE_KEY": (
        "The published key does not parse as a public key, which is what a TXT "
        "value truncated by a DNS provider looks like. Every message signed with "
        "this selector fails DKIM verification at receivers."
    ),
    "DKIM_NO_KEY": (
        "A DKIM record with no p= tag publishes no key at all. Receivers have "
        "nothing to verify a signature against, so every signed message fails."
    ),
}


# ============================================================
# Scope Configuration
# ============================================================

# The first four are the pills, one per question a sender asks, in pill
# order (2026-10-25); deliverability is the home page default and an API
# call with no scope still runs complete. dmarc and dns_security were Doc
# 103 pills: they stay valid API scopes with no pill, and the page maps a
# link that names them to the nearest pill (LEGACY_SCOPES in app.js).
SCOPE_CHECKS = {
    "deliverability": {"dmarc", "spf", "dkim", "mx"},
    "senders":        {"dmarc", "spf", "dkim", "mx"},
    "email_security": {"dmarc", "spf", "dkim", "mx", "mta_sts", "tls_rpt", "dane", "bimi"},
    "complete":       None,  # None = run all
    "dmarc":          {"dmarc", "spf", "dkim"},
    "dns_security":   {"dnssec", "caa", "dane", "nameservers", "ct"},
}
PILL_SCOPES = ["deliverability", "senders", "email_security", "complete"]

# Display name for each scope, matching the button labels in
# static/index.html's scope selector.
SCOPE_LABELS = {
    "deliverability": "Inbox readiness",
    "senders":        "Who sends as you",
    "email_security": "Spoofing protection",
    "complete":       "Full audit",
    "dmarc":          "DMARC check",
    "dns_security":   "DNS security",
}

# Retired scope keys. Each maps to the scope that runs at least the
# checks it ran, so old links and API callers keep working. Resolved by
# resolve_scope() before anything reads it.
LEGACY_SCOPES = {
    "email_full": "email_security",
    "transport": "email_security",
    "dns_infra": "dns_security",
    "security_scan": "complete",
}


def resolve_scope(scope):
    """Return the canonical scope key, None for complete.

    Accepts a current key, a legacy key, or None. Raises ValueError
    for anything else, naming the valid keys."""
    if not scope:
        return None
    key = LEGACY_SCOPES.get(scope, scope)
    if key not in SCOPE_CHECKS:
        raise ValueError(f"Invalid scope '{scope}'. Valid scopes: {', '.join(SCOPE_CHECKS)}")
    return None if key == "complete" else key

# Every check key any scope can run. A literal union, not derived at import
# time from SCOPE_CHECKS.values(), so the PDF cover's "N of TOTAL checks"
# line has a fixed denominator that does not shift if a scope's check set
# changes without a new check being added.
ALL_SCOPE_CHECK_KEYS = {
    "dmarc", "spf", "dkim", "mx", "mta_sts", "tls_rpt", "bimi",
    "dnssec", "caa", "dane", "nameservers", "ct",
}

# Checks that depend on MX raw results
_MX_DEPENDENTS = {"spf", "dkim", "mta_sts", "tls_rpt", "bimi", "dane"}
# Checks that depend on SPF raw results
_SPF_DEPENDENTS = {"dkim"}


def _should_include(check_key, scope_set):
    """Return True if this check's card should appear in results."""
    return scope_set is None or check_key in scope_set


# ============================================================
# DNS Helpers
# ============================================================

# Backed by the shared plain answer cache. A single complete audit used to
# re-issue about 35 identical queries because nothing anywhere cached.
from dns_tools import get_resolver as _get_resolver, lookup_ttl as _lookup_ttl
from dns_hosts import dns_host_block, lookup_zone


def _get_dnssec_resolver(timeout: float = 8.0):
    """
    Return a resolver configured for DNSSEC queries.

    Key differences from _get_resolver():
      - Sets the DO (DNSSEC OK) EDNS flag so the recursive resolver
        returns DNSKEY/RRSIG/DS records and sets the AD bit when
        validation succeeds.
      - Uses DNSSEC-validating public resolvers instead of the system
        default, which may be a stub resolver that strips DNSSEC data.
      - Larger EDNS buffer (4096) to handle DNSKEY responses which
        are often >512 bytes.
      - Draws from its own cache, separate from the plain one. dnspython
        keys the cache on (name, rdtype, rdclass) only, so sharing would
        let a plain answer with no RRSIG satisfy a DNSSEC query.
    """
    return get_dnssec_resolver(timeout)


def _lookup_txt(name: str, raise_on_failure: bool = False) -> List[str]:
    """Look up TXT records, correctly concatenating multi-string records.

    Per RFC 7208 Section 3.3, multi-string TXT records MUST be
    concatenated with no separator (raw byte join).  This preserves
    values that span string boundaries (e.g. a 255-byte split landing
    mid-IP-address).  SPF-specific code downstream uses
    repair_spf_missing_spaces() to handle domains (like GitHub) that
    store each mechanism as a separate string without embedded spaces.

    By default, every DNS outcome collapses to an empty list, which is
    correct for callers that only care whether a record exists. Pass
    raise_on_failure=True when the caller must distinguish "no record
    published" (NXDOMAIN/NoAnswer, still returned as []) from "the
    lookup itself failed" (SERVFAIL, REFUSED, timeout), which is
    re-raised instead of being silently treated as absence.

    Differs from checks_extra._lookup_txt, which raises its own LookupFailed
    on failure and leaves escaped semicolons as they are.
    """
    try:
        resolver = _get_resolver()
        answers = resolver.resolve(name, "TXT")
        records = []
        for rdata in answers:
            parts = []
            for s in rdata.strings:
                # errors="replace": a TXT record is bytes, not UTF-8 by
                # contract. UnicodeDecodeError is not a DNSException, so an
                # un-decodable byte anywhere at the apex escaped every
                # handler below and turned a valid SPF record into
                # "SPF: check failed". spf_recursive does the same.
                parts.append(
                    s.decode("utf-8", errors="replace")
                    if isinstance(s, bytes) else str(s)
                )
            # Concatenate WITHOUT spaces -- RFC-correct for all record types.
            txt = "".join(parts)
            # Some resolvers escape semicolons in TXT records (\;).
            # Normalize so downstream parsers split correctly.
            txt = txt.replace("\\;", ";")
            records.append(txt)
        return records
    except dns.resolver.NXDOMAIN:
        return []
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NoNameservers:
        log.debug("SERVFAIL/REFUSED for TXT lookup: %s", name)
        if raise_on_failure:
            raise
        return []
    except dns.exception.Timeout:
        log.debug("Timeout for TXT lookup: %s", name)
        if raise_on_failure:
            raise
        return []
    except dns.exception.DNSException as e:
        log.debug("DNS error for TXT lookup %s: %s", name, e)
        if raise_on_failure:
            raise
        return []


# ============================================================
# DMARC Report Service Map
# ============================================================

DMARC_REPORT_SERVICES = {
    "dmarcian.com": "dmarcian",
    "ag.dmarcian.com": "dmarcian",
    "valimail.com": "Valimail",
    "agari.com": "Agari",
    "easydmarc.com": "EasyDMARC",
    "postmarkapp.com": "Postmark",
    "dmarc.postmarkapp.com": "Postmark",
    "report-uri.com": "Report URI",
    "uriports.com": "URIports",
    "ondmarc.com": "Red Sift OnDMARC",
    "dmarc.service.gov.uk": "UK NCSC Mail Check",
}


# ============================================================
# DMARC Report Authorization Check (RFC 7489 S7.1)
# ============================================================

def _report_org_domain(domain: str, tree_walk_result: Optional[Dict] = None) -> str:
    """The organizational domain a report destination is compared against.

    Tree walk takes priority; fall back to the PSL-aware _get_org_domain so
    two-part TLDs like co.uk and com.au resolve correctly (an inline
    last-two-labels heuristic would yield "co.uk" for example.co.uk and
    falsely flag rua=mailto:dmarc@example.co.uk as external).

    Shared by the DMARC external destination check and the APRF destination
    check, so the two can never disagree about what counts as external.
    """
    if tree_walk_result and tree_walk_result.get("org_domain"):
        return tree_walk_result["org_domain"].lower().rstrip(".")
    psl_org = _get_org_domain(domain)
    if psl_org:
        return psl_org.lower().rstrip(".")
    return domain.lower().rstrip(".")


def _is_external_destination(dest_domain: str, org_domain: str) -> bool:
    """True when a report address is outside the organizational domain."""
    return dest_domain != org_domain and not dest_domain.endswith("." + org_domain)


def _check_report_authorization(domain: str, raw_dmarc: Dict, tree_walk_result: Optional[Dict] = None,
                                policy_domain: Optional[str] = None) -> Optional[Dict]:
    """Check whether external DMARC report destinations are authorized.

    RFC 9990 S4 (Verifying External Destinations), previously RFC 7489 S7.1:
    when rua/ruf points to an external domain, that domain must publish a TXT
    record at {audited}._report._dmarc.{dest} containing 'v=DMARC1' to
    authorize report delivery. Without this, reports are silently dropped.

    policy_domain is the domain the record was retrieved from, when that is
    not the audited one: a subdomain inheriting its parent's record is
    checked against the parent's name (RFC 9990 section 4, #454).
    """
    domain = (policy_domain or domain).lower().rstrip(".")
    resolver = _get_resolver()
    destinations = []
    issues = []
    ruf_present = False

    org_domain = _report_org_domain(domain, tree_walk_result)

    # Pass 1: build the destination list. No DNS happens here, so every
    # probe below can be issued at once.
    for tag_type in ("rua", "ruf"):
        raw_val = raw_dmarc.get(tag_type)
        if not raw_val:
            continue
        if tag_type == "ruf":
            ruf_present = True

        addrs = [a.strip() for a in raw_val.split(",") if a.strip()]
        for addr in addrs:
            # RFC 7489 allows an optional !size modifier on a report URI.
            # It is part of the URI, not part of the address, so strip it
            # before the domain is read or the org domain never matches.
            if addr[:7].lower() == "mailto:":
                addr = addr[7:]
            # A mailto: URI may carry a query (RFC 6068: ?subject=...), which
            # is not part of the address. Read as part of the host it made
            # the domain's own mailbox an "unauthorized external host" (#355).
            email = unquote(addr.split("?", 1)[0].split("!", 1)[0])
            if "@" not in email:
                continue
            dest_domain = email.rsplit("@", 1)[1].lower().rstrip(".")
            if not re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}",
                                dest_domain):
                continue

            is_external = _is_external_destination(dest_domain, org_domain)

            dest_info = {
                "type": tag_type,
                "address": email,
                "domain": dest_domain,
                "is_external": is_external,
                "authorized": None,
                "has_mx": None,
                "service": None,
            }

            # Match against known services
            for svc_domain, svc_name in DMARC_REPORT_SERVICES.items():
                if dest_domain == svc_domain or dest_domain.endswith("." + svc_domain):
                    dest_info["service"] = svc_name
                    break

            destinations.append(dest_info)

    # Pass 2: probe every destination at once.
    #
    # Serially this was two queries per address under a 10 second budget, so
    # a record listing four rua addresses needed eight round trips, overran,
    # and the caller's except-and-log dropped the entire report chain section
    # from the response. A reader then saw no section and no note, which
    # makes a domain whose reports really are going somewhere unauthorized
    # look exactly like one that was never checked.
    def _auth_fqdn(dest: Dict) -> str:
        """Where an external destination authorizes reports (RFC 7489 S7.1)."""
        return f"{domain}._report._dmarc.{dest['domain']}"

    def _probe(dest: Dict) -> None:
        if dest["is_external"]:
            auth_fqdn = _auth_fqdn(dest)
            try:
                txt_records = _lookup_txt(auth_fqdn, raise_on_failure=True)
                _auth = [r for r in txt_records if is_dmarc_version_tag(r)]
                dest["authorized"] = bool(_auth)
                # RFC 9990 section 4: the confirming record may name an
                # override URI, and when its host is again a different
                # domain the receiver "MUST NOT generate a report" to
                # either address.
                for _r in _auth:
                    for _k, _v in ((p.partition("=")[0].strip().lower(),
                                    p.partition("=")[2]) for p in _r.split(";")):
                        if _k != dest["type"]:
                            continue
                        for _u in _v.split(","):
                            _h = unquote(_u.strip().split("?", 1)[0].split("!", 1)[0])
                            _h = _h.rsplit("@", 1)[-1].lower().rstrip(".") if "@" in _h else ""
                            if _h and _h != dest["domain"]:
                                dest["authorized"] = False
                                dest["override_elsewhere"] = _h
            except dns.exception.DNSException:
                # The lookup itself failed (SERVFAIL, REFUSED, timeout).
                # That is not the same as the destination having published
                # no authorization record, so report indeterminate rather
                # than telling the user their reports are dropped.
                dest["authorized"] = None
                dest["authorization_check_failed"] = True
        else:
            dest["authorized"] = None  # same domain, no auth needed

        try:
            resolver.resolve(dest["domain"], "MX")
            dest["has_mx"] = True
        except dns.resolver.NXDOMAIN:
            dest["has_mx"] = False
            dest["exists"] = False
        except dns.resolver.NoAnswer:
            dest["has_mx"] = False
        except dns.exception.DNSException:
            # A timeout or SERVFAIL says nothing about the MX record.
            dest["has_mx"] = None

    if destinations:
        # _probe_executor, not _shared_executor. This function is itself
        # running as a task on _shared_executor, and the rule at that pool's
        # definition is that no task may submit into the pool it is running
        # on: it would block waiting on a queue it is holding a worker in.
        list(_probe_executor.map(_probe, destinations))

    # Pass 3: turn the probe results into issues, in destination order so
    # the report reads the same way on every run.
    for dest in destinations:
        if not dest["is_external"]:
            # A mailbox inside the domain needs no authorization, but a host
            # that does not exist receives nothing (#355).
            if dest.get("exists") is False:
                issues.append({
                    "severity": "warning",
                    "issue": f"Report destination does not exist: {dest['domain']}",
                    "plain_english": (
                        f"{dest['domain']} does not exist in DNS, so reports sent to "
                        f"{dest['address']} cannot be delivered."
                    ),
                    "fix": (f"Point {dest['type']} at a mailbox on a name that receives "
                            "mail."),
                })
            continue
        email = dest["address"]
        dest_domain = dest["domain"]
        auth_fqdn = _auth_fqdn(dest)

        if dest["authorized"] is False:
            issues.append({
                "severity": "error",
                "issue": f"External report destination not authorized: {email}",
                "plain_english": (
                    f"Reports sent to {email} will be silently dropped. "
                    + (f"The record at {auth_fqdn} redirects them to an address at "
                       f"{dest['override_elsewhere']}, a different domain again, and RFC 9990 "
                       "section 4 has receivers send nothing in that case."
                       if dest.get("override_elsewhere") else
                       f"RFC 9990 section 4 requires {dest_domain} to publish a TXT record at "
                       f"{auth_fqdn} containing 'v=DMARC1' to authorize report delivery.")
                ),
                "fix": (
                    (f"Ask the administrator of {dest_domain} to take the {dest['type']} "
                     f"override out of the record at {auth_fqdn}, or point it at an "
                     f"address on {dest_domain}."
                     if dest.get("override_elsewhere") else
                     f"Ask the administrator of {dest_domain} to add a TXT record at "
                     f"{auth_fqdn} with value: v=DMARC1, or send reports to an "
                     f"address at {domain} instead.")
                ),
            })
        elif dest.get("authorization_check_failed"):
            issues.append({
                "severity": "warning",
                "issue": f"Could not verify report authorization for: {email}",
                "plain_english": (
                    f"The DNS lookup for {auth_fqdn} failed (timeout or server "
                    f"error), so it's undetermined whether {dest_domain} has "
                    f"authorized {domain} to send it DMARC reports."
                ),
                "fix": (
                    f"Re-run the audit later, or manually verify that {auth_fqdn} "
                    f"contains 'v=DMARC1'."
                ),
            })

        if dest["has_mx"] is False:
            issues.append({
                "severity": "warning",
                "issue": f"Report destination has no MX: {dest_domain}",
                "plain_english": (
                    f"The domain {dest_domain} has no MX records, meaning it may not be "
                    f"able to receive DMARC aggregate reports sent to {email}."
                ),
                "fix": f"Verify that {dest_domain} can receive email, or use a different report address.",
            })

    if ruf_present:
        issues.append({
            "severity": "info",
            "issue": "Forensic reporting (ruf) configured",
            "plain_english": (
                "Forensic reporting (ruf) is configured. Most mailbox providers do not send "
                "failure reports because of PII concerns."
            ),
            "fix": "No action needed. ruf is optional and most providers do not honor it.",
        })

    if not destinations:
        return None

    return {
        "report_destinations": destinations,
        "report_auth_issues": issues,
        "ruf_provider_note": ruf_present,
    }


# ============================================================
# Classic DMARC Inheritance (RFC 7489 Section 6.6.3)
# ============================================================

def _get_org_domain(domain: str) -> Optional[str]:
    """Determine the Organizational Domain using the Public Suffix List.

    Per RFC 7489 Section 3.2, the Organizational Domain is the domain
    at one level below the Public Suffix. For example:
      mail.yahoo.com -> yahoo.com
      sub.example.co.uk -> example.co.uk
      yahoo.com -> yahoo.com (already the org domain)

    Uses tldextract with its bundled public suffix list.

    Returns None if the domain cannot be parsed.
    """
    ext = _tld_extract(domain)
    if not ext.domain or not ext.suffix:
        return None
    return f"{ext.domain}.{ext.suffix}"


def _enrich_dmarc_inheritance(
    raw_dmarc: Dict,
    domain: str,
    tree_walk_result: Optional[Dict] = None,
) -> None:
    """Enrich raw DMARC result with inherited policy for subdomains.

    Implements RFC 7489 Section 6.6.3: if no DMARC record exists at the
    Author Domain, check the Organizational Domain (determined via PSL).

    Uses tree walk result first (if available), falls back to PSL-based
    org domain lookup. Modifies raw_dmarc in place, adding:
      - inherited_from: the domain that provided the policy
      - inherited_policy: the effective policy (sp= or p=)
      - inherited_record: the full DMARC record from the org domain
      - is_subdomain: True
      - inheritance_method: "tree_walk" or "psl" (for transparency)
    """
    if raw_dmarc.get("record") and not raw_dmarc.get("multiple_records"):
        return  # Has its own record, no inheritance needed
    # Two records at one name are all discarded (RFC 9989 section 4.10) and
    # the walk goes on to the parent, so what the parent publishes applies.
    # "record" holds the first duplicate, which used to end the search here
    # and leave every surface saying no policy applies (#354).

    # A malformed record at this name does not stop inheritance. RFC 7489
    # section 6.6.3 and RFC 9989 section 4.10 discard records that fail the
    # version gate first, and an empty set after that sends the receiver up
    # the tree. The card still reports the broken record; this only records
    # which policy receivers apply instead.

    # A walk that could not read one of its levels cannot say which policy
    # applies: the unread level is exactly where a different one would live.
    # RFC 9989 section 4.10.1 distinguishes "no such record" from "a transient
    # DNS error" in as many words, and this is the consumer that has to honour
    # the distinction. inheritance_lookup_failed is the flag the card, the
    # roadmap, the plan and the resilience section already read.
    if tree_walk_result and tree_walk_result.get("walk_incomplete"):
        _failed = [s.get("query") for s in tree_walk_result.get("steps", [])
                   if s.get("lookup_failed")]
        log.info("DMARC tree walk incomplete for %s; unread: %s", domain, _failed)
        raw_dmarc["inheritance_lookup_failed"] = True
        raw_dmarc["inheritance_lookup_target"] = _failed[0] if _failed else None
        return

    # -- Try tree walk first (RFC 9989) --
    if (tree_walk_result
        and tree_walk_result.get("policy_source")
        and tree_walk_result.get("is_subdomain")):
        eff_policy = (tree_walk_result.get("effective_policy") or "").lower()
        if eff_policy:
            raw_dmarc["inherited_from"] = tree_walk_result["policy_source"]
            raw_dmarc["inherited_policy"] = eff_policy
            raw_dmarc["inherited_record"] = tree_walk_result.get("effective_record")
            raw_dmarc["is_subdomain"] = True
            raw_dmarc["applied_tag"] = tree_walk_result.get("applied_tag", "p")
            raw_dmarc["inheritance_method"] = "tree_walk"
            _recover_inherited_policy(raw_dmarc)
            # news24.co.za: the only policy above it is the co.za registry's.
            # That makes the name its own organizational domain, not a
            # subdomain, so subdomain discovery and the alignment cross-check
            # run as they would for any domain with no record. The inherited_*
            # fields stay so the card can say what the registry publishes.
            if (_registry_suffix(domain, raw_dmarc["inherited_from"])
                    and (_get_org_domain(domain) or "").lower() == domain.lower().rstrip(".")):
                raw_dmarc["is_subdomain"] = False
                raw_dmarc["inherited_from_registry"] = True
            return

    # -- Fallback: classic RFC 7489 PSL-based org domain lookup --
    org_domain = _get_org_domain(domain)
    if not org_domain or org_domain.lower() == domain.lower():
        return  # Already the org domain, no inheritance possible

    # A failed lookup here is not "the parent publishes no policy". The
    # subdomain card falls back to "No DMARC policy published" on that path,
    # which is a claim about the org domain this code did not establish.
    try:
        org_recs = _lookup_txt(f"_dmarc.{org_domain}", raise_on_failure=True)
    except dns.exception.DNSException:
        log.info("Inherited DMARC lookup did not complete for _dmarc.%s", org_domain)
        raw_dmarc["inheritance_lookup_failed"] = True
        raw_dmarc["inheritance_lookup_target"] = f"_dmarc.{org_domain}"
        return

    org_dmarc = [r for r in org_recs if is_dmarc_version_tag(r)]
    if len(org_dmarc) != 1:
        return  # No valid record (zero or multiple)

    org_record = org_dmarc[0].strip()
    # Parse tags from org domain record
    org_tags = {}
    for part in org_record.split(";"):
        part = part.strip()
        if "=" in part:
            key, _, val = part.partition("=")
            org_tags[key.strip().lower()] = val.strip()

    # Determine effective policy: sp= overrides p= for subdomains
    sp = org_tags.get("sp", "").lower()
    p = org_tags.get("p", "").lower()
    effective_policy = sp if sp else p

    if effective_policy:
        raw_dmarc["inherited_from"] = org_domain
        raw_dmarc["inherited_policy"] = effective_policy
        raw_dmarc["inherited_record"] = org_record
        raw_dmarc["is_subdomain"] = True
        raw_dmarc["applied_tag"] = "sp" if sp else "p"
        raw_dmarc["inheritance_method"] = "psl"
        _recover_inherited_policy(raw_dmarc)


def _bimi_dmarc_blockers(domain: str, raw_dmarc: Dict[str, Any],
                         tree_walk_result: Optional[Dict], org_domain: str) -> List[Tuple[str, str, str]]:
    """DMARC tags that rule BIMI out, as (record owner, tag, value).

    BIMI draft section 7.1 steps 7 to 9 read the record of the author domain
    and the record of its organizational domain: p=none or sp=none on either
    one stops BIMI, and so does a pct below 100. The BIMI check is already
    told the policy that applies to this name and this name's own pct, and
    reports those itself, so they are left out here.
    """
    name = (domain or "").lower().rstrip(".")
    org = (org_domain or "").lower().rstrip(".")
    # (owner, record, the tag whose value is the policy already reported)
    records: List[Tuple[str, str, Optional[str]]] = []
    own = raw_dmarc.get("record")
    if own:
        records.append((name, own, "p"))
    elif raw_dmarc.get("inherited_record") and raw_dmarc.get("inherited_from"):
        records.append((str(raw_dmarc["inherited_from"]).lower().rstrip("."),
                        raw_dmarc["inherited_record"], raw_dmarc.get("applied_tag") or "p"))
    if org and org not in [r[0] for r in records]:
        org_record = None
        for step in (tree_walk_result or {}).get("steps") or []:
            if (step.get("domain") or "").lower().rstrip(".") == org and step.get("record"):
                org_record = step["record"]
                break
        else:
            found = [r for r in _lookup_txt(f"_dmarc.{org}") if is_dmarc_version_tag(r)]
            if len(found) == 1:
                org_record = found[0]
        if org_record:
            records.append((org, org_record, None))

    blockers: List[Tuple[str, str, str]] = []
    for owner, record, reported in records:
        tags = {}
        for part in str(record).split(";"):
            key, sep, value = part.partition("=")
            if sep:
                tags.setdefault(key.strip().lower(), value.strip().lower())
        p, sp = tags.get("p"), tags.get("sp")
        if p == "none" and reported != "p":
            blockers.append((owner, "p", "none"))
        if sp == "none" and reported != "sp":
            blockers.append((owner, "sp", "none"))
        if p in ("quarantine", "reject") and not (owner == name and own):
            try:
                pct = int(tags["pct"])
            except (KeyError, ValueError):
                pct = 100
            if pct < 100:
                blockers.append((owner, "pct", str(pct)))
    return blockers


# ============================================================
# Individual Raw Checks (DMARC and SPF written fresh here)
# ============================================================

_RUA_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


_DMARC_POLICIES = ("none", "quarantine", "reject")


def _recover_inherited_policy(raw_dmarc: Dict[str, Any]) -> None:
    """RFC 7489 section 6.6.3 step 6: a record whose p= or sp= is not valid
    is read as p=none when its rua= holds a valid reporting URI. The apex
    applied this recovery to its own p= while an inherited sp=bogus reached
    the card as the policy "bogus" and graded red. np= (RFC 9989) gets the
    same reading. Without a valid rua the value is left alone and the card
    still fails it."""
    policy = raw_dmarc.get("inherited_policy")
    if policy in _DMARC_POLICIES:
        return
    rua = ""
    for part in (raw_dmarc.get("inherited_record") or "").split(";"):
        key, _, value = part.partition("=")
        if key.strip().lower() == "rua":
            rua = value.strip()
            break
    if _is_rua_syntactically_valid(rua):
        raw_dmarc["inherited_policy_invalid"] = policy
        raw_dmarc["inherited_policy"] = "none"


def _is_rua_syntactically_valid(rua_value: str) -> bool:
    """Return True if rua_value contains at least one syntactically
    valid reporting URI, per RFC 9989 §4.10.1.

    A URI counts as syntactically valid if it starts with mailto:
    (case-insensitive) and the email part matches local@domain.tld.
    Per RFC 6068, an optional !size modifier after the email address
    is stripped before validation.
    """
    if not rua_value:
        return False
    for raw in rua_value.split(","):
        candidate = raw.strip()
        if len(candidate) < 7 or not candidate[:7].lower() == "mailto:":
            continue
        email_part = candidate[7:].split("!", 1)[0]
        if _RUA_EMAIL_RE.match(email_part):
            return True
    return False


def _emit_size_modifier_info(result: Dict[str, Any], tag_name: str, addr: str) -> None:
    """Append a spec-required info issue for a rua/ruf URI carrying an
    obsolete !size modifier (RFC 9989 §C.4 / §4.8).

    Caller has already verified addr starts with 'mailto:' and contains
    '!' in the payload after 'mailto:'. Modifier is everything after the
    first '!' in the payload; format isn't validated (it's obsolete —
    deeper validation is wasted work).
    """
    modifier = addr[7:].split("!", 1)[1]
    result["issues"].append({
        "severity": "info",
        "issue": "RFC 9989 removed the rua/ruf size modifier (!N)",
        "plain_english": (
            f"Your DMARC record uses the legacy size modifier "
            f"(e.g., {addr} has !{modifier}). RFC 9989 section C.4 removed "
            "this syntax. Receivers implementing RFC 9989 will ignore "
            "the size limit; receivers following RFC 7489 still honor it. "
            "Remove the modifier so the record reads the same under both specs."
        ),
        "fix": (
            f"Edit the {tag_name}= URI to remove the !N suffix "
            "(everything after the @domain.tld!). Example: change "
            f"{tag_name}=mailto:reports@example.com!10m to "
            f"{tag_name}=mailto:reports@example.com."
        ),
        "source": "spec_required",
        "spec_reference": "RFC 9989 section C.4 / section 4.8",
    })


_DMARC_VALID_POLICIES = {"none", "quarantine", "reject"}
_DMARC_ALIGNMENT_MODES = {"r", "s"}
_DMARC_FO_VALUES = {"0", "1", "d", "s"}
_DMARC_REPORT_FORMATS = {"afrf"}
# Tags defined in RFC 9989 section 4.7. np, psd and t are new there.
_DMARC_KNOWN_TAGS = {"v", "p", "sp", "np", "rua", "ruf", "adkim", "aspf", "fo", "psd", "t"}
# Tags from RFC 7489 that RFC 9989 removes (pct, rf, ri): recognized, and flagged.
_DMARC_REMOVED_TAGS = set(RFC9989_RETIRED_TAGS)

# Values people write for p= that are not policies (dmarc.org dataset).
_DMARC_POLICY_MISTAKES = {
    "monitor": "p=monitor was used in early DMARC drafts but was replaced by p=none before publication.",
    "quarintine": "Misspelling of 'quarantine'.",
    "quarantaine": "Misspelling of 'quarantine'.",
    "quaranteen": "Misspelling of 'quarantine'.",
    "qurantine": "Misspelling of 'quarantine'.",
    "blocked": "'blocked' is not a valid DMARC policy.",
    "block": "'block' is not a valid DMARC policy.",
    "deny": "'deny' is not a valid DMARC policy.",
    "discard": "'discard' is not a valid DMARC policy.",
    "accept": "'accept' is not a valid DMARC policy.",
}


def _new_dmarc_result(domain: str) -> Dict[str, Any]:
    return {
        "check": "DMARC",
        "domain": domain,
        "record": None,
        "policy": None,
        "pct": None,
        "rua": None,
        "ruf": None,
        "sp": None,
        "np": None,
        "adkim": None,
        "aspf": None,
        "fo": None,
        "t": None,
        "psd": None,
        "status": "ok",
        "issues": [],
        "syntax_errors": [],
        "recommendations": [],
        "policy_recovery_applied": False,
        "malformed_record": None,
    }


def _dmarc_issue(result: Dict[str, Any], severity: str, issue: str, plain_english: str,
                 fix: str, business_risk_key: Optional[str] = None) -> None:
    """Record a finding about the DMARC record or its policy."""
    entry = {
        "severity": severity,
        "issue": issue,
        "plain_english": plain_english,
        "fix": fix,
    }
    if business_risk_key:
        risk = BUSINESS_RISK.get(business_risk_key)
        if risk:
            entry["business_risk"] = risk
    result["issues"].append(entry)


def _dmarc_syntax(result: Dict[str, Any], issue: str, plain_english: str, fix: str,
                  fatal: bool = False) -> None:
    """Record a syntax problem in the record.

    RFC 9989 section 4.8: receivers ignore unknown tags and discard
    syntax errors in the rest of the record in favour of defaults, so
    the record stays valid and p= still applies. Those are warnings.
    fatal=True is for what actually invalidates the record: the version
    tag not first, separators no parser can read, a duplicated tag, or
    no usable p= with no valid rua=.
    """
    result["syntax_errors"].append({
        "severity": "error" if fatal else "warning",
        "issue": issue,
        "plain_english": plain_english,
        "fix": fix,
    })


def _dmarc_fatal_syntax(result: Dict[str, Any], issue: str, plain_english: str, fix: str) -> None:
    _dmarc_syntax(result, issue, plain_english, fix, fatal=True)


def _note_dmarc_cname(result: Dict[str, Any], dmarc_fqdn: str) -> None:
    """Say so when the record is delegated by CNAME, as managed services do."""
    try:
        resolver = _get_resolver()
        cname_answers = resolver.resolve(dmarc_fqdn, "CNAME")
        cname_target = str(cname_answers[0].target).rstrip(".")
        result["cname_target"] = cname_target
        _dmarc_issue(
            result,
            "info",
            f"DMARC record is aliased via CNAME to {cname_target}",
            f"The DMARC record at {dmarc_fqdn} is a CNAME pointing to "
            f"{cname_target}. This is a supported configuration commonly used "
            "with managed DMARC services. The actual record is fetched from the "
            "CNAME target.",
            "No action needed. CNAME-based DMARC delegation is valid.",
        )
    except dns.exception.DNSException:
        pass  # No CNAME -- normal case


def _note_miscased_dmarc_records(result: Dict[str, Any], dmarc_recs: List[str],
                                 dmarc_fqdn: str) -> None:
    """Flag records that start with lowercase v=dmarc1.

    RFC 9989 section 5.4 writes the version value as %s"DMARC1", which makes
    it case sensitive. Detected before the strict filter so the syntax error
    is captured even though the record is excluded from the count.

    version_tag_deviations returns None for a TXT record that is not a DMARC
    record at all, and an empty list for one that conforms. Only a near miss
    comes back with reasons, and case is the only one DMARC can have, since
    its ABNF already permits *WSP around the equals sign.
    """
    _has_valid_record = any(is_dmarc_version_tag(r) for r in dmarc_recs)
    for _r in dmarc_recs:
        if version_tag_deviations(
            _r, "DMARC1", allow_whitespace=True, case_sensitive=True
        ):
            if _has_valid_record:
                # RFC 9989 section 4.10 step 2 discards a record whose
                # version tag is wrong, and the valid record beside it is
                # the one receivers apply. Failing the card said receivers
                # ignore a policy they enforce (#353).
                _dmarc_issue(
                    result,
                    "info",
                    f"A second TXT record at {dmarc_fqdn} starts with lowercase v=dmarc1",
                    "Receivers discard it, because the version tag is case "
                    "sensitive, and apply the valid DMARC record published beside "
                    "it. It does nothing, and it is confusing to leave in place.",
                    f"Delete the TXT record at {dmarc_fqdn} that starts with v=dmarc1.",
                )
                continue
            _dmarc_fatal_syntax(
                result,
                "Lowercase v=dmarc1 detected",
                "Lowercase v=dmarc1 detected. RFC 7489 requires uppercase. "
                "This record is invalid and will not be honored.",
                "Change to v=DMARC1 (uppercase).",
            )


def _note_unrelated_txt_at_dmarc(result: Dict[str, Any], dmarc_recs: List[str],
                                 dmarc_fqdn: str) -> None:
    """Mention TXT records at the _dmarc name that are not DMARC records."""
    # Note any non-DMARC TXT records at the _dmarc subdomain.
    # version_tag_deviations returns None only for a record that is not a
    # DMARC record under any reading, which is exactly the set meant here. A
    # near miss such as v=dmarc1 is excluded because the pre-check above
    # already reports it via a dedicated syntax error, and calling it an
    # unrelated TXT record would hand the operator a different fix.
    non_dmarc_txt = [
        r for r in dmarc_recs
        if version_tag_deviations(
            r, "DMARC1", allow_whitespace=True, case_sensitive=True
        ) is None
    ]
    if non_dmarc_txt:
        _n_other = len(non_dmarc_txt)
        result["non_dmarc_txt_count"] = _n_other
        _dmarc_issue(
            result,
            "info",
            f"{_n_other} non-DMARC TXT record{'s' if _n_other != 1 else ''} at {dmarc_fqdn}",
            (f"Found {_n_other} TXT records at {dmarc_fqdn} that "
             "do not start with 'v=DMARC1'. These are not DMARC records and "
             "are ignored by DMARC processors. They may be misconfigured SPF "
             "or other records accidentally placed at the wrong subdomain.")
            if _n_other != 1 else
            (f"Found 1 TXT record at {dmarc_fqdn} that "
             "does not start with 'v=DMARC1'. It is not a DMARC record and "
             "is ignored by DMARC processors. It may be a misconfigured SPF "
             "or other record accidentally placed at the wrong subdomain."),
            f"Review the non-DMARC TXT records at {dmarc_fqdn} and remove "
            "any that were placed there by mistake.",
        )


def _report_no_dmarc_record(result: Dict[str, Any], dmarc_recs: List[str], domain: str,
                            dmarc_fqdn: str) -> Dict[str, Any]:
    """Nothing at the name is a DMARC record: either nothing is published, or
    what is there is a near miss that receivers discard.
    """
    result["status"] = "error"
    # A near miss is not the same as nothing published. Whoever wrote
    # v=dmarc1 at _dmarc meant to turn DMARC on, and "no record found"
    # sends them looking for a record that is already there. Mirrors the
    # malformed_record handling in check_mta_sts/check_tls_rpt. Recomputed
    # here rather than reusing the pre-check loop above: that loop runs
    # over every record regardless of whether a valid one also exists, so
    # capturing malformed_record there would misfire this early-return
    # path even when dmarc_records is non-empty elsewhere.
    near_misses = [
        (r, version_tag_deviations(
            r, "DMARC1", allow_whitespace=True, case_sensitive=True
        ))
        for r in dmarc_recs
    ]
    near_misses = [(r, d) for r, d in near_misses if d]
    if near_misses:
        record, reasons = near_misses[0]
        result["malformed_record"] = record
        _dmarc_issue(
            result,
            "error",
            "DMARC TXT record is malformed and will be ignored",
            f"The TXT record at '_dmarc.{domain}' is '{record}', but "
            + ", and ".join(reasons or []) + ". RFC 9989 section 4.7 defines the "
            "version tag value as case sensitive, so receivers discard "
            "this record and treat the domain as having no DMARC "
            "protection, exactly as if nothing were published.",
            "Republish the record starting with exactly 'v=DMARC1;'.",
            business_risk_key="DMARC_NO_RECORD",
        )
        result["ttl"] = _lookup_ttl(dmarc_fqdn, "TXT")
        return result
    _dmarc_issue(
        result,
        "error",
        "No DMARC record found",
        f"No DMARC record exists at '_dmarc.{domain}'. "
        "Google, Yahoo, and Microsoft (Outlook.com) require a DMARC record from senders of 5,000 or more messages "
        "a day to their users, and say non-compliant mail may be rate limited, blocked, "
        "or sent to spam. "
        "You also have no aggregate reporting visibility into who is sending as your domain.",
        f"Publish a DMARC record at _dmarc.{domain} starting with p=none and an rua address for aggregate reporting.",
        business_risk_key="DMARC_NO_RECORD",
    )
    return result


def _report_multiple_dmarc_records(result: Dict[str, Any],
                                   dmarc_records: List[str]) -> Dict[str, Any]:
    """Two or more DMARC records: none of them is the policy (RFC 7489)."""
    result["status"] = "error"
    _dmarc_issue(
        result,
        "error",
        f"Multiple DMARC records found ({len(dmarc_records)})",
        "RFC 7489 requires exactly one DMARC record per domain. "
        "When multiple records exist, DMARC processing aborts entirely. "
        "None of them are valid. This is the same as having no DMARC at all.",
        "Remove duplicate DMARC records so only one remains.",
        business_risk_key="DMARC_MULTIPLE_RECORDS",
    )
    result["record"] = dmarc_records[0]
    # Every record, so the card and the plan can name them all. The tags
    # of none of them are parsed: no record here is the policy, and
    # reading the first as one put "p=none, monitoring" in the summary of
    # a domain that has no DMARC policy at all.
    result["multiple_records"] = list(dmarc_records)
    result["strict_validation"] = _validate_dmarc_strict(
        dmarc_records[0], dmarc_records_count=len(dmarc_records)
    )
    result["legacy_validation"] = _validate_dmarc_legacy(
        dmarc_records[0], dmarc_records_count=len(dmarc_records)
    )
    return result


def _check_dmarc_record_format(result: Dict[str, Any], record: str) -> None:
    """Whole-record problems, checked before the tags are parsed because
    they can make parsing unreliable: length, characters, separators, quotes.
    """
    if len(record) > 1000:
        _dmarc_issue(
            result,
            "warning",
            f"DMARC record is very long ({len(record)} characters)",
            "This DMARC record exceeds 1000 characters. DNS responses over "
            "512 bytes may be truncated when using UDP transport, which could "
            "cause some resolvers to fail to retrieve the full record. Most "
            "modern resolvers retry over TCP, but some older or misconfigured "
            "resolvers may not.",
            "Consider shortening the record by consolidating report addresses "
            "or removing unnecessary tags.",
        )

    # Lowercase v=dmarc1 is handled by _note_miscased_dmarc_records.
    # Records reaching here have already passed the strict v=DMARC1 filter.
    stripped = record.strip()

    # Characters outside printable ASCII. RFC 9989 section 4.8 allows
    # only SP and HTAB as whitespace and ALPHA in tag names, so a
    # non-breaking space after a semicolon (pasted from a web page) makes the
    # next tag unreadable: a receiver sees no p= and applies no policy. Every
    # parser here used str.strip(), which removes Unicode whitespace too, and
    # graded the record Pass (#350).
    _odd = [(i, ch) for i, ch in enumerate(record)
            if not (" " <= ch <= "~" or ch == "\t")]
    if _odd:
        _pos, _ch = _odd[0]
        _before = record[:_pos].rstrip()[-12:]
        _name = ("a non-breaking space" if _ch == "\u00a0"
                 else "an invisible or non-ASCII space" if _ch.isspace()
                 else "a non-ASCII character")
        result["non_ascii_record"] = True
        _dmarc_fatal_syntax(
            result,
            f"The record contains {_name} (U+{ord(_ch):04X})",
            f"There is {_name} (U+{ord(_ch):04X}) after \"{_before}\""
            + (f", and {len(_odd) - 1} more like it" if len(_odd) > 1 else "")
            + ". DMARC allows only ordinary spaces and tabs around tags (RFC 9989 "
            "section 4.8), so receivers cannot read the tag that follows it. "
            "This usually comes from pasting the record out of a web page or a "
            "word processor.",
            "Retype the record with ordinary spaces: "
            + re.sub(r"\s+", " ", "".join(
                " " if (c.isspace() or not (" " <= c <= "~")) else c for c in record)).strip(),
        )

    # Separator errors (dmarc.org: colons, slashes, missing semicolons)
    # Check for colons used as separators (v=DMARC1: p=none: ...)
    if re.search(r"DMARC1\s*:", stripped, re.IGNORECASE):
        _dmarc_fatal_syntax(
            result,
            "Colons used as tag separators instead of semicolons",
            "DMARC tags must be separated by semicolons (;), not colons (:). "
            "This record will not be parsed correctly by any receiver.",
            "Replace all colons between tags with semicolons.",
        )

    # Check for forward-slash separators (v=DMARC1/; p=none/;)
    # A report URI may end in a slash (rua=mailto:a@b.test,https://r.b.test/;
    # RFC 9989 section 4.7 allows any URI), so URIs are taken out first.
    if "/;" in re.sub(r"[A-Za-z][A-Za-z0-9+.-]*:[^,;\s]*", "", record):
        _dmarc_fatal_syntax(
            result,
            "Forward-slash characters before semicolons",
            "The record contains '/;' sequences, likely confusing forward-slash "
            "with backslash escaping. Receivers will not parse this correctly.",
            "Remove all forward-slash characters from the record.",
        )

    # Note: backslash-escaped semicolons (\;) are normalized in _lookup_txt
    # since they are a resolver artifact, not a real record issue.

    # Check for no separators at all (v=DMARC1 p=none pct=100)
    if ";" not in record and " p=" in record.lower():
        _dmarc_fatal_syntax(
            result,
            "No semicolon separators between tags",
            "DMARC tags must be separated by semicolons. This record uses spaces "
            "only, which means receivers cannot parse the tags.",
            "Add semicolons between each tag: v=DMARC1; p=none; ...",
        )

    # Commas used as tag separators (dmarcchecker.app: bonkerscorner.com example)
    # Pattern: value, tag= (e.g., "adkim=r, aspf=r, pct=100")
    if re.search(r'=[^\s;,]+\s*,\s*[a-z]+=', record, re.IGNORECASE):
        _dmarc_fatal_syntax(
            result,
            "Commas used as tag separators instead of semicolons",
            "DMARC tags must be separated by semicolons (;). Commas (,) are only "
            "valid inside rua/ruf tags to list multiple report addresses. "
            "Using commas between tags causes everything after the first comma "
            "to be misinterpreted or ignored.",
            "Replace commas between tags with semicolons.",
        )

    # Stray quotes wrapping the record
    if stripped.startswith('"') or stripped.startswith('\\"') or \
       stripped.startswith("'") or stripped.endswith('"') or stripped.endswith("'"):
        _dmarc_syntax(
            result,
            "Record contains stray quotation marks",
            "The DMARC record has quote characters that are part of the DNS value. "
            "Quotes are used by some DNS interfaces for entry, but should not appear "
            "in the actual record data.",
            "Remove leading/trailing quotation marks from the DNS TXT value.",
        )


def _note_removed_dmarc_tag(result: Dict[str, Any], tag: str) -> None:
    """What RFC 9989 says about a tag it removed, tag by tag."""
    if tag == "pct":
        _dmarc_issue(
            result,
            "warning",
            "Removed tag: 'pct' (RFC 9989 section C.5.2)",
            "RFC 9989 section C.5.2 (Tags Removed) and section A.6 explicitly "
            "remove the pct tag. The RFC 9989 testing mechanism is "
            "the t tag (section 4.7): t=y signals receivers to apply the "
            "policy one level below the published p value. Current "
            "RFC 7489 receivers still honor pct, but RFC 9989-"
            "compliant receivers will ignore it.",
            "Remove the pct tag. If you were using pct<100 to test enforcement, set t=y instead.",
        )
    elif tag == "ri":
        _dmarc_issue(
            result,
            "info",
            "Removed tag: 'ri' (RFC 9989 section C.5.2)",
            "RFC 9989 section C.5.2 (Tags Removed) explicitly lists "
            "ri among the tags removed from the protocol, so it "
            "is also absent from the section 4.7 tag registry. Current "
            "RFC 7489 receivers may still honor ri, but RFC 9989-"
            "compliant receivers will ignore it; in practice "
            "receivers send aggregate reports on their own "
            "schedule regardless of ri.",
            "Remove the ri tag.",
        )
    elif tag == "rf":
        _dmarc_issue(
            result,
            "info",
            "Removed tag: 'rf' (RFC 9989 section C.5.2)",
            "RFC 9989 section C.5.2 (Tags Removed) explicitly lists "
            "rf among the tags removed from the protocol, so it "
            "is also absent from the section 4.7 tag registry. The only "
            "value ever defined was 'afrf', so the tag never "
            "carried useful information; RFC 9989-compliant "
            "receivers will ignore it.",
            "Remove the rf tag.",
        )


def _parse_dmarc_tags(result: Dict[str, Any], record: str) -> Dict[str, str]:
    """Split the record into tags, noting duplicates, unknown and removed
    tags, and a version tag that is not first. Returns tag name to value.
    """
    tags = {}
    tag_positions = []  # Track order for the v= position check
    seen_tags = {}      # Track duplicates

    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, _, value = part.partition("=")
            key_clean = key.strip().lower()
            value_clean = value.strip()

            # Track tag order
            tag_positions.append(key_clean)

            # Check for duplicate tags
            if key_clean in seen_tags:
                _dmarc_fatal_syntax(
                    result,
                    f"Duplicate tag: '{key_clean}' appears multiple times",
                    f"The tag '{key_clean}' is defined more than once. "
                    "RFC 7489 does not define behavior for duplicate tags, so "
                    "different receivers may use different values, leading to unpredictable results.",
                    f"Remove the duplicate '{key_clean}' tag. Keep only one.",
                )
            seen_tags[key_clean] = value_clean

            # Check for unknown/misspelled tags
            if key_clean not in _DMARC_KNOWN_TAGS and key_clean not in _DMARC_REMOVED_TAGS:
                _dmarc_syntax(
                    result,
                    f"Unknown tag: '{key_clean}'",
                    f"The tag '{key_clean}' is not defined in the DMARC specification. "
                    "It will be ignored by receivers. This may be a typo "
                    "(e.g., 'plicy' instead of 'p', 'rau' instead of 'rua').",
                    f"Check spelling. Valid DMARC tags are: {', '.join(sorted(_DMARC_KNOWN_TAGS))}.",
                )
            elif key_clean in _DMARC_REMOVED_TAGS:
                _note_removed_dmarc_tag(result, key_clean)

            # First occurrence wins on a duplicate tag, matching
            # _validate_dmarc_strict / _validate_dmarc_legacy's tag_dict
            # so the same report doesn't disagree with itself about
            # which value applies.
            if key_clean not in tags:
                tags[key_clean] = value_clean
        else:
            # Fragment without '=' — could be bare mailto: or junk
            if "mailto:" in part.lower():
                _dmarc_syntax(
                    result,
                    "Bare mailto: address without tag prefix",
                    "A 'mailto:' address appears without a rua= or ruf= tag prefix. "
                    "Receivers will ignore it and no reports will be sent.",
                    "Change to: rua=mailto:address@example.com",
                )

    # v= must be first tag (RFC 7489 §6.3, dmarc.org)
    if tag_positions and tag_positions[0] != "v":
        _dmarc_fatal_syntax(
            result,
            "Version tag (v=DMARC1) is not the first tag",
            "RFC 7489 requires v=DMARC1 to be the very first tag in the record. "
            "If it appears anywhere else, receivers may ignore the entire record.",
            "Move v=DMARC1 to the beginning of the record.",
        )
    return tags


def _check_dmarc_policy_tags(result: Dict[str, Any], tags: Dict[str, str], domain: str) -> str:
    """Validate p=, sp= and np=, and apply the receiver-side recovery of
    RFC 9989 section 4.10.1. Returns the policy receivers apply.
    """
    # Policy (p=) — required tag. Syntax errors are emitted here;
    #     receiver-side recovery (RFC 9989 §4.10.1) is decided after
    #     sp= and np= have also been validated.
    raw_policy = tags.get("p", "")
    policy = raw_policy.lower()
    result["policy"] = policy

    p_missing = not raw_policy
    p_invalid_value = bool(raw_policy) and policy not in _DMARC_VALID_POLICIES

    if p_invalid_value:
        hint = _DMARC_POLICY_MISTAKES.get(policy, "")
        extra = f" {hint}" if hint else ""
        _dmarc_syntax(
            result,
            f"Invalid policy value: p={raw_policy}",
            f"'{raw_policy}' is not a valid DMARC policy.{extra} "
            "Only three values are allowed: none, quarantine, or reject.",
            "Change to p=none, p=quarantine, or p=reject.",
        )

    # Subdomain policy (sp=)
    raw_sp = tags.get("sp", "")
    sp = raw_sp.lower() if raw_sp else None
    result["sp"] = sp
    sp_invalid_value = bool(raw_sp) and sp not in _DMARC_VALID_POLICIES
    if sp_invalid_value:
        _dmarc_syntax(
            result,
            f"Invalid subdomain policy: sp={raw_sp}",
            f"'{raw_sp}' is not a valid subdomain policy. Same rules as p= apply.",
            "Change to sp=none, sp=quarantine, or sp=reject.",
        )

    # Non-existent subdomain policy (np=) — RFC 9989 §4.7
    raw_np = tags.get("np", "")
    np_val = raw_np.lower() if raw_np else None
    result["np"] = np_val
    np_invalid_value = bool(raw_np) and np_val not in _DMARC_VALID_POLICIES
    if np_invalid_value:
        _dmarc_syntax(
            result,
            f"Invalid non-existent subdomain policy: np={raw_np}",
            f"'{raw_np}' is not a valid np policy. Same rules as p= apply. "
            "The np tag controls policy for subdomains that don't exist in DNS.",
            "Change to np=none, np=quarantine, or np=reject.",
        )

    # Recovery. RFC 9989 §4.10.1 receiver behavior.
    #
    # Verbatim from §4.10.1:
    #   "If a retrieved DMARC Policy Record does not contain a valid 'p'
    #    tag, or contains an 'sp' or 'np' tag that is not valid, then:
    #    *  If a 'rua' tag is present and contains at least one
    #       syntactically valid reporting URI, the Mail Receiver MUST
    #       act as if a record containing 'p=none' was retrieved and
    #       continue processing;
    #    *  Otherwise, the Mail Receiver applies no DMARC processing to
    #       this message."
    #
    # The trigger covers all four cases: missing p, invalid p, invalid
    # sp, invalid np. Recovery is RFC 9989-only; RFC 7489 has no such
    # fallback. We surface the interop split so users don't assume the
    # broken record is universally honored. Per-tag _dmarc_syntax above
    # is preserved — recovery is a separate, receiver-side concern.
    recovery_trigger: Optional[Tuple[str, Optional[str], str]] = None
    if p_missing:
        recovery_trigger = ("p", None, "missing")
    elif p_invalid_value:
        recovery_trigger = ("p", raw_policy, "invalid")
    elif sp_invalid_value:
        recovery_trigger = ("sp", raw_sp, "invalid")
    elif np_invalid_value:
        recovery_trigger = ("np", raw_np, "invalid")

    if recovery_trigger:
        rua_for_recovery = tags.get("rua", "")
        rua_valid_for_recovery = _is_rua_syntactically_valid(rua_for_recovery)
        rec_tag_name, rec_tag_value, rec_kind = recovery_trigger
        if rua_valid_for_recovery:
            policy = "none"
            result["policy"] = policy
            result["policy_recovery_applied"] = True
            if rec_kind == "missing":
                _dmarc_issue(
                    result,
                    "warning",
                    "Missing p= tag. Receiving mail servers treat the "
                    "record as p=none.",
                    "This record has no p= tag. Because it has a report "
                    "address, receiving mail servers treat it as p=none "
                    "(RFC 9989 section 4.10.1, RFC 7489 section 6.6.3).",
                    "Add p= so the record states its policy.",
                )
            else:
                _dmarc_issue(
                    result,
                    "warning",
                    f"Invalid {rec_tag_name}= value: {rec_tag_name}="
                    f"{rec_tag_value}. Receiving mail servers treat the "
                    f"record as p=none.",
                    "The value is not valid. Because the record has a report "
                    "address, receiving mail servers treat it as p=none "
                    "(RFC 9989 section 4.10.1, RFC 7489 section 6.6.3).",
                    f"Set {rec_tag_name}= to one of: none, quarantine, "
                    f"reject, so the record states its policy.",
                )
        else:
            if rec_kind == "missing":
                _dmarc_fatal_syntax(
                    result,
                    "Missing required policy tag (p=) and no valid rua= URI",
                    "Per RFC 9989 section 4.10.1, a record without a valid "
                    "p= tag is recoverable only when rua= contains at "
                    "least one syntactically valid mailto: URI. This "
                    "record has neither, so receivers apply no DMARC "
                    "processing to messages, which leaves the domain as "
                    "exposed as having no DMARC record at all.",
                    "Add a policy tag. Start with p=none for "
                    "monitoring, and add rua=mailto: with the address that "
                    "should receive aggregate reports.",
                )
            else:
                _dmarc_issue(
                    result,
                    "error",
                    f"Invalid {rec_tag_name}= value AND no valid rua= URI. "
                    f"Per RFC 9989 section 4.10.1, this record yields no "
                    f"DMARC processing.",
                    f"RFC 9989 section 4.10.1 specifies that receivers "
                    f"apply no DMARC processing when an invalid "
                    f"{rec_tag_name}= is published without a "
                    f"syntactically valid rua= URI. Effectively, this "
                    f"record produces the same outcome as having no "
                    f"DMARC record at all.",
                    f"Set {rec_tag_name}= to a valid value (none, "
                    f"quarantine, or reject) AND add a valid rua= URI "
                    f"such as rua=mailto:reports@{domain}.",
                    business_risk_key="DMARC_PARSE_FAILURE",
                )
    return policy


def _check_dmarc_flag_tags(result: Dict[str, Any], tags: Dict[str, str]) -> None:
    """Validate t= (test mode) and psd= (RFC 9989 section 4.7)."""
    # Test mode (t=) — RFC 9989 §4.7
    raw_t = tags.get("t", "")
    if raw_t and raw_t.lower() not in ("y", "n"):
        _dmarc_syntax(
            result,
            f"Invalid test mode value: t={raw_t}",
            "The t tag only accepts 'y' (testing) or 'n' (enforce). "
            f"'{raw_t}' is not valid.",
            "Use t=y to test (policy drops one level) or t=n / omit the tag to enforce.",
        )

    # PSD flag (psd=) — RFC 9989 §4.7
    raw_psd = tags.get("psd", "")
    if raw_psd and raw_psd.lower() not in ("y", "n", "u"):
        _dmarc_syntax(
            result,
            f"Invalid PSD flag value: psd={raw_psd}",
            "The psd tag only accepts 'y' (is a PSD), 'n' (not a PSD, is an "
            "Organizational Domain), or 'u' (unknown/default). "
            f"'{raw_psd}' is not valid.",
            "Use psd=y, psd=n, or psd=u (or omit the tag; 'u' is the default).",
        )
    result["psd"] = raw_psd.lower() if raw_psd else None


def _check_dmarc_report_addresses(result: Dict[str, Any], tags: Dict[str, str],
                                  domain: str) -> None:
    """Validate the rua= and ruf= report addresses."""
    # rua (aggregate reports)
    raw_rua = tags.get("rua", "")
    result["rua"] = raw_rua if raw_rua else None
    if raw_rua:
        # Check each address has mailto: prefix
        rua_addrs = [a.strip() for a in raw_rua.split(",")]
        for addr in rua_addrs:
            if addr and re.match(r"(?i)https?:", addr):
                # A URI, so not a syntax fault, but receivers send aggregate
                # reports by mail only. "Change to rua=mailto:https://..."
                # was the fix offered for it.
                _dmarc_issue(
                    result,
                    "info",
                    f"rua lists a web address: {addr}",
                    "Receivers send DMARC aggregate reports by email, to mailto: "
                    "addresses only. A web address in rua is skipped, so it "
                    "receives nothing.",
                    f"Remove {addr} from rua, or replace it with the mailbox "
                    "your reporting service gave you.",
                )
            elif addr and not addr.lower().startswith("mailto:"):
                _dmarc_issue(
                    result,
                    "warning",
                    f"rua address missing 'mailto:' prefix: {addr}",
                    "DMARC requires report addresses to be written as URIs with "
                    "a mailto: prefix. Without it, receivers won't send aggregate "
                    "reports to this address, so you lose visibility.",
                    f"Change to: rua=mailto:{addr}",
                )
            elif addr and "!" in addr[7:]:
                _emit_size_modifier_info(result, "rua", addr)
        # Every address has its mailto: and none is an address: "rua=mailto:"
        # counted as working reporting on the card and in the staged path (#361).
        result["rua_usable"] = _is_rua_syntactically_valid(raw_rua)
        if not result["rua_usable"] and all(
                re.match(r"(?i)(mailto|https?):", a) for a in rua_addrs if a):
            _dmarc_issue(
                result,
                "warning",
                f"rua names no address that can receive reports: rua={raw_rua}",
                "The rua tag is there, but nothing in it is a mailbox "
                "(mailto: followed by an address), so receivers have nowhere to "
                "send aggregate reports and you see nothing about who sends as "
                "this domain.",
                "Set rua to a real mailbox, for example rua=mailto:dmarc-reports@"
                + domain,
            )

    # ruf (forensic reports)
    raw_ruf = tags.get("ruf", "")
    result["ruf"] = raw_ruf if raw_ruf else None
    if raw_ruf:
        ruf_addrs = [a.strip() for a in raw_ruf.split(",")]
        for addr in ruf_addrs:
            if addr and not addr.lower().startswith("mailto:"):
                _dmarc_issue(
                    result,
                    "warning",
                    f"ruf address missing 'mailto:' prefix: {addr}",
                    "DMARC requires report addresses to be written as URIs with "
                    "a mailto: prefix. Note: most mailbox providers do not send "
                    "failure reports because of PII concerns, so this is low priority.",
                    f"Change to: ruf=mailto:{addr}",
                )
            elif addr and "!" in addr[7:]:
                _emit_size_modifier_info(result, "ruf", addr)


def _check_dmarc_option_tags(result: Dict[str, Any], tags: Dict[str, str]) -> None:
    """Validate adkim=, aspf=, pct=, fo=, rf= and ri=."""
    # adkim (DKIM alignment)
    raw_adkim = tags.get("adkim", "")
    result["adkim"] = raw_adkim.lower() if raw_adkim else None
    if raw_adkim and raw_adkim.lower() not in _DMARC_ALIGNMENT_MODES:
        _dmarc_syntax(
            result,
            f"Invalid adkim value: adkim={raw_adkim}",
            "DKIM alignment mode must be 'r' (relaxed) or 's' (strict). "
            f"'{raw_adkim}' is not valid.",
            "Change to adkim=r (relaxed, recommended) or adkim=s (strict).",
        )

    # aspf (SPF alignment)
    raw_aspf = tags.get("aspf", "")
    result["aspf"] = raw_aspf.lower() if raw_aspf else None
    if raw_aspf and raw_aspf.lower() not in _DMARC_ALIGNMENT_MODES:
        _dmarc_syntax(
            result,
            f"Invalid aspf value: aspf={raw_aspf}",
            "SPF alignment mode must be 'r' (relaxed) or 's' (strict). "
            f"'{raw_aspf}' is not valid.",
            "Change to aspf=r (relaxed, recommended) or aspf=s (strict).",
        )

    # pct (percentage) — removed in RFC 9989
    # Still validate if present since current receivers still honor it
    raw_pct = tags.get("pct", "")
    if raw_pct:
        try:
            pct_val = int(raw_pct)
            if pct_val < 0 or pct_val > 100:
                _dmarc_syntax(
                    result,
                    f"pct value out of range: pct={raw_pct}",
                    "The pct tag must be an integer between 0 and 100.",
                    "Change to a value between 0 and 100.",
                )
                result["pct"] = pct_val  # Store it anyway for reporting
            else:
                result["pct"] = pct_val
        except (ValueError, TypeError):
            _dmarc_syntax(
                result,
                f"pct is not a valid integer: pct={raw_pct}",
                f"The pct tag value '{raw_pct}' is not a number. "
                "Receivers will likely ignore this and default to 100.",
                "Change to a whole number between 0 and 100 (e.g., pct=100).",
            )
            result["pct"] = 100  # Default per RFC
    else:
        result["pct"] = 100  # Default per RFC 7489

    # fo (failure reporting options)
    raw_fo = tags.get("fo", "")
    result["fo"] = raw_fo if raw_fo else None
    if raw_fo:
        fo_values = [v.strip() for v in raw_fo.split(":")]
        for fv in fo_values:
            if fv and fv not in _DMARC_FO_VALUES:
                _dmarc_syntax(
                    result,
                    f"Invalid fo value: '{fv}' in fo={raw_fo}",
                    "The fo tag only accepts: 0 (all fail), 1 (any fail), "
                    "d (DKIM fail), s (SPF fail). Values are colon-separated.",
                    "Use fo=1 (recommended; reports on any authentication failure).",
                )
        # RFC 9989 section 4.8: dmarc-fo allows at most one of 0 and 1, and
        # each letter once. 0 and 1 are alternatives (section 4.7).
        _fo_known = [fv for fv in fo_values if fv in _DMARC_FO_VALUES]
        if ("0" in _fo_known and "1" in _fo_known) or len(_fo_known) != len(set(_fo_known)):
            _dmarc_syntax(
                result,
                f"Invalid fo combination: fo={raw_fo}",
                "fo=0 (report when every check fails) and fo=1 (report when any "
                "check fails) are alternatives, and each value may appear once "
                "(RFC 9989 section 4.8). Receivers ignore a malformed fo.",
                "Use fo=1 (recommended; reports on any authentication failure).",
            )

    # rf (report format)
    raw_rf = tags.get("rf", "")
    if raw_rf and raw_rf.lower() not in _DMARC_REPORT_FORMATS:
        _dmarc_syntax(
            result,
            f"Invalid report format: rf={raw_rf}",
            "The only valid report format is 'afrf' (Authentication Failure "
            "Reporting Format). This is also the default if rf is omitted.",
            "Remove the rf tag (afrf is the default) or set rf=afrf.",
        )

    # ri (reporting interval)
    raw_ri = tags.get("ri", "")
    if raw_ri:
        try:
            ri_val = int(raw_ri)
            if ri_val < 0:
                _dmarc_syntax(
                    result,
                    f"Negative reporting interval: ri={raw_ri}",
                    "The ri tag must be a positive integer (seconds).",
                    "Use ri=86400 (daily, the default) or remove the tag.",
                )
        except (ValueError, TypeError):
            _dmarc_syntax(
                result,
                f"ri is not a valid integer: ri={raw_ri}",
                f"The ri tag value '{raw_ri}' is not a number.",
                "Use ri=86400 (daily) or remove the tag to use the default.",
            )


def _note_dmarc_policy_gaps(result: Dict[str, Any], tags: Dict[str, str], policy: str) -> None:
    """Findings about what the record does, not how it is written: p=none,
    partial enforcement, test mode, no aggregate reports.
    """
    if policy == "none":
        _dmarc_issue(
            result,
            "warning",
            "DMARC policy is none (monitoring only)",
            "Policy p=none requests no action from receivers when authentication "
            "fails; each receiver decides independently what to do with the "
            "message. This is the correct first step because it lets you collect "
            "data via aggregate reports, but it provides no protection against "
            "spoofing.",
            "Review aggregate reports to identify all legitimate senders, then "
            "upgrade to p=quarantine, and ultimately p=reject.",
            business_risk_key="DMARC_P_NONE",
        )
    elif policy == "quarantine":
        pct = result["pct"]
        if pct is not None and pct < 100:
            _dmarc_issue(
                result,
                "warning",
                f"DMARC pct={pct}% (partial enforcement)",
                f"Only {pct}% of messages that fail authentication are quarantined. "
                f"For the remaining {100 - pct}%, receivers apply no DMARC action, "
                "as if the policy were p=none; each receiver's own filtering still "
                "applies independently.",
                "Increase pct to 100 once you've confirmed legitimate mail is passing.",
                business_risk_key="DMARC_PCT_LOW",
            )
    elif policy == "reject":
        pct = result["pct"]
        if pct is not None and pct < 100:
            _dmarc_issue(
                result,
                "warning",
                f"DMARC pct={pct}% on reject policy (partial enforcement)",
                f"Only {pct}% of messages that fail authentication are rejected. "
                f"The remaining {100 - pct}% fall back to quarantine behavior.",
                "Increase pct to 100 for full reject enforcement.",
                business_risk_key="DMARC_PCT_LOW",
            )

    # RFC 9989 t=y test mode (drops policy one level for cautious deployment)
    raw_t_val = tags.get("t", "")
    result["t"] = raw_t_val.lower() if raw_t_val else None
    if raw_t_val and raw_t_val.lower() == "y" and policy in ("quarantine", "reject"):
        effective = "none" if policy == "quarantine" else "quarantine"
        _dmarc_issue(
            result,
            "warning",
            f"DMARC test mode active (t=y). Policy effectively {effective}",
            f"The t=y tag (RFC 9989 section 4.7) signals receivers to apply the policy "
            f"one level below {policy}. Receivers treat this as p={effective}. "
            f"This is useful for cautious deployment of a new enforcement policy.",
            f"Remove t=y (or set t=n) once you're confident in your authentication "
            f"to apply the full p={policy} policy.",
            business_risk_key="DMARC_TEST_MODE",
        )

    # Missing rua — a real visibility gap, but not a failure of the record.
    #
    # rua is OPTIONAL in both RFC 7489 section 6.3 and RFC 9989. A record with
    # p=quarantine or p=reject and no rua is compliant and is enforcing: the
    # spoofing protection it provides is exactly what the policy says. Grading
    # it "error" made transform_dmarc fail the card (an engine error forces
    # fail there), which then named the missing report address as the domain's
    # biggest risk at critical and scored spoofing protection 0 of 4 on a
    # domain quarantining every failing message.
    #
    # Warning at every policy. The severity no longer varies, because the
    # thing being reported is the same at each: you cannot see what your own
    # policy is doing. What changes is the consequence, which the text says.
    if not result["rua"]:
        severity = "warning"
        if policy in ("quarantine", "reject"):
            plain = (
                f"You are enforcing DMARC at p={policy} with no aggregate reporting. "
                "This means you're blocking or quarantining failed email but have no "
                "visibility into what's being affected. If a legitimate service fails "
                "authentication, you won't know until users report missing email."
            )
        else:
            plain = (
                "Without a rua tag, you receive no aggregate reports. You have no "
                "visibility into who is sending email as your domain or whether "
                "authentication is passing or failing."
            )
        _dmarc_issue(
            result,
            severity,
            "No aggregate reporting (rua) configured",
            plain,
            "Add rua=mailto: with the address that should receive the reports, "
            "or use a DMARC reporting service like dmarcian, EasyDMARC, or Valimail "
            "for readable dashboards.",
            business_risk_key="DMARC_NO_RUA",
        )


def _raw_check_dmarc(domain: str) -> Dict[str, Any]:
    """Check DMARC record with comprehensive syntax validation.

    Syntax checks based on:
      - dmarc.org "Common Problems With DMARC Records" (2016)
      - dmarcchecker.app top-1M domain study
      - RFC 7489 Section 6.3 (formal grammar)
      - dmarcian "Top 5 DMARC Deployment Mistakes"
    """
    result = _new_dmarc_result(domain)
    dmarc_fqdn = f"_dmarc.{domain}"
    _note_dmarc_cname(result, dmarc_fqdn)

    # raise_on_failure distinguishes "no record published" (NXDOMAIN or
    # NoAnswer, still an empty list) from "the query never completed"
    # (SERVFAIL, REFUSED, timeout). Collapsing the two told operators with a
    # perfectly good DMARC record that they had none, and offered them a fix
    # for a problem they did not have.
    try:
        dmarc_recs = _lookup_txt(dmarc_fqdn, raise_on_failure=True)
    except dns.exception.DNSException:
        log.info("DMARC lookup did not complete for %s", dmarc_fqdn)
        result["status"] = "unavailable"
        result["unavailable_reason"] = "dns_lookup_failed"
        result["lookup_target"] = dmarc_fqdn
        return result

    _note_miscased_dmarc_records(result, dmarc_recs, dmarc_fqdn)
    _note_unrelated_txt_at_dmarc(result, dmarc_recs, dmarc_fqdn)

    dmarc_records = [r for r in dmarc_recs if is_dmarc_version_tag(r)]
    if not dmarc_records:
        return _report_no_dmarc_record(result, dmarc_recs, domain, dmarc_fqdn)
    if len(dmarc_records) > 1:
        return _report_multiple_dmarc_records(result, dmarc_records)

    record = dmarc_records[0]
    result["record"] = record
    # TTL for freshness indicators
    result["ttl"] = _lookup_ttl(dmarc_fqdn, "TXT")

    # The order of these steps is the order findings appear on the card.
    _check_dmarc_record_format(result, record)
    tags = _parse_dmarc_tags(result, record)
    policy = _check_dmarc_policy_tags(result, tags, domain)
    _check_dmarc_flag_tags(result, tags)
    _check_dmarc_report_addresses(result, tags, domain)
    _check_dmarc_option_tags(result, tags)
    _note_dmarc_policy_gaps(result, tags, policy)

    # Syntax problems join the main issues list at their own severity: error
    # for the ones that invalidate the record, warning for the ones receivers
    # ignore (see _dmarc_syntax).
    result["issues"].extend(result["syntax_errors"])

    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"

    # RFC 9989 readiness assessment (informational only)
    result["dmarcbis_readiness"] = _assess_dmarcbis_readiness(result)
    result["strict_validation"] = _validate_dmarc_strict(record, dmarc_records_count=1)
    result["legacy_validation"] = _validate_dmarc_legacy(record, dmarc_records_count=1)
    return result


def _validate_dmarc_strict(record: str, dmarc_records_count: int = 1) -> Dict:
    """RFC 9989-strict layered validation.

    Returns structured results with pass/fail/warn per check, grouped by
    category: record_structure, uri_validation, external_auth, tag_values,
    dns_integrity.
    """
    import re

    SINGLETON_TAGS = {"v", "p", "sp", "np", "adkim", "aspf", "pct", "fo", "rf", "ri", "psd", "t"}
    KNOWN_TAGS = SINGLETON_TAGS | {"rua", "ruf"}
    VALID_POLICIES = {"none", "quarantine", "reject"}

    checks: list = []
    has_structural_errors = False

    def _add(category, code, status, message):
        nonlocal has_structural_errors
        checks.append({"category": category, "code": code, "status": status, "message": message})
        if status == "fail":
            has_structural_errors = True

    # ── Layer 1: Tokenization ──────────────────────────────
    tokens = re.split(r'\s*;\s*', record.strip().rstrip(";").strip())
    tokens = [t for t in tokens if t.strip()]

    parsed_tags: list = []  # list of (key, value, raw_token)
    tag_counts: dict = {}

    for token in tokens:
        m = re.match(r'^(?P<key>[a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*(?P<value>.+)$', token.strip())
        if m:
            key = m.group("key").lower()
            value = m.group("value")
            parsed_tags.append((key, value, token.strip()))
            tag_counts[key] = tag_counts.get(key, 0) + 1
        elif token.strip():
            _add("record_structure", "MALFORMED_TAG", "fail",
                 f"Cannot parse '{token.strip()}'. Expected format: tag=value.")

    # Build dict of first-seen values for semantic checks
    tag_dict: dict = {}
    for k, v, _ in parsed_tags:
        if k not in tag_dict:
            tag_dict[k] = v

    # ── Layer 2: Grammar enforcement ───────────────────────

    # Check 1: Single record
    if dmarc_records_count > 1:
        _add("record_structure", "MULTIPLE_RECORDS", "fail",
             f"{dmarc_records_count} DMARC records found. RFC 9989 requires exactly one. "
             "Receivers apply no DMARC policy, the same as if no record were published.")
    elif dmarc_records_count == 1:
        _add("record_structure", "SINGLE_RECORD", "pass", "Exactly one DMARC record found.")

    # Check 2: Version first
    if not parsed_tags:
        _add("record_structure", "V_MISSING", "fail",
             "No v=DMARC1 found. This is not a valid DMARC record.")
    elif parsed_tags[0][0] != "v" or parsed_tags[0][1] != "DMARC1":
        if any(k == "v" for k, _, _ in parsed_tags):
            _add("record_structure", "V_NOT_FIRST", "fail",
                 "v=DMARC1 must be the first tag in the record.")
        else:
            _add("record_structure", "V_MISSING", "fail",
                 "No v=DMARC1 found. This is not a valid DMARC record.")
    else:
        _add("record_structure", "V_FIRST", "pass", "v=DMARC1 is the first tag.")

    # Check 3: Policy required
    p_count = tag_counts.get("p", 0)
    if p_count == 0:
        # The rule the recovery block in _raw_check_dmarc applies: an absent
        # p with a valid rua is read as p=none, so it is not structural.
        if _is_rua_syntactically_valid(tag_dict.get("rua", "")):
            _add("record_structure", "P_MISSING", "warn",
                 "No policy tag. RFC 9989 section 4.7: with a valid rua, receivers treat "
                 "the record as p=none. RFC 7489 receivers ignore it. Add an explicit p=.")
        else:
            _add("record_structure", "P_MISSING", "fail",
                 "No policy tag and no valid rua, so receivers apply no DMARC processing. "
                 "Add p=none, p=quarantine, or p=reject.")
    elif p_count > 1:
        p_vals = [v for k, v, _ in parsed_tags if k == "p"]
        _add("record_structure", "DUPLICATE_TAG", "fail",
             f"p= appears twice with values '{p_vals[0]}' and '{p_vals[1]}'. "
             "Receivers may interpret this unpredictably.")
    else:
        _add("record_structure", "P_PRESENT", "pass", "Policy tag present.")

    # Check 4: No duplicate singletons
    dup_found = False
    for tag_name in SINGLETON_TAGS:
        count = tag_counts.get(tag_name, 0)
        if count > 1:
            dup_found = True
            _add("record_structure", "DUPLICATE_TAG", "fail",
                 f"'{tag_name}' appears {count} times. RFC 9989 requires each tag at most once.")
    if not dup_found and p_count <= 1:
        _add("record_structure", "NO_DUPLICATES", "pass", "No duplicate tags found.")

    # Check 5: No empty values
    empty_found = False
    for k, v, raw in parsed_tags:
        if not v.strip():
            empty_found = True
            _add("record_structure", "EMPTY_VALUE", "fail",
                 f"Empty value for '{k}'. Every tag must have a valid value.")
    if not empty_found:
        _add("record_structure", "NO_EMPTY_VALUES", "pass", "All tags have values.")

    # Check 7: Unknown tags
    for k, v, _ in parsed_tags:
        if k not in KNOWN_TAGS:
            _add("record_structure", "UNKNOWN_TAG", "warn",
                 f"'{k}={v}' is not defined in DMARC or RFC 9989 and will be ignored by receivers. "
                 "Verify this is not a typo.")

    # Check 8: Trailing content
    if record.rstrip().endswith(";"):
        pass  # trailing semicolons are harmless, don't even warn

    # ── Layer 3: Value validation (semantics) ──────────────

    # Check 9: Policy values. Graded the way the card grades them (Doc 44):
    # an invalid p, sp or np with a valid rua is RFC 9989 section 4.10.1
    # recovery to p=none, a warning. Without a valid rua the same section
    # has receivers apply no DMARC processing, which is a failure.
    _rua_ok = _is_rua_syntactically_valid(tag_dict.get("rua", ""))
    for tag_name in ("p", "sp", "np"):
        val = tag_dict.get(tag_name)
        if val is not None and val.lower() not in VALID_POLICIES:
            fatal = not _rua_ok
            _add("tag_values", f"{tag_name.upper()}_INVALID", "fail" if fatal else "warn",
                 f"Invalid policy '{val}' for {tag_name}=. Must be none, quarantine, or reject.")
        elif val is not None:
            _add("tag_values", f"{tag_name.upper()}_VALID", "pass",
                 f"{tag_name}={val} is a valid policy value.")

    # Check 10: Alignment values
    for tag_name in ("adkim", "aspf"):
        val = tag_dict.get(tag_name)
        if val is not None and val.lower() not in ("r", "s"):
            _add("tag_values", "ALIGNMENT_INVALID", "warn",
                 f"{tag_name}={val} is not valid. Must be r (relaxed) or s (strict).")
        elif val is not None:
            _add("tag_values", f"{tag_name.upper()}_VALID", "pass",
                 f"{tag_name}={val} is valid.")

    # Check 11: Percentage. RFC 9989 §C.5.2 removes pct, so this validator
    # cannot pass it: the panel said the record passed strict validation
    # while the plan beside it carried a row to take the tag out, and
    # spec_comparison counted no difference between the two specs. A value
    # that is also malformed keeps its fail or its leading-zeros warning
    # and does not get this one on top.
    pct_val = tag_dict.get("pct")
    if pct_val is not None:
        if not re.match(r'^-?\d+$', pct_val):
            _add("tag_values", "PCT_INVALID", "warn",
                 f"pct={pct_val} is not a valid integer.")
        else:
            pct_int = int(pct_val)
            if pct_int < 0 or pct_int > 100:
                _add("tag_values", "PCT_INVALID", "warn",
                     f"pct={pct_val} is out of range. Must be 0-100.")
            elif pct_val != str(pct_int):  # leading zeros
                _add("tag_values", "PCT_LEADING_ZEROS", "warn",
                     f"pct={pct_val} has leading zeros. Use pct={pct_int}.")
            else:
                _add("tag_values", "PCT_REMOVED", "warn",
                     "pct is removed in RFC 9989 (section C.5.2). Receivers on "
                     "RFC 9989 ignore it.")

    # rf and ri are removed by the same section and had no row here at all.
    # The legacy validator below is right to leave all three alone: RFC 7489
    # defines them, and that difference is what the spec comparison shows.
    for removed_tag in ("rf", "ri"):
        if tag_dict.get(removed_tag) is not None:
            _add("tag_values", f"{removed_tag.upper()}_REMOVED", "warn",
                 f"{removed_tag} is removed in RFC 9989 (section C.5.2). "
                 "Receivers on RFC 9989 ignore it.")

    # Check 12: URI validation (STRICT)
    for tag_name in ("rua", "ruf"):
        val = tag_dict.get(tag_name)
        if val is None:
            continue

        uris = val.split(",")
        all_valid = True
        for uri in uris:
            uri_stripped = uri.strip()

            # URI schemes are case-insensitive (RFC 3986 section 3.1).
            if re.match(r"(?i)https?:", uri_stripped):
                # A valid URI (RFC 9989 section 4.8 dmarc-uri = URI), just
                # not one reports are sent to. "Correct format:
                # mailto:https://..." was the advice printed for it.
                _add("uri_validation", "URI_NO_MAILTO", "warn",
                     f"{tag_name} lists the web address {uri_stripped}. Receivers send "
                     "reports to mailto: addresses only, so it receives nothing.")
                all_valid = False
            elif not uri_stripped.lower().startswith("mailto:"):
                _add("uri_validation", "URI_NO_MAILTO", "fail",
                     f"{tag_name}={uri_stripped} is not a valid URI. Must start with mailto:. "
                     f"Correct format: mailto:{uri_stripped}. Older tools silently accept it. "
                     "RFC 9989 requires valid URI format.")
                all_valid = False
            else:
                # Split mailto:<addr>!<size>. The email part is validated even
                # when a size modifier is present; the modifier is reported as
                # a separate, non-fatal warn (it's obsolete, not forbidden —
                # RFC 9989 §4.8 keeps obs-dmarc-uri in the ABNF for parsing
                # legacy records).
                payload_parts = uri_stripped[7:].split("!", 1)
                email_part = payload_parts[0]
                size_modifier = payload_parts[1] if len(payload_parts) == 2 else ""

                if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email_part):
                    _add("uri_validation", "URI_BAD_EMAIL", "fail",
                         f"{tag_name} contains invalid email address in URI: {uri_stripped}")
                    all_valid = False

                if size_modifier:
                    _add("uri_validation", "URI_SIZE_MODIFIER_REMOVED", "warn",
                         f"{tag_name}={uri_stripped} contains a size modifier (!{size_modifier}). "
                         "RFC 9989 section C.4 removes the ability to specify a maximum report size; "
                         "section 4.8 keeps the syntax only so older records still parse. Reporters following RFC 9989 will "
                         "ignore the size suffix. RFC 7489 receivers may still honor it. "
                         "Remove the modifier.")

        if all_valid:
            uri_count = len(uris)
            _add("uri_validation", f"{tag_name.upper()}_VALID", "pass",
                 f"{tag_name} has {uri_count} valid URI{'s' if uri_count != 1 else ''}.")

    # Check 14: fo values
    fo_val = tag_dict.get("fo")
    if fo_val is not None:
        valid_fo_parts = {"0", "1", "d", "s"}
        fo_parts = re.split(r'[:]', fo_val)
        invalid_fo = [p for p in fo_parts if p not in valid_fo_parts]
        # 0 and 1 are alternatives, and no value repeats (RFC 9989 section 4.8).
        clash_fo = ({"0", "1"} <= set(fo_parts)) or len(fo_parts) != len(set(fo_parts))
        if invalid_fo or clash_fo or not fo_val:
            _add("tag_values", "FO_INVALID", "warn",
                 f"fo={fo_val} contains invalid values. Must be 0, 1, d, s or colon-separated combinations.")
        else:
            _add("tag_values", "FO_VALID", "pass", f"fo={fo_val} is valid.")

    # Check 15: RFC 9989-specific tag values
    psd_val = tag_dict.get("psd")
    if psd_val is not None and psd_val.lower() not in ("y", "n", "u"):
        _add("tag_values", "PSD_INVALID", "warn",
             f"psd={psd_val} is not valid. Must be y, n, or u.")
    elif psd_val is not None:
        _add("tag_values", "PSD_VALID", "pass", f"psd={psd_val} is valid.")

    t_val = tag_dict.get("t")
    if t_val is not None and t_val.lower() not in ("y", "n"):
        _add("tag_values", "T_INVALID", "warn",
             f"t={t_val} is not valid. Must be y or n.")
    elif t_val is not None:
        _add("tag_values", "T_VALID", "pass", f"t={t_val} is valid.")

    # Check 16: DNS integrity
    # Multi-string TXT records (joined by caller), check for truncation
    if record.rstrip(";").rstrip().endswith("=") and not record.rstrip(";").rstrip().endswith("v="):
        _add("dns_integrity", "POSSIBLE_TRUNCATION", "warn",
             "Record may be truncated. It ends with '=' which could indicate an incomplete tag value.")
    else:
        _add("dns_integrity", "RECORD_INTACT", "pass", "Record structure appears complete.")

    # Summary
    pass_count = sum(1 for c in checks if c["status"] == "pass")
    fail_count = sum(1 for c in checks if c["status"] == "fail")
    warn_count = sum(1 for c in checks if c["status"] == "warn")

    if fail_count > 0:
        summary = "This record has errors that RFC 9989-compliant receivers will reject."
    elif warn_count > 0:
        summary = "This record passes strict validation with warnings."
    else:
        summary = "This record passes RFC 9989 strict validation."

    return {
        "checks": checks,
        "pass_count": pass_count,
        "fail_count": fail_count,
        "warn_count": warn_count,
        "total_count": len(checks),
        "summary": summary,
        "has_structural_errors": has_structural_errors,
    }


def _validate_dmarc_legacy(record: str, dmarc_records_count: int = 1) -> Dict:
    """RFC 7489 (legacy) lenient validation for spec comparison.

    Key differences from strict:
    - Bare email in rua/ruf accepted (no mailto: required)
    - Duplicate tags: warn not fail
    - Whitespace in URI lists: tolerated
    - Tag ordering: lenient (v= doesn't strictly need to be first)
    - np=, psd=, t= treated as unknown (no warnings about missing)
    - pct, rf, ri validated normally (no deprecation)
    """
    import re

    SINGLETON_TAGS = {"v", "p", "sp", "adkim", "aspf", "pct", "fo", "rf", "ri"}
    KNOWN_TAGS = SINGLETON_TAGS | {"rua", "ruf"}
    VALID_POLICIES = {"none", "quarantine", "reject"}

    checks: list = []
    has_structural_errors = False

    def _add(category, code, status, message):
        nonlocal has_structural_errors
        checks.append({"category": category, "code": code, "status": status, "message": message})
        if status == "fail":
            has_structural_errors = True

    # Tokenize
    tokens = re.split(r'\s*;\s*', record.strip().rstrip(";").strip())
    tokens = [t for t in tokens if t.strip()]

    parsed_tags: list = []
    tag_counts: dict = {}

    for token in tokens:
        m = re.match(r'^(?P<key>[a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*(?P<value>.+)$', token.strip())
        if m:
            key = m.group("key").lower()
            value = m.group("value")
            parsed_tags.append((key, value, token.strip()))
            tag_counts[key] = tag_counts.get(key, 0) + 1
        elif token.strip():
            _add("record_structure", "MALFORMED_TAG", "fail",
                 f"Cannot parse '{token.strip()}'. Expected format: tag=value.")

    tag_dict: dict = {}
    for k, v, _ in parsed_tags:
        if k not in tag_dict:
            tag_dict[k] = v

    # Single record
    if dmarc_records_count > 1:
        _add("record_structure", "MULTIPLE_RECORDS", "fail",
             f"{dmarc_records_count} DMARC records found. RFC 7489 requires exactly one.")
    else:
        _add("record_structure", "SINGLE_RECORD", "pass", "Exactly one DMARC record found.")

    # Version present (lenient on position)
    if any(k == "v" and v == "DMARC1" for k, v, _ in parsed_tags):
        _add("record_structure", "V_PRESENT", "pass", "v=DMARC1 found.")
    else:
        _add("record_structure", "V_MISSING", "fail", "No v=DMARC1 found.")

    # Policy required
    p_count = tag_counts.get("p", 0)
    if p_count == 0:
        _add("record_structure", "P_MISSING", "fail", "No policy tag found.")
    elif p_count > 1:
        _add("record_structure", "DUPLICATE_TAG", "warn",
             "p= appears more than once. First value used.")
    else:
        _add("record_structure", "P_PRESENT", "pass", "Policy tag present.")

    # Duplicate singletons (warn, not fail)
    for tag_name in SINGLETON_TAGS:
        count = tag_counts.get(tag_name, 0)
        if count > 1:
            _add("record_structure", "DUPLICATE_TAG", "warn",
                 f"'{tag_name}' appears {count} times. First value used.")

    # Empty values
    for k, v, raw in parsed_tags:
        if not v.strip():
            _add("record_structure", "EMPTY_VALUE", "fail",
                 f"Empty value for '{k}'.")

    # Unknown tags (np, psd, t are unknown in legacy)
    for k, v, _ in parsed_tags:
        if k not in KNOWN_TAGS:
            _add("record_structure", "UNKNOWN_TAG", "warn",
                 f"'{k}={v}' is not defined in RFC 7489. Ignored by receivers.")

    # Policy values
    for tag_name in ("p", "sp"):
        val = tag_dict.get(tag_name)
        if val is not None and val.lower() not in VALID_POLICIES:
            _add("tag_values", f"{tag_name.upper()}_INVALID", "fail",
                 f"Invalid policy '{val}' for {tag_name}=.")
        elif val is not None:
            _add("tag_values", f"{tag_name.upper()}_VALID", "pass",
                 f"{tag_name}={val} is valid.")

    # Alignment
    for tag_name in ("adkim", "aspf"):
        val = tag_dict.get(tag_name)
        if val is not None and val.lower() not in ("r", "s"):
            _add("tag_values", "ALIGNMENT_INVALID", "fail",
                 f"{tag_name}={val} is not valid.")
        elif val is not None:
            _add("tag_values", f"{tag_name.upper()}_VALID", "pass", f"{tag_name}={val} is valid.")

    # pct (validated normally, no deprecation)
    pct_val = tag_dict.get("pct")
    if pct_val is not None:
        if not re.match(r'^\d+$', pct_val):
            _add("tag_values", "PCT_INVALID", "fail", f"pct={pct_val} is not a valid integer.")
        else:
            pct_int = int(pct_val)
            if pct_int < 0 or pct_int > 100:
                _add("tag_values", "PCT_INVALID", "fail", f"pct={pct_val} out of range (0-100).")
            else:
                _add("tag_values", "PCT_VALID", "pass", f"pct={pct_val} is valid.")

    # URI validation (LENIENT: bare email accepted, whitespace tolerated)
    for tag_name in ("rua", "ruf"):
        val = tag_dict.get(tag_name)
        if val is not None:
            _add("uri_validation", f"{tag_name.upper()}_PRESENT", "pass",
                 f"{tag_name} is configured.")

    # fo
    fo_val = tag_dict.get("fo")
    if fo_val is not None:
        valid_fo_parts = {"0", "1", "d", "s"}
        fo_parts = re.split(r'[:]', fo_val)
        invalid_fo = [p for p in fo_parts if p not in valid_fo_parts]
        if invalid_fo:
            _add("tag_values", "FO_INVALID", "fail", f"fo={fo_val} contains invalid values.")
        else:
            _add("tag_values", "FO_VALID", "pass", f"fo={fo_val} is valid.")

    # Summary
    pass_count = sum(1 for c in checks if c["status"] == "pass")
    fail_count = sum(1 for c in checks if c["status"] == "fail")
    warn_count = sum(1 for c in checks if c["status"] == "warn")

    if fail_count > 0:
        summary = "This record has errors under RFC 7489."
    elif warn_count > 0:
        summary = "This record passes RFC 7489 validation with warnings."
    else:
        summary = "This record passes RFC 7489 validation."

    return {
        "checks": checks,
        "pass_count": pass_count,
        "fail_count": fail_count,
        "warn_count": warn_count,
        "total_count": len(checks),
        "summary": summary,
        "has_structural_errors": has_structural_errors,
    }


def _assess_dmarcbis_readiness(dmarc_result: Dict) -> Dict:
    """Assess readiness for RFC 9989.

    Purely informational. Does NOT affect scoring or status.

    Each recommendation carries a "source" field so the user can
    distinguish spec-mandated changes from our own editorial guidance:

      - spec_required:    explicitly mandated by RFC 9989 (with
                          spec_reference pointing to the section).
      - spec_recommended: SHOULD-level guidance from the draft. Reserved;
                          we do not use it when the spec is silent.
      - editorial:        our own recommendation, derived from
                          best-practice rather than spec text.

    Rationale: RFC 9989 §C.5.2 (Tags Removed) explicitly lists
    pct, rf, and ri as removed from the protocol, so all three are
    spec_required removals. The spec is still silent on
    np-value-relative-to-p and on progression from p=none to
    enforcement, so those remain editorial. Calling editorial
    advice "spec-required" misrepresents the draft, and calling
    spec-mandated removals "editorial" understates them; both are
    flagged so the reader can weigh them.
    """
    deprecated_tags = []
    record = dmarc_result.get("record", "")
    policy = (dmarc_result.get("policy") or "").lower()
    # A recovered p/sp/np is honoured only by RFC 9989 receivers; RFC 7489
    # receivers ignore the record, so it is not valid under both specs. Tags
    # receivers ignore (RFC 9989 section 4.8) leave the record valid.
    record_valid = (dmarc_result.get("status") != "error"
                    and not dmarc_result.get("policy_recovery_applied"))

    tags_in_record = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags_in_record[k.strip().lower()] = v.strip()

    if "pct" in tags_in_record:
        pct_val = tags_in_record["pct"]
        t_present = "t" in tags_in_record
        if t_present:
            action = (
                "Remove pct. RFC 9989 removes the tag (section C.5.2 / section A.6) and "
                "you already have t= set, which is the RFC 9989 replacement "
                "for the testing role pct used to play."
            )
        else:
            action = (
                "Remove pct. RFC 9989 removes the tag (section C.5.2 / section A.6); "
                "if you were using pct<100 to test enforcement, set t=y "
                "instead, which is the RFC 9989-defined test mode."
            )
        deprecated_tags.append({
            "tag": "pct",
            "value": pct_val,
            "source": "spec_required",
            "spec_reference": "RFC 9989 section C.5.2 / section A.6",
            "recommendation": action,
        })

    if "rf" in tags_in_record:
        deprecated_tags.append({
            "tag": "rf",
            "value": tags_in_record["rf"],
            "source": "spec_required",
            "spec_reference": "RFC 9989 section C.5.2",
            "recommendation": (
                "Remove the rf tag. RFC 9989 section C.5.2 lists rf as "
                "removed from the protocol. Receivers implementing "
                "RFC 9989 will ignore this tag."
            ),
        })

    if "ri" in tags_in_record:
        deprecated_tags.append({
            "tag": "ri",
            "value": tags_in_record["ri"],
            "source": "spec_required",
            "spec_reference": "RFC 9989 section C.5.2",
            "recommendation": (
                "Remove the ri tag. RFC 9989 section C.5.2 lists ri as "
                "removed from the protocol. Receivers implementing "
                "RFC 9989 will ignore this tag."
            ),
        })

    # New RFC 9989 tags
    np_val = dmarc_result.get("np")
    t_val = dmarc_result.get("t")
    psd_val = dmarc_result.get("psd")

    np_info = {
        "present": bool(np_val),
        "value": np_val,
        "source": None,
        "spec_reference": None,
        "recommendation": None,
    }
    if not np_val:
        # RFC 9989 §4.7 defines np but does NOT prescribe a value
        # relative to p. The recommendations below are editorial: they
        # reflect the email-security convention of treating mail from
        # non-existent subdomains at least as strictly as mail from
        # the apex, since no such mail can be legitimate.
        np_info["source"] = "editorial"
        np_info["spec_reference"] = None
        # An absent np falls back to sp, then p (RFC 9989 section 4.7). When
        # that fallback already enforces there is nothing to close, and the
        # plan row beside this calls the tag optional; this used to suggest
        # adding it anyway. Only a fallback of none is worth a suggestion.
        _sp = (dmarc_result.get("sp") or tags_in_record.get("sp") or "").lower()
        _fb_tag, _fb_val = ("sp", _sp) if _sp else ("p", (policy or "").lower())
        if _fb_val in ("reject", "quarantine"):
            np_info["recommendation"] = (
                f"np is optional (RFC 9989 section 4.7). With np absent, "
                f"non-existent subdomains fall back to {_fb_tag}={_fb_val}, so they "
                f"already get {_fb_val}."
            )
        elif policy == "none":
            np_info["recommendation"] = (
                "Editorial recommendation (not spec-required): consider "
                "np=quarantine to flag mail from non-existent subdomains "
                "even while you keep p=none for monitoring. RFC 9989 "
                "section 4.7 does not prescribe an np value; if np is absent, "
                "the fallback is sp then p."
            )
        elif policy in ("reject", "quarantine"):
            np_info["recommendation"] = (
                f"Editorial recommendation (not spec-required): consider "
                f"np={policy}. With np absent, non-existent subdomains fall back "
                f"to {_fb_tag}={_fb_val}, which requests no action, so mail from "
                f"a subdomain that was never created gets none. RFC 9989 section "
                f"4.7 does not prescribe an np value."
            )
        else:
            np_info["recommendation"] = (
                "Editorial recommendation (not spec-required): set np "
                "explicitly once you have an enforcement policy in place. "
                "RFC 9989 section 4.7 leaves the value to the domain owner."
            )

    t_info = {"present": bool(t_val), "value": t_val}
    psd_info = {"present": bool(psd_val), "value": psd_val}

    # Readiness tier (informational only).
    has_deprecated = len(deprecated_tags) > 0
    has_np = bool(np_val)

    if not record_valid:
        status = "invalid"
    elif has_deprecated:
        status = "needs_update"
    elif has_np:
        status = "ready"
    else:
        status = "compatible"

    # Build a flattened recommendation list so the frontend can render
    # spec-required and editorial findings with distinct treatments
    # without re-walking the nested structures.
    recommendations = []
    for d in deprecated_tags:
        recommendations.append({
            "tag": d["tag"],
            "value": d["value"],
            "source": d["source"],
            "spec_reference": d["spec_reference"],
            "recommendation": d["recommendation"],
        })
    if np_info["recommendation"]:
        recommendations.append({
            "tag": "np",
            "value": np_info["value"],
            "source": np_info["source"],
            "spec_reference": np_info["spec_reference"],
            "recommendation": np_info["recommendation"],
        })

    # Build summary, separating spec-required from editorial points so
    # readers can tell at a glance which changes the spec mandates.
    if not record_valid:
        parts = [
            "Your DMARC record has syntax errors under RFC 7489. Fix those "
            "before RFC 9989 readiness can be assessed."
        ]
    else:
        parts = ["Your DMARC record is valid and works under both RFC 7489 and RFC 9989."]
        spec_required_tags = [r["tag"] for r in recommendations if r["source"] == "spec_required"]
        editorial_tags = [r["tag"] for r in recommendations if r["source"] == "editorial"]
        if spec_required_tags:
            names = ", ".join(spec_required_tags)
            parts.append(f"Spec-required: remove {names} (RFC 9989).")
        if editorial_tags:
            names = ", ".join(editorial_tags)
            parts.append(f"Editorial suggestion: review {names} (not spec-required).")
        if not has_deprecated and has_np:
            parts.append("No changes needed for RFC 9989 compliance.")

    return {
        "status": status,
        "record_valid": record_valid,
        "deprecated_tags": deprecated_tags,
        "new_tags": {
            "np": np_info,
            "t": t_info,
            "psd": psd_info,
        },
        "recommendations": recommendations,
        "summary": " ".join(parts),
    }


def _raw_check_spf(domain: str) -> Dict[str, Any]:
    """Check SPF record with lookup counting, mechanism analysis, and syntax validation.

    Syntax checks based on:
      - RFC 7208 (SPF specification)
      - openspf.org common errors
      - dmarc.org / dmarcian deployment guidance
    """
    import ipaddress

    # Known mechanisms/modifiers (anything else is likely a typo)
    KNOWN_MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
    # RFC 6652 registers ra, rp and rr with IANA alongside redirect and exp.
    KNOWN_MODIFIERS = {"redirect", "exp", "ra", "rp", "rr"}
    # RFC 7208 §5.3: bare 'a'/'mx' may carry a dual-cidr-length suffix,
    # e.g. a/24, mx//64, a/24//64.
    DUAL_CIDR_MECHANISM_RE = re.compile(r"^(a|mx)(/\d{1,3})?(//\d{1,3})?$")

    result: Dict[str, Any] = {
        "check": "SPF",
        "domain": domain,
        "record": None,
        "all_mechanism": None,
        "lookup_count": 0,
        "include_count": 0,
        "ip4_count": 0,
        "ip6_count": 0,
        "mechanisms": [],
        "status": "ok",
        "issues": [],
        "syntax_errors": [],
        "recommendations": [],
    }

    def _add_issue(severity, issue, plain_english, fix, business_risk_key=None):
        entry = {
            "severity": severity,
            "issue": issue,
            "plain_english": plain_english,
            "fix": fix,
        }
        if business_risk_key:
            risk = BUSINESS_RISK.get(business_risk_key)
            if risk:
                entry["business_risk"] = risk
        result["issues"].append(entry)

    def _add_syntax(issue, plain_english, fix):
        """Syntax errors are always severity=error."""
        result["syntax_errors"].append({
            "severity": "error",
            "issue": issue,
            "plain_english": plain_english,
            "fix": fix,
        })

    # ── Step 1: Lookup ──────────────────────────────────────────
    # See the matching block in _raw_check_dmarc: an apex TXT query that
    # fails is not a domain with no SPF record, and telling the operator to
    # publish one they already have is worse than saying nothing.
    try:
        all_txt = _lookup_txt(domain, raise_on_failure=True)
    except dns.exception.DNSException:
        log.info("SPF lookup did not complete for %s", domain)
        result["status"] = "unavailable"
        result["unavailable_reason"] = "dns_lookup_failed"
        result["lookup_target"] = domain
        return result

    spf_records = [r for r in all_txt if is_spf_record(r)]

    # A record that starts with v=spf1 but fails the version match, most
    # often "v=spf1ip4:..." with the space lost to TXT string splitting.
    # RFC 7208 section 4.5 discards it, so receivers see no SPF, but "No SPF
    # record found" sends the operator to publish a record they already have.
    # "v=spf10" is a different version string, not a lost space; it stays
    # "no SPF record".
    near_miss = [r for r in all_txt
                 if re.match(r"(?i)v=spf1[^\s\d]", r.strip()) and not is_spf_record(r)]
    # The version is right but whitespace around it is not: a leading space
    # or a tab after v=spf1. RFC 7208 section 4.5 discards these too.
    bad_space = [r for r in all_txt
                 if re.match(r"(?i)\s*v=spf1(\s|$)", r) and not is_spf_record(r)]
    if not spf_records and bad_space:
        result["status"] = "error"
        result["malformed_record"] = bad_space[0]
        _add_issue(
            "error",
            "SPF record published but not recognized",
            "The record has a space or tab before v=spf1, or a tab instead of "
            "a space after it. RFC 7208 section 4.5 requires the record to "
            "start with exactly v=spf1 followed by a space, so receivers "
            "discard it and see no SPF record.",
            "Republish the record starting with v=spf1, with one ordinary "
            "space between terms and no leading space or tab.",
            business_risk_key="SPF_NO_RECORD",
        )
        return result

    if not spf_records and near_miss:
        result["status"] = "error"
        result["malformed_record"] = near_miss[0]
        _add_issue(
            "error",
            "SPF record published but not recognized",
            "The record starts with v=spf1 but is not followed by a space, so "
            "receivers do not recognize it as SPF and discard it.",
            "Republish the record with a space after v=spf1 and between each "
            "mechanism. Check your DNS provider's handling of long TXT strings.",
            business_risk_key="SPF_NO_RECORD",
        )
        return result

    if not spf_records:
        result["status"] = "error"
        _add_issue(
            "error",
            "No SPF record found",
            "Without an SPF record, receivers have no list of the servers allowed to send your email.",
            f"Publish an SPF record at {domain} listing your authorized sending servers.",
            business_risk_key="SPF_NO_RECORD",
        )
        return result

    # ── Step 2: Multiple records = permerror (RFC 7208) ─────────
    if len(spf_records) > 1:
        result["status"] = "error"
        # Named explicitly. The card layer keyed "no SPF record" off an empty
        # record field, so this branch, which returns with record still None,
        # rendered as "No SPF record published" with fix text telling the
        # operator to publish the record they had published twice.
        result["multiple_records"] = spf_records
        _add_issue(
            "error",
            f"Multiple SPF records ({len(spf_records)})",
            "RFC 7208 requires exactly one SPF record per domain. "
            "When multiple records exist, receiving servers return a PermError and "
            "ignore both records. Your legitimate mail will fail SPF authentication. "
            "Merge all authorized IP addresses and includes into a single v=spf1 record.",
            "Merge all SPF records into one. Combine all authorized IPs and includes into a single v=spf1 string.",
            business_risk_key="SPF_MULTIPLE_RECORDS",
        )
        return result

    raw_record = spf_records[0]
    record, spf_was_malformed = repair_spf_missing_spaces(raw_record)
    result["record"] = record
    result["ttl"] = _lookup_ttl(domain, "TXT")

    if spf_was_malformed:
        # RFC 7208 section 4.6: a syntax error anywhere is a PermError, and
        # a receiver does not repair the record. This was a warning on a
        # green card that showed the repaired text as the record (#339). The
        # card shows what is published; the repaired text is the fix, and
        # the rest of this function reads it so the walk and the counts
        # describe the record the operator meant.
        result["record"] = raw_record
        result["repaired_record"] = record
        _add_issue(
            "error",
            "SPF record is broken: two terms are joined with no space between them",
            "Terms in the SPF record run together without a space, usually "
            "because a long TXT record was split in the wrong place. That is a "
            "syntax error under RFC 7208 section 4.6, so receivers return "
            "PermError and SPF fails for all of this domain's mail.",
            f"Publish the record with a space between every term: {record}",
        )

    # ── Step 3: Parse mechanisms and run syntax checks ──────────
    # RFC 7208 section 12: only SP separates terms. A tab or other
    # whitespace inside the record is a syntax error, so check_host()
    # returns permerror.
    if re.search(r"[^\S ]", record):
        _add_syntax(
            "SPF terms are separated by a tab or other whitespace, not a space",
            "RFC 7208 allows only an ordinary space between SPF terms. A tab "
            "or line break is a syntax error, so receivers return PermError "
            "and SPF fails for all of this domain's mail.",
            "Republish the record with one ordinary space between terms: "
            + " ".join(record.split()),
        )
    parts = record.split()
    all_mech = None
    include_count = 0
    ip4_count = 0
    ip6_count = 0
    has_redirect = False
    # RFC 7208 section 6: redirect and exp MUST NOT appear more than once.
    modifier_counts = {"redirect": 0, "exp": 0}
    has_all = False
    seen_mechanisms = []

    for part in parts:
        # Skip the version tag
        if part.lower() == "v=spf1":
            continue

        _syntax_before = len(result["syntax_errors"])

        # Strip qualifier prefix (+, -, ~, ?)
        qualifier = ""
        raw = part
        if raw and raw[0] in "+-~?":
            qualifier = raw[0]
            raw = raw[1:]

        raw_lower = raw.lower()
        # RFC 7208 section 5.1: terms after the first "all" are never
        # evaluated. They are still syntax checked (a syntax error anywhere
        # is a PermError), but they authorize nobody, so they are not
        # counted as senders and a later all does not replace the first.
        after_all = has_all

        # ── Check for spaces in mechanism syntax ────────────
        # Spaces between mechanism, colon, and value break parsing.
        # This is detected at the record level since split() already
        # separates on spaces. A token like "ip4:" with no value means
        # the value ended up as a separate token.
        if raw_lower.rstrip(":") in ("ip4", "ip6", "include", "exists", "a", "mx") and raw.endswith(":"):
            _add_syntax(
                f"Space after '{raw}' separates it from its value",
                f"'{part}' has a colon but no value. There may be a space between "
                "the mechanism and its argument. SPF mechanisms cannot have spaces "
                "between the name, colon, and value.",
                "Remove the space: write as one token, e.g., ip4:1.2.3.4",
            )

        # ── Identify mechanism type ─────────────────────────
        # A modifier's name runs up to its "="; a mechanism's runs up to its
        # ":". "=" is also a macro delimiter (RFC 7208 section 7.1), so
        # exists:%{l=}.example.com is a mechanism, not a modifier.
        _eq, _colon = raw.find("="), raw.find(":")
        if _eq != -1 and (_colon == -1 or _eq < _colon):
            # Modifier (redirect=, exp=)
            mod_name, _, mod_value = raw.partition("=")
            mod_name_lower = mod_name.lower()
            if mod_name_lower in modifier_counts:
                modifier_counts[mod_name_lower] += 1
                if modifier_counts[mod_name_lower] == 2:
                    _add_syntax(
                        f"More than one {mod_name_lower}= modifier",
                        f"RFC 7208 section 6 allows {mod_name_lower}= at most once. "
                        "A second one is a syntax error, so receivers return "
                        "PermError for the whole record.",
                        f"Keep one {mod_name_lower}= modifier and remove the others.",
                    )

            if mod_name_lower == "redirect":
                has_redirect = True
                if not mod_value:
                    _add_syntax(
                        "Empty redirect= modifier (no domain specified)",
                        "The redirect= modifier has no domain value. "
                        "SPF will not know where to redirect lookups.",
                        "Specify a domain: redirect=_spf.example.com",
                    )
            elif mod_name_lower == "exp":
                pass  # exp= is informational, no validation needed
            elif mod_name_lower not in KNOWN_MODIFIERS:
                # RFC 7208 section 6: unrecognized modifiers MUST be ignored,
                # wherever and however often they appear, so this is
                # information and never a failure.
                _add_issue(
                    "info",
                    f"Unknown modifier '{mod_name}' is ignored by receivers (RFC 7208 section 6)",
                    f"'{mod_name}' is not a registered SPF modifier. Receivers ignore it, so it "
                    "has no effect on SPF evaluation. It may be a typo or a DMARC or DKIM tag "
                    "in the wrong record.",
                    f"Remove '{mod_name}=' if it was not meant to be there.",
                )

        elif ":" in raw_lower:
            # Mechanism with value (include:, ip4:, ip6:, a:, mx:, etc.)
            mech_name, _, mech_value = raw.partition(":")
            mech_name_lower = mech_name.lower()

            if mech_name_lower == "include":
                include_count += 0 if after_all else 1
                # Once: the colon-with-no-value check above has already
                # reported this term (#348).
                if not mech_value and len(result["syntax_errors"]) == _syntax_before:
                    _add_syntax(
                        "Empty include: mechanism (no domain specified)",
                        "An include with no domain is a syntax error, so receivers "
                        "return PermError for the whole record.",
                        "Add a domain or remove the empty include.",
                    )
                seen_mechanisms.append(part)

            elif mech_name_lower == "ip4":
                ip4_count += 0 if after_all else 1
                # Validate IP address
                try:
                    if "/" in mech_value:
                        net: ipaddress.IPv4Network | ipaddress.IPv6Network = ipaddress.IPv4Network(mech_value, strict=False)
                        prefix = net.prefixlen
                        # /0 is reported with +all below; a term after all
                        # authorizes nothing.
                        if is_broad_range("ip4", prefix) and not after_all and qualifier in ("", "+"):
                            _add_issue(
                                "warning",
                                f"Overly broad SPF range: ip4:{mech_value} (/{prefix} = {net.num_addresses:,} addresses)",
                                f"ip4:{mech_value} authorizes {net.num_addresses:,} IP addresses to send as your domain. "
                                "Broad ranges weaken SPF by authorizing far more servers than intended.",
                                f"Narrow ip4:{mech_value} to only the addresses your mail servers actually use.",
                            )
                    else:
                        ipaddress.IPv4Address(mech_value)
                except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
                    _add_syntax(
                        f"Invalid IPv4 address: ip4:{mech_value}",
                        f"'{mech_value}' is not a valid IPv4 address or CIDR range.",
                        "Use a valid IP like ip4:192.0.2.1 or range like ip4:192.0.2.0/24.",
                    )
                seen_mechanisms.append(part)

            elif mech_name_lower == "ip6":
                ip6_count += 0 if after_all else 1
                try:
                    if "/" in mech_value:
                        net = ipaddress.IPv6Network(mech_value, strict=False)
                        prefix = net.prefixlen
                        if is_broad_range("ip6", prefix) and not after_all and qualifier in ("", "+"):
                            _add_issue(
                                "warning",
                                f"Overly broad SPF range: ip6:{mech_value} (/{prefix})",
                                f"ip6:{mech_value} is a /{prefix}, a very broad range that authorizes "
                                "far more addresses than any set of mail servers uses.",
                                f"Narrow ip6:{mech_value} to only the addresses your mail servers actually use.",
                            )
                    else:
                        ipaddress.IPv6Address(mech_value)
                except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
                    _add_syntax(
                        f"Invalid IPv6 address: ip6:{mech_value}",
                        f"'{mech_value}' is not a valid IPv6 address or CIDR range.",
                        "Use a valid IPv6 address like ip6:2001:db8::1 or range like ip6:2001:db8::/32.",
                    )
                seen_mechanisms.append(part)

            elif mech_name_lower == "ptr":
                # Reported once, by spf_recursive (merged below).
                seen_mechanisms.append(part)

            elif mech_name_lower in KNOWN_MECHANISMS:
                seen_mechanisms.append(part)

            else:
                _add_syntax(
                    f"Unknown mechanism: '{mech_name}'",
                    f"'{mech_name}' is not a recognized SPF mechanism. "
                    "This may be a typo (e.g., 'inclde' instead of 'include').",
                    f"Remove or correct '{mech_name}' in your SPF record. "
                    f"Check for typos against the SPF specification (RFC 7208).",
                )

        else:
            # Bare mechanism (all, a, mx, ptr)
            mech_lower = raw_lower

            if mech_lower == "all":
                if not has_all:
                    effective_qualifier = qualifier if qualifier else "+"
                    all_mech = effective_qualifier + "all"
                has_all = True

            elif mech_lower == "ptr":
                # Reported once, by spf_recursive (merged below).
                seen_mechanisms.append(part)

            elif mech_lower in ("include", "exists", "ip4", "ip6"):
                # RFC 7208 sections 5.2, 5.6 and 5.7: these take a required
                # ":" argument, unlike a, mx and ptr.
                _add_syntax(
                    f"'{raw}' has no value",
                    f"The {mech_lower} mechanism needs a value after a colon, "
                    "so on its own it is a syntax error and receivers return "
                    "PermError for the whole record.",
                    f"Add the value, e.g. {mech_lower}:"
                    + ("192.0.2.1" if mech_lower == "ip4"
                       else "2001:db8::1" if mech_lower == "ip6"
                       else "_spf.example.com")
                    + f", or remove '{raw}'.",
                )

            elif mech_lower in KNOWN_MECHANISMS or DUAL_CIDR_MECHANISM_RE.match(mech_lower):
                seen_mechanisms.append(part)

            else:
                # Unknown bare token
                _add_syntax(
                    f"Unknown mechanism: '{raw}'",
                    f"'{raw}' is not a recognized SPF mechanism or modifier.",
                    f"Remove or correct '{raw}' in your SPF record. "
                    f"Check for typos against the SPF specification (RFC 7208).",
                )

        # The grammar itself (RFC 7208 sections 5, 6 and 7.1). The checks
        # above name the common slips in their own words; this catches what
        # they let through (a/33, all:foo, a dotted netmask, a bad macro),
        # each a PermError at a receiver.
        if len(result["syntax_errors"]) == _syntax_before:
            _problem = spf_syntax.term_error(part)
            if _problem:
                _add_syntax(
                    f"Syntax error in '{part}': {_problem}",
                    f"'{part}' is not valid SPF: {_problem}. RFC 7208 section 4.6 "
                    "makes any syntax error a PermError, so receivers fail SPF "
                    "for the whole record.",
                    f"Correct or remove '{part}'.",
                )

    # ── Step 4: Cross-mechanism checks ──────────────────────────

    # redirect= is ignored when 'all' is present (common misconfiguration)
    if has_redirect and has_all:
        _add_issue(
            "warning",
            "Both 'redirect=' and 'all' present. Redirect is ignored",
            "When an SPF record contains both a redirect= modifier and an 'all' "
            "mechanism, the redirect is ignored entirely. The 'all' mechanism "
            "takes precedence. If you intended to redirect SPF evaluation to "
            "another domain, the 'all' mechanism is preventing that.",
            "Remove either redirect= or the 'all' mechanism, depending on your intent.",
        )

    # ── Step 5: Recursive SPF lookup count ──────────────────────
    spf_recursive_result = count_spf_lookups(domain)
    lookup_count = spf_recursive_result["total_lookups"]

    result["lookup_count"] = lookup_count
    result["include_count"] = include_count
    result["ip4_count"] = ip4_count
    result["ip6_count"] = ip6_count
    result["all_mechanism"] = all_mech
    result["has_redirect"] = has_redirect
    # Where evaluation ends when this record has no all of its own.
    _redirect_all, _redirect_at = (None, None)
    if has_redirect and not all_mech:
        _redirect_all, _redirect_at = effective_all(spf_recursive_result.get("tree") or {})
    result["redirect_all"] = _redirect_all
    result["spf_chain"] = spf_recursive_result.get("chain", [])
    result["spf_recursive"] = spf_recursive_result
    # True when some lookup in the chain never answered (SERVFAIL, timeout).
    # The lookup count is then a floor, not a total, so the card must not
    # certify the record as clean.
    # A walk that stopped at its query cap under 10 lookups is the same: the
    # count is a floor and some mx hosts were never checked.
    result["spf_indeterminate"] = bool(spf_recursive_result.get("indeterminate")
                                       or spf_recursive_result.get("incomplete"))
    # The walk spent its query budget, so lookup_count is a floor.
    result["lookup_truncated"] = bool(spf_recursive_result.get("truncated"))

    # Merge in findings from the recursive resolution (e.g. broken includes /
    # void lookups) that would otherwise be silently discarded.
    #
    # spf_recursive is the single source for the ptr and lookup-limit
    # findings. This function and the transformer each used to add their own
    # copy, so one record showed the same finding up to three times.
    for _rec_issue in spf_recursive_result.get("issues", []):
        _over_limit = (_rec_issue.get("kind") == "lookup_limit"
                       and _rec_issue.get("severity") == "error")
        _add_issue(
            _rec_issue.get("severity", "warning"),
            _rec_issue.get("issue", ""),
            _rec_issue.get("plain_english", ""),
            _rec_issue.get("fix", ""),
            business_risk_key="SPF_PERMERROR" if _over_limit else None,
        )

    # RFC 7208 §4.6.4: "SPF implementations SHOULD limit 'void lookups' to two
    # ... Exceeding the limit produces a 'permerror' result." SHOULD, so the
    # user-facing text says "receivers enforcing the limit" rather than
    # asserting every receiver does. A void lookup is a query returning
    # NXDOMAIN or a zero-answer NOERROR, which is why the example names a:,
    # mx: and exists: rather than include:.
    # Counted by spf_recursive, which actually resolves a:/mx:/exists:
    # targets and include/redirect targets. An include target that resolves
    # but publishes no SPF record is NOT a void lookup: RFC 7208 section 5.2
    # makes it an immediate PermError, reported separately at error severity.
    void_lookup_count = spf_recursive_result.get("void_lookups", 0)
    result["void_lookup_count"] = void_lookup_count
    if void_lookup_count > 2:
        _add_issue(
            "error",
            f"SPF exceeds the 2 void lookup limit ({void_lookup_count} void lookups)",
            f"RFC 7208 section 4.6.4 recommends limiting SPF evaluation to 2 void "
            f"lookups: DNS queries that come back NXDOMAIN or with an empty answer, "
            f"such as an a:, mx: or exists: mechanism pointing at a name that does "
            f"not resolve. This record triggers {void_lookup_count}. Receivers "
            f"enforcing the limit return PermError, which is not a pass, so SPF "
            f"cannot satisfy DMARC for any message from this domain.",
            "Remove or correct the a:, mx: and exists: mechanisms whose targets do "
            "not resolve, and give every MX host an mx mechanism names an address.",
            business_risk_key="SPF_PERMERROR",
        )

    # ── Step 6: Lookup limit ─────────────────────────────────────
    # Reported by spf_recursive and merged above.

    # ── Step 7: 'all' mechanism checks ──────────────────────────
    if all_mech == "+all":
        _add_issue(
            "error",
            "SPF uses +all (authorizes everyone)",
            "The +all mechanism authorizes every server on the internet to send "
            "as your domain, which means SPF passes for any server.",
            "Change +all to ~all or -all.",
            business_risk_key="SPF_PLUS_ALL",
        )
    elif all_mech == "?all":
        _add_issue(
            "warning",
            "SPF uses ?all (neutral)",
            "?all gives unlisted servers a neutral result, which is not a pass, "
            "so it gives DMARC nothing. Receivers that use SPF alone get no signal.",
            "Change ?all to ~all or -all.",
            business_risk_key="SPF_NEUTRAL_ALL",
        )
    elif not all_mech and has_redirect and _redirect_all in ("?all", ""):
        # RFC 7208 section 6.1: the redirect target's result is this
        # record's result, so its ending is this record's ending. The same
        # text published here warns; through a redirect it passed (#340).
        if _redirect_all == "?all":
            _add_issue(
                "warning",
                f"SPF ends in ?all (neutral) at {_redirect_at}",
                f"This record hands evaluation to {_redirect_at} with redirect=, and "
                "that record ends in ?all. Unlisted servers get a neutral result, "
                "which is not a pass, so it gives DMARC nothing.",
                f"Change ?all to ~all or -all in the record at {_redirect_at}.",
                business_risk_key="SPF_NEUTRAL_ALL",
            )
        else:
            _add_issue(
                "warning",
                f"No 'all' mechanism at {_redirect_at}",
                f"This record hands evaluation to {_redirect_at} with redirect=, and "
                "that record has no 'all' mechanism. Without it, the default is "
                "neutral, the same as ?all, which gives DMARC nothing.",
                f"Add ~all or -all to the end of the SPF record at {_redirect_at}.",
            )
    elif not all_mech and not has_redirect:
        _add_issue(
            "warning",
            "No 'all' mechanism found",
            "SPF records should end with an 'all' mechanism to define what happens "
            "to mail from servers not listed in the record. Without it, the default "
            "is neutral, the same as ?all. A neutral result is not a pass, so it "
            "gives DMARC nothing, and receivers that use SPF alone get no signal.",
            "Add ~all or -all to the end of the SPF record. Either one tells receivers "
            "that servers not listed are not authorized, and DMARC decides what happens "
            "to their mail.",
            business_risk_key="SPF_NO_ALL",
        )

    # ── Step 7b: terms that authorize everyone, at any depth ────
    # RFC 7208 section 5.2: an include matches when its target evaluates to
    # pass, so a +all (or ip4:0.0.0.0/0, a/0 ...) one include down opens the
    # domain exactly as a top-level +all does, whatever the record ends in.
    # The top-level +all is reported above.
    _tree = spf_recursive_result.get("tree") or {}
    # Only a pass-qualified include can open the domain (section 5.2), so a
    # -include:, ~include: or ?include: of the same target must not replace it.
    _root_terms = {(m.get("type"), (m.get("value") or "").lower()): m.get("raw")
                   for m in _tree.get("mechanisms", [])
                   if (m.get("raw") or "")[:1] not in ("-", "~", "?")}

    def _via(path):
        """The term in the audited record that leads to path's record."""
        if len(path) < 2:
            return None
        first = path[1].lower()
        return (_root_terms.get(("include", first)) or _root_terms.get(("redirect", first))
                or f"include:{path[1]}")

    open_terms: List[Dict[str, Any]] = []
    wide_terms: List[Dict[str, Any]] = []
    # A term reached only past the 10-lookup limit opens nothing at a
    # receiver that enforces the limit: it returns permerror first (section
    # 4.6.4). It is reported on its own, not as an opening.
    unreached_open: List[Dict[str, Any]] = []
    for _hit in open_authorizations(_tree):
        _nested = len(_hit["path"]) > 1
        if not _nested and _hit["term"].lstrip("+").lower() == "all":
            continue
        _entry = dict(_hit, via=_via(_hit["path"]))
        if _hit["breadth"] == "all" and (_hit.get("lookups") or 0) > 10:
            unreached_open.append(_entry)
            continue
        (open_terms if _hit["breadth"] == "all" else wide_terms).append(_entry)
    result["open_terms"] = open_terms
    result["wide_terms"] = wide_terms
    result["open_terms_past_limit"] = unreached_open
    if open_terms:
        # Lookups are counted as evaluation goes (section 4.6.4), so a term
        # listed here is reached before any PermError: the lookup finding
        # must not say SPF fails for every message.
        _first = open_terms[0].get("via") or open_terms[0]["term"]
        for _i in result["issues"]:
            if str(_i.get("issue", "")).startswith("SPF exceeds 10-lookup limit"):
                _i["plain_english"] = _i["plain_english"].replace(
                    "for any message from this domain.",
                    f"for a sender the record has not matched within 10 lookups. "
                    f"{_first} comes before that point, so it still passes every "
                    "sender that reaches it.")
    for _o in open_terms:
        if _o["via"]:
            _where = (f"{_o['via']} reaches {_o['term']} in the SPF record at "
                      f"{_o['domain']}")
            _fix = (f"Remove {_o['via']}, or have whoever runs {_o['domain']} replace "
                    f"{_o['term']} with the servers that really send for you.")
        else:
            _where = f"{_o['term']} in this record"
            _fix = f"Replace {_o['term']} with the addresses your mail servers actually use."
        # A -, ~ or ? term evaluated first keeps the senders it matches out
        # of this pass (section 4.6.2: the first match decides).
        _matches = ("matches every sending address that an earlier -, ~ or ? term "
                    "has not already matched. SPF passes for any other server"
                    if _o.get("narrowed") else
                    "matches every sending address. SPF passes for any server")
        _add_issue(
            "error",
            f"SPF authorizes every server through {_o['via'] or _o['term']}",
            f"{_where}, which {_matches} on the internet, so a forger passes SPF, "
            "and DMARC, as you. The all at the end of your record is never reached "
            "for those senders.",
            _fix,
            business_risk_key="SPF_PLUS_ALL",
        )
    _before_unreached = len(result["issues"])
    for _o in unreached_open:
        if _o["via"]:
            _where = (f"{_o['via']} reaches {_o['term']} in the SPF record at "
                      f"{_o['domain']}")
            _fix = (f"Remove {_o['via']}, or have whoever runs {_o['domain']} replace "
                    f"{_o['term']} with the servers that really send for you.")
        else:
            _where = f"{_o['term']} in this record"
            _fix = f"Replace {_o['term']} with the addresses your mail servers actually use."
        _add_issue(
            "error",
            f"SPF would authorize every server through {_o['via'] or _o['term']}",
            f"{_where}, which matches every sending address. Reaching it takes "
            f"{_o['lookups']} DNS lookups, past the 10-lookup limit, so a receiver that "
            "enforces the limit returns PermError first (RFC 7208 section 4.6.4) and SPF "
            "does not pass. A receiver that does not enforce the limit passes every "
            "sender through it, and so will every receiver once the record is back "
            "under the limit.",
            _fix,
        )
    # Its fix leads the card: the lookup fix alone ("reduce lookups") would
    # bring this term back under the limit and open the domain.
    _moved = result["issues"][_before_unreached:]
    del result["issues"][_before_unreached:]
    result["issues"][0:0] = _moved
    for _w in wide_terms:
        # Top-level ip4 and ip6 ranges already carry the broad-range warning.
        if not _w["via"] and _w["term"].lstrip("+").lower().startswith(("ip4:", "ip6:")):
            continue
        _where = (f"{_w['via']} reaches {_w['term']} at {_w['domain']}" if _w["via"]
                  else f"{_w['term']} in this record")
        _add_issue(
            "warning",
            f"Very wide SPF range: {_w['term']}",
            f"{_where}. It authorizes an IPv4 /8 or wider, or an IPv6 /16 or wider, "
            "for each address it names: millions of servers you do not run.",
            "Narrow the range to only the IPs your mail servers actually use.",
        )

    # ── Step 7c: terms after all (RFC 7208 section 5.1) ─────────
    _after = terms_after_all(record)
    result["terms_after_all"] = _after
    if _after and all_mech:
        _listed = ", ".join(_after)
        _verb = "is" if len(_after) == 1 else "are"
        _add_issue(
            "warning",
            f"Terms after {all_mech} are ignored: {_listed}",
            f"Everything after {all_mech} is ignored (RFC 7208 section 5.1): "
            f"{_listed} {_verb} never evaluated, so no sender {_verb} authorized by "
            f"{'it' if len(_after) == 1 else 'them'}.",
            f"Move the terms you need before {all_mech} and delete the rest, so the "
            f"record ends with a single all.",
        )

    # ── Step 8: Merge syntax errors into issues and set final status ──
    for se in result["syntax_errors"]:
        result["issues"].append(se)

    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"

    return result


# The two servers the bogus-zone probe asks directly, whatever
# AUDIT_NAMESERVERS says: a strict validating resolver, then a path with
# checking disabled. Named on the privacy page and in the README.
DNSSEC_PROBE_NAMESERVERS = ("9.9.9.9", "8.8.4.4")


def _probe_dnssec_bogus(domain: str) -> bool:
    """Probe whether a zone is in BOGUS DNSSEC state.

    A zone is bogus when its signatures fail validation. Validating
    resolvers return SERVFAIL while unvalidating paths see normal
    answers. Causes include expired RRSIGs, orphaned DS at the parent
    after a key rollover, and KSK/ZSK mismatch.

    Returns True only when both:
      - A query (with SOA fallback if A returns NXDOMAIN) sent to a
        strict validating resolver (Quad9 9.9.9.9, DO=1) yields SERVFAIL.
      - The same query sent with CD=1 (checking disabled) to 8.8.4.4
        yields NOERROR with at least one answer record. When that answer
        is empty (no A record at the apex), SOA and then NS are tried the
        same way on both resolvers.

    Any other outcome — including timeouts, exceptions, or one resolver
    disagreeing with the other — returns False. The probe fails closed
    so that ambiguous evidence cannot produce a false positive.
    """
    VALIDATING_NS, UNVALIDATING_NS = DNSSEC_PROBE_NAMESERVERS
    TIMEOUT = 6.0

    def _ask(ns_ip: str, qtype: str, *, want_dnssec: bool, checking_disabled: bool):
        try:
            q = dns.message.make_query(domain, qtype, want_dnssec=want_dnssec)
            if checking_disabled:
                # CD=1 disables validation at recursive resolvers that
                # otherwise validate by default (e.g. Google 8.8.x.x).
                # Without this we can't distinguish bogus from unsigned.
                q.flags |= dns.flags.CD
            resp = dns.query.udp(q, ns_ip, timeout=TIMEOUT)
            return resp.rcode(), len(resp.answer)
        except (dns.exception.DNSException, OSError):
            return None

    try:
        # Validating path: A first, fall back to SOA on NXDOMAIN.
        v = _ask(VALIDATING_NS, "A", want_dnssec=True, checking_disabled=False)
        if v is None:
            return False
        v_rcode, _ = v
        probe_qtype = "A"
        if v_rcode == dns.rcode.NXDOMAIN:
            v = _ask(VALIDATING_NS, "SOA", want_dnssec=True, checking_disabled=False)
            if v is None:
                return False
            v_rcode, _ = v
            probe_qtype = "SOA"

        if v_rcode != dns.rcode.SERVFAIL:
            return False

        # Unvalidating path: same qtype, CD=1.
        u = _ask(UNVALIDATING_NS, probe_qtype, want_dnssec=False, checking_disabled=True)
        if u is None:
            return False
        u_rcode, u_count = u
        if u_rcode != dns.rcode.NOERROR:
            return False
        if u_count > 0:
            return True
        # NOERROR with no answer: a mail-only domain has no address record
        # at its apex. A zone apex always has SOA and NS, so ask for those,
        # on both paths, before giving up.
        for qtype in ("SOA", "NS"):
            if qtype == probe_qtype:
                continue
            v = _ask(VALIDATING_NS, qtype, want_dnssec=True, checking_disabled=False)
            if v is None or v[0] != dns.rcode.SERVFAIL:
                return False
            u = _ask(UNVALIDATING_NS, qtype, want_dnssec=False, checking_disabled=True)
            if u is None or u[0] != dns.rcode.NOERROR:
                return False
            if u[1] > 0:
                return True
        return False
    except Exception:
        return False


def _enclosing_zone_apex(domain: str) -> Optional[str]:
    """The zone apex at or above ``domain``, found with SOA lookups.

    A zone apex owns an SOA record; a name inside a zone answers SOA with no
    data. Walks up one label at a time and stops before the top-level
    domain. None when no apex was found or a lookup did not complete, so the
    caller keeps grading the name it was given.
    """
    resolver = _get_resolver()
    labels = domain.rstrip(".").lower().split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        try:
            soa = resolver.resolve(candidate, "SOA")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException:
            return None
        # A CNAME is followed, so an alias whose target is an apex answers
        # too. Only an SOA owned by this name makes it an apex.
        owner = getattr(soa, "canonical_name", None)
        if owner is None or str(owner).rstrip(".").lower() == candidate:
            return candidate
    return None


def _raw_check_dnssec(domain: str, _zone_walk: bool = True) -> Dict[str, Any]:
    """Check DNSSEC configuration including algorithms and chain validation hints.

    DNSKEY exists only at a zone apex (RFC 4035 section 2.1). When the name
    answers DNSKEY with no data and is not itself an apex, the enclosing
    zone is graded instead, and the result carries zone_graded (that zone)
    and queried_name (the name asked about), so the card can say which zone
    it graded. Telling shop.example.com to "enable DNSSEC" when example.com
    is signed sent the operator after a step already done.

    Checks based on:
      - RFC 4035 (DNSSEC Protocol Modifications)
      - IANA DNSSEC algorithm registries (RFC 9904, which obsoletes RFC 8624)
      - NIST SP 800-81-2 (Secure DNS Deployment Guide)

    dnssec_state values (machine-readable four-state classification):
      secure            = signed AND anchored. Validators can verify via
                          the global trust chain (DNSKEY present + DS at
                          parent).
      signed_unanchored = DNSKEY present but no DS at parent. Validators
                          cannot anchor; effectively insecure for end
                          users behind validating resolvers, but signals
                          operator intent to deploy DNSSEC. Often a
                          transient state during initial deployment or
                          post-rollover.
      insecure          = unsigned. No DNSSEC deployed. Most domains.
      bogus             = signed but signatures fail validation.
                          SERVFAIL territory. Worse than insecure because
                          validating resolvers refuse to resolve the
                          domain.
    """
    # Algorithm names per IANA registry
    DNSSEC_ALGORITHMS = {
        1: "RSA/MD5 (deprecated, insecure)",
        3: "DSA/SHA-1 (deprecated)",
        5: "RSA/SHA-1 (legacy, avoid for new deployments)",
        6: "DSA-NSEC3-SHA1 (deprecated)",
        7: "RSASHA1-NSEC3-SHA1 (legacy)",
        8: "RSA/SHA-256 (recommended)",
        10: "RSA/SHA-512",
        12: "GOST R 34.10-2001 (deprecated)",
        13: "ECDSA P-256/SHA-256 (recommended, modern)",
        14: "ECDSA P-384/SHA-384 (strong)",
        15: "Ed25519 (recommended, modern)",
        16: "Ed448 (strong)",
        17: "SM2/SM3 (rarely supported)",
        18: "ML-DSA-44 (rarely supported)",
        23: "GOST R 34.10-2012 (rarely supported)",
        253: "Private algorithm",
        254: "Private algorithm",
    }
    # MUST NOT for signing and for validation in the IANA registry.
    DEPRECATED_ALGORITHMS = {1, 3, 6, 12}
    LEGACY_ALGORITHMS = {5, 7}
    # Validation is MUST or RECOMMENDED in the registry, so validators in
    # general use implement these. Anything else that is not deprecated (17,
    # 23, private and unassigned numbers) is MAY at best, and a validator
    # that implements none of a zone's algorithms treats the zone as
    # unsigned (RFC 4035 section 5.2).
    SUPPORTED_ALGORITHMS = {5, 7, 8, 10, 13, 14, 15, 16}
    # DS digest types: 2 (SHA-256) and 4 (SHA-384) are the ones validators
    # implement and the registry still allows for delegation.
    SUPPORTED_DS_DIGESTS = {2, 4}
    # MUST NOT for delegation and for validation (0 reserved, 3 GOST R
    # 34.11-94, RFC 9906): the same row as the deprecated algorithms.
    DEPRECATED_DS_DIGESTS = {0, 3}

    result: Dict[str, Any] = {
        "has_dnssec": False,
        "dnssec_state": "insecure",
        "algorithms": [],
        "key_count": 0,
        "has_ds": False,
        "ds_algorithms": [],
        "validated_by_resolver": False,
        "issues": [],
        "status": "ok",
    }
    # TTL comes off the DNSKEY answer this check already holds. The old
    # _lookup_ttl(domain, "DNSKEY") at the end re-issued the query on the plain
    # resolver, which is a different nameserver set and a separate cache, so it
    # was a guaranteed second DNSKEY round trip on every audit.
    _dnskey_ttl = None
    # Track whether the DNSKEY query failed so we can run the bogus probe
    # once after the DNSKEY block, instead of duplicating the call across
    # several exception handlers.
    should_probe_bogus = False
    # Bogus is tracked separately so the four-state classification can be
    # computed at the end of the function from the boolean flags rather
    # than assigned imperatively in different branches.
    is_bogus = False

    def _add_issue(severity, issue, plain_english, fix):
        result["issues"].append({
            "severity": severity,
            "issue": issue,
            "plain_english": plain_english,
            "fix": fix,
        })

    def _read_dnskeys(dnskey_answers) -> Optional[int]:
        """Record what a DNSKEY answer says; returns the answer's TTL."""
        result["has_dnssec"] = True
        result["key_count"] = len(dnskey_answers)
        # The RRset as text, which dns_snapshots stores for change tracking.
        result["dnskey_record"] = "; ".join(sorted(str(r) for r in dnskey_answers))

        # Record whether the recursive resolver validated the chain (AD
        # flag). This is a corroborating signal only: an on-path attacker
        # can clear AD, and AD=0 does not prove DS is absent. Treat it
        # as soft evidence, never as the sole basis for has_ds.
        result["validated_by_resolver"] = bool(dnskey_answers.response.flags & dns.flags.AD)

        algos = sorted({rdata.algorithm for rdata in dnskey_answers})
        unsupported = [a for a in algos
                       if a not in SUPPORTED_ALGORITHMS and a not in DEPRECATED_ALGORITHMS]
        for algo in algos:
            algo_name = DNSSEC_ALGORITHMS.get(algo, f"Unknown ({algo})")
            result["algorithms"].append({
                "number": algo,
                "name": algo_name,
                "deprecated": algo in DEPRECATED_ALGORITHMS,
                "legacy": algo in LEGACY_ALGORITHMS,
                "unsupported": algo in unsupported,
            })

            if algo in DEPRECATED_ALGORITHMS:
                _add_issue(
                    "error",
                    f"Deprecated DNSSEC algorithm: {algo_name}",
                    f"Algorithm {algo} ({algo_name}) is deprecated and considered insecure. "
                    "This algorithm is no longer recommended in the IANA DNSSEC algorithm registry "
                    "and its signatures are not considered secure.",
                    "Migrate to algorithm 13 (ECDSA P-256) or 8 (RSA/SHA-256).",
                )
            elif algo in LEGACY_ALGORITHMS:
                _add_issue(
                    "warning",
                    f"Legacy DNSSEC algorithm: {algo_name}",
                    f"Algorithm {algo} signs with SHA-1. The IANA DNSSEC registry marks it MUST NOT "
                    "for signing (RFC 9905). Resolvers are still expected to validate it, but "
                    "some have already dropped SHA-1 and treat such a zone as unsigned.",
                    "Migrate to algorithm 13 (ECDSA P-256) or 8 (RSA/SHA-256).",
                )
        # Beside an algorithm validators do implement, a rare one costs
        # nothing: they validate with the one they know.
        if unsupported and not any(a in SUPPORTED_ALGORITHMS for a in algos):
            _nums = ", ".join(str(a) for a in unsupported)
            _add_issue(
                "warning",
                f"DNSSEC algorithm few resolvers support: {_nums}",
                f"The zone is signed only with algorithm {_nums}, which is not among the "
                "algorithms the IANA DNSSEC registry has validators implement. A resolver "
                "that does not implement a zone's algorithm treats the zone as unsigned "
                "(RFC 4035 section 5.2).",
                "Sign the zone with algorithm 13 (ECDSA P-256) or 8 (RSA/SHA-256).",
            )
        rrset = getattr(dnskey_answers, "rrset", None)
        return rrset.ttl if rrset else None

    resolver = _get_dnssec_resolver()

    # Check DNSKEY records
    try:
        _dnskey_ttl = _read_dnskeys(resolver.resolve(domain, "DNSKEY"))
    except dns.resolver.NoAnswer:
        apex = _enclosing_zone_apex(domain) if _zone_walk else None
        if apex and apex != domain.rstrip(".").lower():
            graded = _raw_check_dnssec(apex, _zone_walk=False)
            graded["zone_graded"] = apex
            graded["queried_name"] = domain
            return graded
        result["has_dnssec"] = False
        should_probe_bogus = True
    except dns.resolver.NXDOMAIN:
        result["has_dnssec"] = False
        should_probe_bogus = True
        _add_issue(
            "error",
            "Domain does not exist (NXDOMAIN)",
            "The domain returned NXDOMAIN when querying for DNSKEY records.",
            "Verify the domain name is correct and DNS is properly configured.",
        )
    except dns.resolver.LifetimeTimeout:
        # Timeout is NOT evidence of no DNSSEC — large DNSKEY RRsets or
        # slow authoritative servers can exceed the default timeout.
        # Retry once with a generous 30s timeout before giving up.
        retry_resolver = _get_dnssec_resolver(timeout=30.0)
        try:
            _dnskey_ttl = _read_dnskeys(retry_resolver.resolve(domain, "DNSKEY"))
        except dns.exception.DNSException:
            result["has_dnssec"] = False
            # Nothing was learned on either attempt, not a real negative
            # answer. Downstream must not report this as "not configured".
            result["lookup_failed"] = True
            should_probe_bogus = True
            _add_issue(
                "warning",
                "DNSSEC check timed out",
                "The DNSKEY query timed out on two attempts (including a 30s retry). "
                "This does not necessarily mean DNSSEC is unconfigured. Large DNSKEY "
                "responses or slow authoritative servers can cause timeouts.",
                "Verify manually with 'delv' or 'dig +dnssec DNSKEY " + domain + "'.",
            )
    except dns.exception.DNSException as e:
        result["has_dnssec"] = False
        # SERVFAIL, REFUSED, NoNameservers and similar mean the query never
        # completed, not that DNSSEC is absent. Downstream must not report
        # this as "not configured".
        result["lookup_failed"] = True
        should_probe_bogus = True
        _add_issue(
            "warning",
            f"DNSSEC check error: {type(e).__name__}",
            "Could not determine DNSSEC status due to a resolver error. "
            "This may be a transient issue, not proof that DNSSEC is absent.",
            "Retry or verify manually with 'delv' or 'dig +dnssec DNSKEY <domain>'.",
        )

    # Bogus-state probe: when DNSKEY didn't return data, distinguish a
    # zone that's unsigned (normal for most domains) from one whose
    # signatures fail validation. Bogus is worse than unsigned: validating
    # resolvers (Cloudflare 1.1.1.1, Quad9 9.9.9.9, Google 8.8.8.8 in
    # DNSSEC mode) return SERVFAIL, making the domain unresolvable for
    # users behind those resolvers.
    if should_probe_bogus and _probe_dnssec_bogus(domain):
        is_bogus = True
        # A validating resolver answers SERVFAIL for a bogus zone, so the
        # DNSKEY query above failed for the very reason the probe has now
        # confirmed. The lookup is no longer unexplained.
        result.pop("lookup_failed", None)
        result["issues"] = [
            i for i in result["issues"]
            if not (i["issue"].startswith("DNSSEC check error")
                    or i["issue"] == "DNSSEC check timed out")]
        _add_issue(
            "error",
            "DNSSEC validation failure (BOGUS state)",
            "DNSSEC is configured but signatures fail to validate. Validating "
            "resolvers (Cloudflare 1.1.1.1, Quad9 9.9.9.9, Google 8.8.8.8 in "
            "DNSSEC mode) will return SERVFAIL for this domain, making it "
            "unresolvable for users behind those resolvers. Common causes: "
            "expired RRSIGs, orphaned DS record at parent after a key "
            "rollover, or KSK/ZSK mismatch.",
            "Run 'delv " + domain + "' locally for a chain analysis, or open "
            "https://dnsviz.net/d/" + domain + "/dnssec/ in a browser. If a "
            "key rollover is in progress, coordinate with your registrar to "
            "update the DS record at the parent zone.",
        )

    # Check DS records at the parent (proves the chain is anchored)
    # DS records ONLY exist at the parent zone. Child nameservers never serve them.
    # Strategy:
    #   Method 1: Direct DS query via recursive resolver (works when resolver is smart)
    #   Method 2: Query parent NS directly via dns.query.udp (no delegation following)
    # The AD bit on the earlier DNSKEY response is consulted later as a
    # corroborating signal only (annotation, never as proof of has_ds).
    ds_found = False
    ds_algos = set()
    ds_digests = set()

    # Method 1: Direct DS query via recursive resolver
    for attempt_resolver in [resolver, _get_dnssec_resolver(timeout=12.0)]:
        if ds_found:
            break
        try:
            ds_answers = attempt_resolver.resolve(domain, "DS")
            ds_found = True
            for rdata in ds_answers:
                ds_algos.add(rdata.algorithm)
                ds_digests.add(getattr(rdata, "digest_type", None))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException:
            continue

    # Method 2: Query parent zone NS directly with dns.query.udp
    # This bypasses any delegation — we talk directly to the parent NS
    # which is the ONLY zone that holds the DS record.
    if not ds_found:
        try:
            parts = domain.split(".")
            if len(parts) >= 2:
                # Parent zone: for "example.com" -> "com", for "sub.example.com" -> "example.com"
                parent = ".".join(parts[1:])

                parent_resolver = _get_dnssec_resolver(timeout=10.0)
                parent_ns_answers = parent_resolver.resolve(parent, "NS")
                parent_ns_ips = []
                for ns_rdata in parent_ns_answers:
                    ns_name = str(ns_rdata.target)
                    try:
                        a_answers = parent_resolver.resolve(ns_name, "A")
                        for a_rdata in a_answers:
                            parent_ns_ips.append(str(a_rdata.address))
                    except dns.exception.DNSException:
                        pass

                # Build a raw DS query with DO flag and send directly to parent NS
                if parent_ns_ips:

                    ds_query = dns.message.make_query(
                        domain, dns.rdatatype.DS, want_dnssec=True
                    )
                    ds_query.flags |= dns.flags.RD  # ask for recursion just in case

                    for ns_ip in parent_ns_ips[:4]:
                        if ds_found:
                            break
                        if _is_private_ip(ns_ip):
                            continue
                        try:
                            response = dns.query.udp(ds_query, ns_ip, timeout=8.0)
                            # Check for DS records in the answer section
                            for rrset in response.answer:
                                if rrset.rdtype == dns.rdatatype.DS:
                                    ds_found = True
                                    for rdata in rrset:
                                        ds_algos.add(rdata.algorithm)
                                        ds_digests.add(getattr(rdata, "digest_type", None))
                                    break
                        except (dns.exception.DNSException, OSError):
                            continue

                    # If UDP failed (possible truncation), try TCP
                    if not ds_found:
                        for ns_ip in parent_ns_ips[:2]:
                            if ds_found:
                                break
                            if _is_private_ip(ns_ip):
                                continue
                            try:
                                response = dns.query.tcp(ds_query, ns_ip, timeout=10.0)
                                for rrset in response.answer:
                                    if rrset.rdtype == dns.rdatatype.DS:
                                        ds_found = True
                                        for rdata in rrset:
                                            ds_algos.add(rdata.algorithm)
                                            ds_digests.add(getattr(rdata, "digest_type", None))
                                        break
                            except (dns.exception.DNSException, OSError):
                                continue
        except (dns.exception.DNSException, OSError):
            pass

    # Methods 1 and 2 are the only direct evidence that a DS record
    # exists at the parent. The AD bit on the DNSKEY response is a
    # corroborating signal (RFC 4035 §5, RFC 6840 §5.7-5.9): a
    # validating resolver setting AD=1 implies the chain validated, but
    # an on-path attacker can clear AD and AD=0 does not prove DS is
    # absent. So we never let AD alone set has_ds — we only annotate.
    if ds_found:
        result["has_ds"] = True
        result["ds_algorithms"] = sorted(ds_algos)
        _digests = sorted(d for d in ds_digests if isinstance(d, int))
        result["ds_digest_types"] = _digests
        if _digests and not SUPPORTED_DS_DIGESTS.intersection(_digests):
            if 1 in _digests:
                _add_issue(
                    "warning",
                    "The only DS record uses a SHA-1 digest",
                    "The DS record at the parent uses digest type 1 (SHA-1) and no "
                    "stronger one is published. The IANA registry marks SHA-1 as MUST NOT "
                    "for new DS records (RFC 9905). Resolvers still accept it today, so "
                    "the chain validates, but SHA-1 is being retired.",
                    "Ask your registrar to publish a SHA-256 (digest type 2) DS record "
                    "for the same key, then remove the SHA-1 one.",
                )
            elif all(d in DEPRECATED_DS_DIGESTS for d in _digests):
                result["ds_digest_unsupported"] = True
                _add_issue(
                    "error",
                    "The only DS record uses a deprecated digest type",
                    "The DS record at the parent uses digest type "
                    + ", ".join(str(d) for d in _digests) + ", which the IANA registry "
                    "marks MUST NOT for delegation and for validation (RFC 9906). "
                    "Resolvers ignore such a DS record and treat the zone as unsigned.",
                    "Ask your registrar to publish a SHA-256 (digest type 2) DS record "
                    "for the same key.",
                )
            else:
                result["ds_digest_unsupported"] = True
                _add_issue(
                    "warning",
                    "The only DS record uses a digest type few resolvers support",
                    "The DS record at the parent uses digest type "
                    + ", ".join(str(d) for d in _digests) + " and no SHA-256 or SHA-384 "
                    "one is published. A resolver that does not implement the digest "
                    "ignores the DS record and treats the zone as unsigned.",
                    "Ask your registrar to publish a SHA-256 (digest type 2) DS record "
                    "for the same key.",
                )
    elif result["has_dnssec"]:
        if result.get("validated_by_resolver"):
            _add_issue(
                "info",
                "DS not directly observable; resolver AD bit is set",
                "This audit could not fetch the DS record at the parent zone via direct "
                "query or parent-NS query, but a validating resolver reports the "
                "chain is intact (AD bit set). This is consistent with a working "
                "DNSSEC deployment but is not cryptographic proof. Verify with: "
                "dig +dnssec DS " + domain + " @1.1.1.1",
                "No action needed if the AD bit is set by a validating resolver "
                "you trust. If you want certainty, query the parent zone's "
                "authoritative nameservers directly.",
            )
        else:
            _add_issue(
                "warning",
                "DNSKEY exists but no DS record found at parent",
                "DNSSEC keys are published but may not be anchored in the parent zone. "
                "Without a DS record at the parent, resolvers cannot validate the chain of trust.",
                "Add a DS record at your domain registrar pointing to your DNSKEY.",
            )

    # DS-to-DNSKEY chain of trust verification
    # Verify that the DS digest actually matches a published DNSKEY
    result["chain_valid"] = None
    result["chain_details"] = []

    if ds_found and result["has_dnssec"]:
        try:
            # Re-fetch DS records for digest comparison
            ds_records = []
            for attempt_resolver in [resolver, _get_dnssec_resolver(timeout=12.0)]:
                try:
                    ds_answers = attempt_resolver.resolve(domain, "DS")
                    ds_records = list(ds_answers)
                    break
                except dns.exception.DNSException:
                    continue

            # Re-fetch DNSKEYs
            dnskey_records = []
            try:
                dnskey_answers = resolver.resolve(domain, "DNSKEY")
                dnskey_records = list(dnskey_answers)
            except dns.exception.DNSException:
                pass

            if ds_records and dnskey_records:
                chain_matched = False
                for ds_rdata in ds_records:
                    ds_key_tag = ds_rdata.key_tag
                    for dnskey_rdata in dnskey_records:
                        try:
                            computed_key_id = dns.dnssec.key_id(dnskey_rdata)
                            if computed_key_id != ds_key_tag:
                                continue
                            # Key tag matches -- now verify digest
                            domain_name = dns.name.from_text(domain)
                            computed_ds = dns.dnssec.make_ds(
                                domain_name, dnskey_rdata, ds_rdata.digest_type
                            )
                            if computed_ds.digest == ds_rdata.digest:
                                chain_matched = True
                                algo_name = DNSSEC_ALGORITHMS.get(
                                    dnskey_rdata.algorithm,
                                    f"Algorithm {dnskey_rdata.algorithm}",
                                )
                                result["chain_details"].append(
                                    f"DS key_tag={ds_key_tag} matches DNSKEY ({algo_name})"
                                )
                                break
                        except (dns.dnssec.UnsupportedAlgorithm, dns.dnssec.ValidationFailure, ValueError, TypeError):
                            # UnsupportedAlgorithm or other -- skip this pair
                            continue
                    if chain_matched:
                        break

                result["chain_valid"] = chain_matched
                if not chain_matched:
                    _add_issue(
                        "error",
                        "DS digest does not match any DNSKEY (broken chain of trust)",
                        "The DS record at the parent zone does not match any of the published "
                        "DNSKEY records. This means DNSSEC validation will fail for all resolvers, "
                        "potentially making the domain unresolvable for DNSSEC-validating clients.",
                        "Re-generate the DS record from your current DNSKEY and update it at your registrar.",
                    )
        except Exception as e:
            log.debug("DNSSEC chain verification error: %s", e)
            result["chain_valid"] = None

    # Four-state finalization: compute dnssec_state from the boolean flags
    # in priority order. See the function docstring for definitions.
    #   1. bogus              — probe confirmed validation failure
    #   2. insecure           — no DNSKEY observed
    #   3. secure             — DNSKEY present AND DS at parent
    #   4. signed_unanchored  — DNSKEY present but no DS at parent
    # Bogus takes priority over has_ds presence: a bogus zone may have
    # an orphaned DS at the parent, but the bogus signal is strictly
    # more informative for downstream consumers.
    if is_bogus:
        result["dnssec_state"] = "bogus"
    elif not result["has_dnssec"]:
        result["dnssec_state"] = "insecure"
    elif result["has_ds"]:
        result["dnssec_state"] = "secure"
    else:
        result["dnssec_state"] = "signed_unanchored"

    # Set final status
    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"

    result["ttl"] = _dnskey_ttl
    return result


def _caa_tree(domain: str) -> List[str]:
    """The names a CA queries for CAA, nearest first.

    RFC 8659 section 3: a CA looks up CAA on the name itself and then on each
    parent, climbing the tree. The climb stops at the Organizational Domain
    (one label below the public suffix): nothing above a registrable domain
    can usefully publish CAA for a name inside it, and RFC 8659 stops short
    of the root in any case.
    """
    name = (domain or "").lower().rstrip(".")
    if not name:
        return []
    org = _get_org_domain(name)
    labels = name.split(".")
    names = [name]
    while len(labels) > 2:
        labels = labels[1:]
        candidate = ".".join(labels)
        if org and len(candidate) < len(org):
            break
        names.append(candidate)
        if org and candidate == org:
            break
    if org and org not in names and len(org) < len(name):
        names.append(org)
    return names


# RFC 8659 section 4.2: issuer-domain-name = label *("." label), where
# label = (ALPHA / DIGIT) *( *("-") (ALPHA / DIGIT)).
_CAA_ISSUER_DOMAIN = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)


def _raw_check_caa(domain: str) -> Dict[str, Any]:
    """Check CAA (Certification Authority Authorization) records.

    Checks based on:
      - RFC 8659 (DNS Certification Authority Authorization)
      - CA/Browser Forum Ballot SC-54
      - Let's Encrypt CAA documentation
    """
    result: Dict[str, Any] = {
        "check": "CAA",
        "domain": domain,
        "records": [],
        "record_count": 0,
        "has_issue": False,
        "has_issuewild": False,
        "has_iodef": False,
        "authorized_cas": [],
        "wildcard_cas": [],
        "iodef_destinations": [],
        # issue and issuewild values whose issuer is not a domain name, and
        # iodef values that are not a URL. Neither is listed as configured.
        "invalid_issuers": [],
        "invalid_iodef": [],
        # Tags published with the critical flag that this check does not
        # know. A CA that does not understand one must not issue (4.1).
        "unknown_critical_tags": [],
        "caa_source": None,
        "inherited": False,
        "issues": [],
        "status": "ok",
    }

    def _add_issue(severity, issue, plain_english, fix):
        result["issues"].append({
            "severity": severity,
            "issue": issue,
            "plain_english": plain_english,
            "fix": fix,
        })

    def _invalid_issuer(tag, ca_name):
        result["invalid_issuers"].append({"tag": tag, "value": ca_name})
        _add_issue(
            "error",
            f"CAA {tag} value is not a domain name: {ca_name}",
            f"The {tag} record names \"{ca_name}\" as the issuer. RFC 8659 section 4.2 wants "
            "the Certificate Authority's domain name and nothing else, for example "
            "letsencrypt.org with no https:// and no trailing dot. This value matches no "
            "Certificate Authority, so the record authorizes nobody, and with no other "
            f"{tag} record that does, the next certificate request or renewal is refused.",
            f"Replace the value with the domain name your Certificate Authority documents "
            f'for CAA, e.g. 0 {tag} "letsencrypt.org".',
        )

    resolver = _get_resolver()
    _queried = (domain or "").lower().rstrip(".")

    # RFC 8659 section 3: CAA is looked up on the name itself and then on each
    # parent. mail.example.com with no CAA of its own inherits example.com's
    # policy, so reporting "any CA in the world can issue" for the subdomain
    # is a false alarm.
    answers = None
    caa_source = None
    # NoAnswer and NXDOMAIN are real answers: no CAA published at that
    # level, so the walk continues up the tree. A SERVFAIL/NoNameservers
    # here means that level was never actually checked, so a walk that
    # completes without ever finding a record cannot say the whole tree
    # published nothing, since the level that failed might have.
    any_lookup_failed = False
    for _candidate in _caa_tree(domain):
        try:
            answers = resolver.resolve(_candidate, "CAA")
            caa_source = _candidate
            break
        except dns.resolver.NoAnswer:
            answers = None
            continue
        except dns.resolver.NXDOMAIN:
            answers = None
            if _candidate == _queried:
                _add_issue(
                    "error",
                    "Domain does not exist (NXDOMAIN)",
                    "The domain returned NXDOMAIN when querying for CAA records.",
                    "Verify the domain name is correct.",
                )
                break
            continue
        except dns.exception.DNSException:
            answers = None
            any_lookup_failed = True
            continue

    if answers is None and any_lookup_failed:
        result["lookup_failed"] = True

    result["caa_source"] = caa_source
    result["inherited"] = bool(caa_source) and caa_source != _queried

    if answers is not None:
        raw_records = []
        for rdata in answers:
            flags = rdata.flags
            # RFC 8659 section 4.1: the value is a string of octets, so a
            # byte that is not UTF-8 is possible (dnspython builds one from
            # "\255" in zone text). A strict decode raised and left the card
            # "Not checked"; the replacement character is graded below.
            tag = (rdata.tag.decode("utf-8", errors="replace")
                   if isinstance(rdata.tag, bytes) else str(rdata.tag))
            # RFC 8659 section 4.1: tag matching is case insensitive.
            tag_l = tag.lower()
            value = (rdata.value.decode("utf-8", errors="replace")
                     if isinstance(rdata.value, bytes) else str(rdata.value))
            raw_records.append({
                "flags": flags,
                "tag": tag,
                "value": value,
                "raw": f'{flags} {tag} "{value}"',
            })

            if tag_l == "issue":
                result["has_issue"] = True
                if value and value != ";":
                    # Extract CA name (strip any parameters after ;)
                    ca_name = value.split(";")[0].strip()
                    if ca_name and not _CAA_ISSUER_DOMAIN.match(ca_name):
                        _invalid_issuer(tag_l, ca_name)
                    elif ca_name:
                        result["authorized_cas"].append(ca_name)
            elif tag_l == "issuewild":
                result["has_issuewild"] = True
                if value and value != ";":
                    ca_name = value.split(";")[0].strip()
                    if ca_name and not _CAA_ISSUER_DOMAIN.match(ca_name):
                        _invalid_issuer(tag_l, ca_name)
                    elif ca_name:
                        result["wildcard_cas"].append(ca_name)
            elif tag_l == "iodef":
                # RFC 8659 section 4.4: iodef takes a URL, and the scheme
                # picks the reporting method. A bare address or hostname
                # names no method, so no report is sent.
                if "\ufffd" in value:
                    # Bytes that are not text cannot form a URL a CA can use.
                    result["invalid_iodef"].append(value)
                    _add_issue(
                        "warning",
                        f"CAA iodef value is not a valid URL: {value}",
                        "The iodef record's value holds bytes that are not text, so it is not "
                        "a URL a Certificate Authority can send a violation report to (RFC 8659 "
                        "section 4.4), and none arrives.",
                        f'Replace the iodef record with one that carries a plain URL, for example 0 iodef "mailto:security@{domain}".',
                    )
                elif value.strip().lower().startswith(("mailto:", "http:", "https:")):
                    result["has_iodef"] = True
                    result["iodef_destinations"].append(value)
                else:
                    result["invalid_iodef"].append(value)
                    _iodef_fix = (
                        f'0 iodef "mailto:{value.strip()}"'
                        if "@" in value and " " not in value.strip()
                        else f'0 iodef "mailto:security@{domain}"'
                    )
                    _add_issue(
                        "warning",
                        f"CAA iodef value is not a URL: {value}",
                        f"The iodef record's value is \"{value}\". RFC 8659 section 4.4 wants a URL "
                        "that starts with mailto:, http: or https:. Without one a Certificate "
                        "Authority has no way to send a violation report, so none arrives.",
                        f"Replace the iodef record with one that carries a URL, for example {_iodef_fix}.",
                    )

            # Check for unknown critical flags
            if flags & 0x80:  # Issuer Critical flag
                if tag_l not in ("issue", "issuewild", "iodef"):
                    result["unknown_critical_tags"].append(tag)
                    _add_issue(
                        "warning",
                        f"Unknown critical CAA tag: {tag}",
                        f"The tag '{tag}' has the critical flag set but is not a standard CAA tag. "
                        "CAs that do not understand this tag must refuse to issue certificates "
                        "(RFC 8659 section 4.1), whatever the issue records allow.",
                        f"Remove the {tag} record, or publish it with flag 0 instead of {flags}, unless "
                        "your Certificate Authority documents this tag. Standard tags are: issue, issuewild, iodef.",
                    )

        result["records"] = raw_records
        result["record_count"] = len(raw_records)

        # Validation checks
        if (result["has_issue"] and not result["authorized_cas"]
                and not any(i["tag"] == "issue" for i in result["invalid_issuers"])):
            # issue ";" means no CA is authorized -- intentional lockdown
            _add_issue(
                "info",
                "CAA restricts all certificate issuance (issue \";\")",
                "No Certificate Authority is authorized to issue certificates for this domain. "
                "This is a deliberate security lockdown. New certificate requests will be refused.",
                "If you need certificates issued, add a CAA issue record for your CA (e.g., letsencrypt.org).",
            )

        # RFC 8659 section 4: with no issue property in the set, any CA may
        # issue for the name itself. issuewild governs wildcards only, and
        # iodef restricts nothing, so a set without issue is not a
        # restriction on the bare domain, however many records it holds.
        # An unknown tag with the critical flag still bars every CA that does
        # not understand it (section 4.1), so "any CA may issue" would be
        # false for that set.
        _crit = result["unknown_critical_tags"]
        if not result["has_issue"] and _crit:
            _names = ", ".join(_crit)
            _one = len(_crit) == 1
            _limit = (f"The critical {_names} {'record' if _one else 'records'} still "
                      "limit" + ("s" if _one else "") + " issuance: a Certificate Authority "
                      f"that does not understand {'that tag' if _one else 'those tags'} "
                      "must refuse to issue (RFC 8659 section 4.1), and one that does is "
                      f"bound only by what {'the tag means' if _one else 'the tags mean'}.")
            if result["has_issuewild"]:
                _what = ("Only wildcard certificates are restricted by issuewild. No issue "
                         "property is published, so no Certificate Authority is named for "
                         "the domain itself or any name below it that is not a wildcard. "
                         + _limit)
            else:
                _what = ("No issue property is published, so no Certificate Authority is "
                         "named for the domain. " + _limit)
        elif not result["has_issue"]:
            if result["has_issuewild"]:
                _what = ("Only wildcard certificates are restricted. No issue property is "
                         "published, so any Certificate Authority may issue a certificate "
                         "for the domain itself and any name below it that is not a wildcard.")
            else:
                _what = ("No issuer is named, so any Certificate Authority may issue for the "
                         "domain. An iodef record only says where to report violations; it "
                         "restricts nothing.")
        if not result["has_issue"]:
            _add_issue(
                "warning",
                "CAA names no issuer (no issue property)",
                _what,
                f'Add an issue record for the CA you use, e.g. 0 issue "letsencrypt.org", '
                f'or 0 issue ";" if {domain} needs no certificates.',
            )

        if result["has_issue"] and not result["has_issuewild"]:
            _add_issue(
                "info",
                "No issuewild restriction",
                "CAA controls regular certificate issuance but does not separately restrict "
                "wildcard certificates. Wildcard issuance falls back to the issue tag. "
                "Adding issuewild gives you explicit control over wildcard certificates.",
                'Add a CAA record: 0 issuewild "yourca.com" or 0 issuewild ";" to block wildcard issuance.',
            )

        if result["has_issue"] and not result["has_iodef"] and not result["invalid_iodef"]:
            _add_issue(
                "info",
                "No CAA violation reporting (iodef)",
                "Without an iodef record, you will not be notified if a Certificate Authority "
                "receives a certificate request that violates your CAA policy.",
                f'Add a CAA record: 0 iodef "mailto:security@{domain}" to receive violation reports.',
            )

    if result["inherited"] and result["record_count"] > 0:
        _add_issue(
            "info",
            f"CAA policy inherited from {caa_source}",
            f"{domain} publishes no CAA records of its own. RFC 8659 section 3 "
            f"has the CA climb the name tree, so the CAA record set at "
            f"{caa_source} is the policy that governs certificate issuance for "
            f"{domain}.",
            f"Publish CAA at {domain} only if it needs a policy different from "
            f"the one at {caa_source}.",
        )

    # No CAA records found at all
    if result["record_count"] == 0:
        _add_issue(
            "warning",
            "No CAA records published",
            "Neither this domain nor any parent up to the registrable domain publishes "
            "CAA records, so any Certificate Authority in the world can issue "
            "TLS certificates for your domain. CAA lets you restrict issuance to "
            "only the CAs you actually use, reducing the risk of unauthorized certificates.",
            f'Add a CAA record: 0 issue "letsencrypt.org" (replace with your CA). '
            f'Add 0 iodef "mailto:security@{domain}" for violation alerts.',
        )

    # Set final status
    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"
    elif result["record_count"] > 0 and result["has_issue"]:
        result["status"] = "ok"

    # TTL comes off the answer already in hand. _lookup_ttl re-issued the
    # same query, and when the lookup above had failed it went back to the
    # same unresponsive nameservers for a second full resolver lifetime:
    # parkviewdental.com's nameservers drop CAA queries, and the repeat
    # pushed the CAA check past the Phase 2 batch budget.
    rrset = getattr(answers, "rrset", None) if answers is not None else None
    result["ttl"] = rrset.ttl if rrset is not None else None
    return result


def _raw_check_nameservers(domain: str) -> Dict[str, Any]:
    """Check nameserver configuration for redundancy and network diversity.

    Checks based on:
      - RFC 1034/1035 (DNS specification)
      - RFC 2182 (Selection and Operation of Secondary DNS Servers)
      - NIST SP 800-81-2 (Secure DNS Deployment Guide)
    """
    import ipaddress

    result: Dict[str, Any] = {
        "check": "Nameservers",
        "domain": domain,
        "nameservers": [],
        "ns_count": 0,
        "providers": [],
        "networks": [],
        "issues": [],
        "status": "ok",
    }

    def _add_issue(severity, issue, plain_english, fix):
        result["issues"].append({
            "severity": severity,
            "issue": issue,
            "plain_english": plain_english,
            "fix": fix,
        })

    resolver = _get_resolver()

    # Look up NS records
    try:
        ns_answers = resolver.resolve(domain, "NS")
    except dns.resolver.NoAnswer:
        # The name exists but has no NS records. That is a finding only at a
        # zone apex, which always has its own SOA. A name with no SOA of its
        # own (gouv.fr, an empty non-terminal inside .fr, or any ordinary
        # subdomain) lives in its parent's zone and uses the parent's
        # nameservers. None means the SOA query did not complete, and the
        # transformer falls back to the public suffix list.
        try:
            soa = resolver.resolve(domain, "SOA")
            # A CNAME is followed, so an alias whose target is an apex
            # answers too. Only an SOA owned by this name makes it an apex.
            owner = getattr(soa, "canonical_name", None)
            result["zone_apex"] = (
                owner is None
                or str(owner).rstrip(".").lower() == domain.rstrip(".").lower()
            )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            result["zone_apex"] = False
        except dns.exception.DNSException:
            result["zone_apex"] = None
        if result["zone_apex"] is False:
            return result
        _add_issue(
            "error",
            "No NS records found",
            "No nameserver records were returned for this domain. "
            "This is a fundamental DNS configuration issue.",
            "Configure NS records with your domain registrar.",
        )
        result["status"] = "error"
        return result
    except dns.resolver.NXDOMAIN:
        _add_issue(
            "error",
            "Domain does not exist (NXDOMAIN)",
            "The domain returned NXDOMAIN when querying for nameservers.",
            "Verify the domain name is correct.",
        )
        result["status"] = "error"
        return result
    except dns.exception.DNSException:
        # SERVFAIL, NoNameservers and a timeout mean the query never
        # completed, not that the domain has no nameservers. Downstream must
        # not report this as a missing-NS finding. NXDOMAIN and NoAnswer are
        # handled above and stay real findings; this is the catch-all for
        # everything else dnspython raises.
        result["lookup_failed"] = True
        # Fixed wording: dnspython's error text can name the resolver address.
        _add_issue(
            "error",
            "NS lookup failed",
            "Could not retrieve nameserver records. This may be a temporary DNS issue.",
            "Try again later. If persistent, check your DNS configuration.",
        )
        result["status"] = "error"
        return result

    ns_hostnames = []
    for rdata in ns_answers:
        ns_hostnames.append(str(rdata.target).rstrip("."))

    result["ns_count"] = len(ns_hostnames)

    # Authoritative response testing queries each NS directly for SOA.
    import time as _time

    def _probe_ns(ns_host: str):
        """A, AAAA and a direct SOA query for one nameserver, in that order.

        Returns (ns_info, auth_entry); auth_entry is None when no SOA answer
        came back.
        """
        ns_info: Dict[str, Any] = {
            "hostname": ns_host,
            "ipv4": [],
            "ipv6": [],
            "resolves": False,
        }
        # NXDOMAIN or an empty answer says the host has no address. Any
        # other failure (SERVFAIL, timeout) says nothing about the host, and
        # a failed lookup is not a finding (docs/decisions/2026-09-02), so
        # it must not read as a lame delegation.
        failed = False
        for qtype, key in (("A", "ipv4"), ("AAAA", "ipv6")):
            try:
                ns_info[key] = [str(r) for r in resolver.resolve(ns_host, qtype)]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                pass
            except dns.exception.DNSException:
                failed = True
        ns_info["resolves"] = bool(ns_info["ipv4"] or ns_info["ipv6"])
        if not ns_info["resolves"]:
            ns_info["lookup_failed"] = failed
            return ns_info, None

        # A nameserver whose every address is private, loopback or
        # link-local answers nobody outside its own network. It resolves,
        # but it is not a working nameserver for the internet.
        _routable = [ip for ip in ns_info["ipv4"] + ns_info["ipv6"]
                     if not _ns_address_unroutable(ip)]
        if not _routable:
            ns_info["unreachable"] = True
            return ns_info, None

        # Use the first reachable address for the query, IPv4 before IPv6
        ns_ip = _routable[0]
        if _is_private_ip(ns_ip):
            return ns_info, None
        try:
            soa_query = dns.message.make_query(domain, dns.rdatatype.SOA)
            soa_query.flags &= ~dns.flags.RD  # RD=0 for authoritative test
            t0 = _time.monotonic()
            response = dns.query.udp(soa_query, ns_ip, timeout=3)
            elapsed_ms = round((_time.monotonic() - t0) * 1000, 1)
        except (dns.exception.DNSException, OSError):
            # Query failed -- don't penalize, just skip
            ns_info["authoritative"] = None
            ns_info["soa_serial"] = None
            ns_info["response_time_ms"] = None
            return ns_info, None

        # Extract SOA serial from answer section
        soa_serial = None
        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.SOA:
                for rdata in rrset:
                    soa_serial = rdata.serial
                    break
                break
        is_authoritative = bool(response.flags & dns.flags.AA)
        ns_info["authoritative"] = is_authoritative
        ns_info["soa_serial"] = soa_serial
        ns_info["response_time_ms"] = elapsed_ms
        return ns_info, {
            "hostname": ns_host,
            "ip": ns_ip,
            "authoritative": is_authoritative,
            "soa_serial": soa_serial,
            "response_time_ms": elapsed_ms,
        }

    # One nameserver after another, each with a 3 s SOA timeout, was the
    # slowest part of this check. They run side by side on _probe_executor:
    # this check is itself a task on _shared_executor and may not submit
    # into it. Results come back in sorted order, so issues read the same
    # way on every run.
    probed = list(_probe_executor.map(_probe_ns, sorted(ns_hostnames)))
    ns_details = [info for info, _ in probed]

    # Networks are counted from the addresses the internet can reach: a
    # private address is not a second network path.
    networks_v4 = set()
    networks_v6 = set()
    # Each nameserver's own networks, both families, so the single-network
    # warning can ask whether every nameserver shares one.
    ns_networks: Dict[str, set] = {}
    for ns_info in ns_details:
        _own = ns_networks.setdefault(ns_info["hostname"], set())
        for ip_str in ns_info["ipv4"]:
            if _ns_address_unroutable(ip_str):
                continue
            try:
                _net = str(ipaddress.IPv4Network(f"{ip_str}/24", strict=False))
            except (ValueError, TypeError):
                continue
            networks_v4.add(_net)
            _own.add(_net)
        for ip_str in ns_info["ipv6"]:
            if _ns_address_unroutable(ip_str):
                continue
            try:
                _net = str(ipaddress.IPv6Network(f"{ip_str}/48", strict=False))
            except (ValueError, TypeError):
                continue
            networks_v6.add(_net)
            _own.add(_net)

    result["nameservers"] = ns_details
    result["networks"] = list(networks_v4)
    result["networks_v6"] = list(networks_v6)

    auth_results = []
    soa_serials = {}
    for ns_info, auth_entry in probed:
        if auth_entry is None:
            continue
        auth_results.append(auth_entry)
        if auth_entry["soa_serial"] is not None:
            soa_serials[ns_info["hostname"]] = auth_entry["soa_serial"]
        if not auth_entry["authoritative"]:
            _add_issue(
                "error",
                f"Lame delegation: {ns_info['hostname']} ({auth_entry['ip']}) is not authoritative",
                f"Nameserver {ns_info['hostname']} does not return the AA (Authoritative Answer) "
                "flag for this domain. It is listed as a nameserver but cannot authoritatively "
                "answer queries, which can cause intermittent resolution failures.",
                "Remove this nameserver from your NS records or configure it to serve this zone.",
            )

    result["auth_results"] = auth_results

    # Detect providers from NS hostnames
    PROVIDER_PATTERNS = {
        "awsdns": "Amazon Route 53",
        "cloudflare": "Cloudflare",
        "google": "Google Cloud DNS",
        "azure-dns": "Azure DNS",
        "digitalocean": "DigitalOcean",
        "linode": "Linode/Akamai",
        "ns.dnsimple": "DNSimple",
        "nsone": "NS1 (IBM)",
        "dynect": "Dyn/Oracle",
        "ultradns": "UltraDNS/Neustar",
        "domaincontrol": "GoDaddy",
        "registrar-servers": "Namecheap",
        "hetzner": "Hetzner",
        "ovh": "OVH",
        "vultr": "Vultr",
    }

    detected_providers = set()
    for ns_info in ns_details:
        host_lower = ns_info["hostname"].lower()
        for pattern, provider in PROVIDER_PATTERNS.items():
            if pattern in host_lower:
                detected_providers.add(provider)
                break

    # Check SOA serial consistency within each DNS provider. Providers that
    # serve the same zone side by side (github.com on Route 53 and NS1)
    # usually each keep their own serial: the operator pushes the zone to each
    # one through its API, and nothing is transferred by AXFR. A difference
    # across providers says nothing about zone transfers. A difference
    # between two nameservers of the same provider still does.
    def _ns_group(host):
        host_lower = host.lower()
        org = _get_org_domain(host_lower) or host_lower
        # A provider name counts only inside the registrable domain, so a
        # vanity host such as ns1.google.example-dns.net stays with
        # example-dns.net instead of joining the Google group. A pattern with
        # a dot in it spans labels and is read against the whole host.
        for pattern, provider in PROVIDER_PATTERNS.items():
            if pattern in (host_lower if "." in pattern else org):
                return provider
        return org

    serials_by_group: Dict[Any, Dict[Any, Any]] = {}
    for host, serial in soa_serials.items():
        serials_by_group.setdefault(_ns_group(host), {})[host] = serial
    mismatched = {g: hs for g, hs in serials_by_group.items()
                  if len(set(hs.values())) > 1}
    unique_serials = set(soa_serials.values())
    if mismatched:
        mismatched_serials = {h: s for hs in mismatched.values() for h, s in hs.items()}
        n_serials = len(set(mismatched_serials.values()))
        serial_detail = ", ".join(f"{h}: {s}" for h, s in sorted(mismatched_serials.items()))
        _add_issue(
            "warning",
            f"SOA serial mismatch across nameservers ({n_serials} different serials)",
            f"Nameservers are returning different SOA serial numbers ({serial_detail}). "
            "This usually means zone transfers are delayed or failing, so some nameservers "
            "are serving stale data.",
            "Check zone transfer (AXFR/IXFR) configuration and ensure all secondaries are in sync.",
        )
    result["soa_serials_consistent"] = not mismatched
    result["soa_serial"] = next(iter(unique_serials)) if len(unique_serials) == 1 else None

    result["providers"] = sorted(detected_providers)

    # Validation checks

    # 1. Minimum nameserver count (RFC 1034 recommends at least 2)
    if result["ns_count"] < 2:
        _add_issue(
            "error",
            "Only one nameserver configured",
            "A single nameserver is a single point of failure. If it goes down, "
            "the domain stops resolving once cached answers expire. "
            "RFC 1034 requires at least two nameservers.",
            "Add at least one secondary nameserver, preferably on a different network.",
        )
    # Two nameservers is standard and fine. No need to flag it.

    # 2. Unresolvable nameservers (lame delegation)
    lame_ns = [ns for ns in ns_details
               if not ns["resolves"] and not ns.get("lookup_failed")]
    if lame_ns:
        lame_names = ", ".join(ns["hostname"] for ns in lame_ns)
        _add_issue(
            "error",
            f"Lame delegation: {len(lame_ns)} nameserver{'s' if len(lame_ns) != 1 else ''} do{'es' if len(lame_ns) == 1 else ''} not resolve",
            f"The following nameserver{'s' if len(lame_ns) != 1 else ''} cannot be reached: {lame_names}. "
            "A nameserver that doesn't resolve is useless for redundancy and can cause "
            "intermittent DNS failures as clients randomly select it.",
            "Remove the lame nameserver records or fix their DNS entries.",
        )

    # 2b. Nameservers that resolve only to addresses the internet cannot reach
    unreachable_ns = [ns for ns in ns_details if ns.get("unreachable")]
    if unreachable_ns:
        _n = len(unreachable_ns)
        _listed = ", ".join(
            f"{ns['hostname']} ({', '.join(ns['ipv4'] + ns['ipv6'])})" for ns in unreachable_ns
        )
        _left = sum(1 for ns in ns_details if ns["resolves"] and not ns.get("unreachable"))
        _add_issue(
            "error",
            f"{_n} nameserver{'s' if _n != 1 else ''} at a private address, unreachable from the internet",
            f"{'These nameservers resolve' if _n != 1 else 'This nameserver resolves'} only to "
            f"private, loopback or link-local addresses: {_listed}. Nothing on the internet can "
            f"reach such an address, so resolvers that pick {'one of them' if _n != 1 else 'it'} "
            f"time out and retry elsewhere, and the domain has {_left} working "
            f"nameserver{'s' if _left != 1 else ''}, not {result['ns_count']}.",
            f"Point {'these nameservers' if _n != 1 else 'this nameserver'} at a public address, "
            f"or remove {'them' if _n != 1 else 'it'} from the NS records here and at the registrar.",
        )

    # 3. Network diversity check. One block is a warning only when every
    # reachable nameserver has an address in it, counting IPv4 and IPv6
    # together: an IPv4-only and an IPv6-only nameserver share no block,
    # though each family on its own has one network.
    resolving_ns = [ns for ns in ns_details if ns["resolves"] and not ns.get("unreachable")]
    _shared = (set.intersection(*(ns_networks.get(ns["hostname"], set()) for ns in resolving_ns))
               if resolving_ns else set())
    _shared_v4 = any("." in n for n in _shared)
    if len(resolving_ns) < 2 or not _shared:
        pass
    elif _shared_v4:
        _add_issue(
            "warning",
            "All nameservers on the same /24 network",
            "All nameservers resolve to IP addresses within the same network block. "
            "A network outage, routing issue, or datacenter failure could take down "
            "all nameservers simultaneously.",
            "Use nameservers on different networks, ideally from different providers.",
        )
    elif not networks_v4:
        _add_issue(
            "warning",
            "All nameservers on the same IPv6 /48 network",
            "All nameservers have IPv6 addresses only, and all of them sit in the same /48 "
            "network block. A network outage, routing issue, or datacenter failure could take "
            "down all nameservers simultaneously.",
            "Use nameservers on different networks, ideally from different providers.",
        )

    # 4. Provider diversity
    if len(detected_providers) == 1 and result["ns_count"] >= 2:
        provider = list(detected_providers)[0]
        _add_issue(
            "info",
            f"All nameservers with a single provider ({provider})",
            f"All nameservers are hosted by {provider}. While this provider likely has "
            "internal redundancy, using a secondary DNS provider eliminates the risk "
            "of a provider-wide outage affecting your domain.",
            "Consider adding a secondary DNS provider.",
        )

    # 5. IPv6 support
    has_ipv6 = any(ns["ipv6"] for ns in ns_details)
    if not has_ipv6:
        _add_issue(
            "info",
            "No IPv6-enabled nameservers (no AAAA records)",
            "None of your nameservers have IPv6 addresses. IPv6-only resolvers "
            "cannot reach them directly.",
            "Ask your DNS provider about IPv6 support for nameservers.",
        )

    # Set final status
    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"

    result["ttl"] = _lookup_ttl(domain, "NS")
    return result


def _raw_check_dane(domain: str, raw_results: Dict[str, Any]) -> Dict[str, Any]:
    """Check DANE TLSA records for each MX host.

    DANE (RFC 7672) lets sending MTAs verify a mail server's TLS certificate
    via DNS by publishing TLSA records at _25._tcp.<mx-host>.  DANE requires
    DNSSEC to be meaningful — without it the TLSA records can be spoofed.

    This is a DNS-only check (no STARTTLS connections).
    """
    USAGE_NAMES = {
        0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE",
    }
    SELECTOR_NAMES = {0: "Full cert", 1: "SPKI"}
    MATCHING_NAMES = {0: "Exact", 1: "SHA-256", 2: "SHA-512"}

    result: Dict[str, Any] = {
        "check": "DANE",
        "domain": domain,
        "has_tlsa": False,
        "dnssec_validated": False,
        "mx_hosts_checked": 0,
        "mx_hosts_with_tlsa": 0,
        "tlsa_records": [],
        "issues": [],
        "status": "ok",
    }

    def _add_issue(severity, issue, plain_english, fix):
        result["issues"].append({
            "severity": severity, "issue": issue,
            "plain_english": plain_english, "fix": fix,
        })

    # Get MX hosts from earlier check
    raw_mx = raw_results.get("mx", {})
    mx_details = raw_mx.get("mx_details", [])
    mx_hosts = [d["hostname"] for d in mx_details if d.get("hostname") and d.get("resolved")]
    # TLSA records live at the MX host (RFC 7672 section 3), so whoever
    # operates that host decides whether the domain owner can publish them at
    # all. The MX card already identifies the operator; DANE reads the same
    # answer rather than matching hostnames a second time.
    result["mx_providers"] = sorted(
        {d["provider"] for d in mx_details if d.get("provider")}
    )
    result["mx_hostnames"] = [
        d.get("hostname", "") for d in mx_details if d.get("hostname")
    ]
    # Per host, in MX order, so the card can tell a domain whose every MX
    # host is the provider's from one that lists its own host beside them.
    result["mx_host_providers"] = [
        d.get("provider") or "" for d in mx_details if d.get("hostname")
    ]
    # An MX lookup that never completed leaves mx_hosts empty for a reason that
    # is not "this domain has no MX hosts". DANE is keyed entirely on that list,
    # so the distinction has to travel with it.
    if raw_mx.get("status") == "unavailable":
        result["mx_unavailable"] = True
        result["lookup_target"] = raw_mx.get("lookup_target") or domain
    if not mx_hosts:
        # Fall back to raw records list
        for rec in raw_mx.get("records", []):
            parts = rec.strip().split()
            if len(parts) >= 2:
                host = parts[-1].rstrip(".")
                if host:
                    mx_hosts.append(host)

    if not mx_hosts:
        result["status"] = "ok"
        return result

    # DNSSEC status. run_full_audit hoists the DNSSEC check ahead of the Phase 2
    # batch precisely so this is already here; the fallback covers a caller that
    # did not.
    #
    # dnssec_validated is three-state, not a boolean. The hoist records a stub
    # carrying lookup_failed when the DNSSEC check times out or raises, and
    # reading that stub's has_dnssec=False as a fact told a signed domain with
    # working DANE to "enable DNSSEC", off the back of one slow DNSKEY query.
    # None means the audit does not know, and every claim below is suppressed.
    raw_dnssec = raw_results.get("dnssec")
    if raw_dnssec is None:
        raw_dnssec = _raw_check_dnssec(domain)
    if raw_dnssec.get("lookup_failed") or raw_dnssec.get("dnssec_state") == "bogus":
        # Bogus: has_dnssec is False because the DNSKEY query failed, which
        # is not the zone being unsigned.
        dnssec_ok = None
    else:
        dnssec_ok = (
            raw_dnssec.get("has_dnssec", False)
            # The AD flag stands in for a DS record the direct queries could
            # not fetch, the way the DNSSEC card reads it.
            and (raw_dnssec.get("has_ds", False)
                 or raw_dnssec.get("validated_by_resolver", False))
            and raw_dnssec.get("chain_valid") is not False
        )
    result["dnssec_validated"] = dnssec_ok
    # dnssec_ok collapses "no DNSSEC at all" and "signed but no DS at the
    # parent" to the same False, so DANE told an operator with a published
    # DNSKEY and no DS record to "enable DNSSEC", a step already done.
    # dnssec_state carries which one it actually was.
    result["dnssec_state"] = raw_dnssec.get("dnssec_state")

    resolver = _get_dnssec_resolver()
    result["mx_hosts_checked"] = len(mx_hosts)

    for mx_host in mx_hosts:
        query_name = f"_25._tcp.{mx_host}"
        host_result = {
            "mx_host": mx_host,
            "query_name": query_name,
            "found": False,
            "validated": False,
            "records": [],
            "error": None,
        }

        try:
            answers = resolver.resolve(query_name, "TLSA")
            # RFC 7672 section 2.2.1: the TLSA RRset that must validate is this
            # one, in the MX host's zone, whatever the audited domain's own
            # DNSSEC state. The AD flag on this answer says whether it did,
            # read the way the DNSKEY check reads it.
            _resp = getattr(answers, "response", None)
            host_result["validated"] = bool(
                _resp is not None and _resp.flags & dns.flags.AD)
            for rdata in answers:
                usage = rdata.usage
                selector = rdata.selector
                mtype = rdata.mtype
                cert_data = rdata.cert.hex()

                rec_info = {
                    "usage": usage,
                    "usage_name": USAGE_NAMES.get(usage, f"Unknown ({usage})"),
                    "selector": selector,
                    "selector_name": SELECTOR_NAMES.get(selector, f"Unknown ({selector})"),
                    "matching_type": mtype,
                    "matching_type_name": MATCHING_NAMES.get(mtype, f"Unknown ({mtype})"),
                    "cert_data_short": cert_data[:16] + "..." if len(cert_data) > 16 else cert_data,
                    "raw": f"{usage} {selector} {mtype} {cert_data[:64]}...",
                }
                # RFC 6698 section 4.1: a usage, selector or matching type
                # the client does not understand, or malformed comparison
                # data, makes the record unusable. A digest of the wrong
                # length can never match a certificate.
                problems = []
                if usage not in USAGE_NAMES:
                    problems.append(f"certificate usage {usage} is not one senders understand")
                if selector not in SELECTOR_NAMES:
                    problems.append(f"selector {selector} is not one senders understand")
                if mtype not in MATCHING_NAMES:
                    problems.append(f"matching type {mtype} is not one senders understand")
                else:
                    _want = {1: 32, 2: 64}.get(mtype)
                    _got = len(rdata.cert)
                    if _want and _got != _want:
                        problems.append(
                            f"a {MATCHING_NAMES[mtype]} digest is {_want} bytes and "
                            f"this one is {_got}")
                    elif not _got:
                        problems.append("the certificate data is empty")
                rec_info["malformed"] = "; ".join(problems) or None
                # RFC 7672 section 3.1.3: SMTP clients may treat the PKIX
                # usages as unusable, so they do not count as protection.
                rec_info["usable"] = not problems and usage in (2, 3)
                host_result["records"].append(rec_info)
                if problems:
                    _add_issue(
                        "error",
                        f"Unusable TLSA record on {mx_host}",
                        f"A TLSA record at {query_name} ({usage} {selector} {mtype}) cannot "
                        f"be used: {rec_info['malformed']}. RFC 6698 section 4.1 has senders "
                        "treat such a record as unusable, so it can never match the mail "
                        "server's certificate.",
                        f"Replace the TLSA record for {mx_host} with a correct one. The usual "
                        "form is usage 3 (DANE-EE), selector 1 (SPKI), matching type 1 "
                        "(SHA-256), followed by the 32-byte SHA-256 digest of the server's "
                        "public key.",
                    )

                # Per-record warnings
                if usage in (0, 1):
                    _add_issue(
                        "warning",
                        f"PKIX usage ({USAGE_NAMES[usage]}) on {mx_host}",
                        f"TLSA usage {usage} ({USAGE_NAMES[usage]}) relies on the CA PKI system. "
                        "RFC 7672 recommends usage 2 (DANE-TA) or 3 (DANE-EE) for SMTP, "
                        "and section 3.1.3 lets a sending server treat this record as unusable.",
                        f"Change the TLSA record for {mx_host} to usage 3 (DANE-EE) with selector 1 (SPKI).",
                    )
                if mtype == 0:
                    _add_issue(
                        "warning",
                        f"Full certificate matching (matching type 0) on {mx_host}",
                        "Matching type 0 stores the full certificate data. "
                        "SHA-256 (type 1) or SHA-512 (type 2) are preferred for smaller records and easier rotation.",
                        f"Use matching type 1 (SHA-256) for the TLSA record on {mx_host}.",
                    )

            if host_result["records"]:
                host_result["found"] = True
                host_result["usable"] = any(r["usable"] for r in host_result["records"])
                result["has_tlsa"] = True
                result["mx_hosts_with_tlsa"] += 1

        except dns.resolver.NoAnswer:
            pass  # No TLSA — not an error per se
        except dns.resolver.NXDOMAIN:
            pass  # No TLSA
        except dns.resolver.LifetimeTimeout:
            host_result["error"] = "Query timed out"
        except dns.exception.DNSException:
            # Fixed wording: dnspython's error text can name the resolver address.
            host_result["error"] = "Query failed"

        result["tlsa_records"].append(host_result)

    # TLSA that does not validate, per MX host. The audited domain's DNSSEC
    # used to decide this, which told an unsigned domain on a signed provider
    # that senders ignore valid TLSA, and a signed domain on an unsigned MX
    # host that its chain was valid.
    for hr in result["tlsa_records"]:
        if hr["found"] and not hr["validated"]:
            _add_issue(
                "warning",
                f"TLSA not DNSSEC validated on {hr['mx_host']}",
                "The TLSA answer for this MX host did not validate under DNSSEC. Senders "
                "that implement RFC 7672 ignore TLSA records that do not validate, so DANE "
                "does not protect mail to this host.",
                f"Sign the zone that holds {hr['mx_host']} with DNSSEC, or ask its operator to.",
            )

    # A TLSA query that did not complete says nothing about that host, so it
    # is neither covered nor missing: listed as not checked, and left out of
    # the coverage ratio and the fix.
    result["mx_hosts_unchecked"] = [
        h["mx_host"] for h in result["tlsa_records"] if not h["found"] and h["error"]]
    _answered = result["mx_hosts_checked"] - len(result["mx_hosts_unchecked"])

    # Mixed coverage warning
    missing = [h["mx_host"] for h in result["tlsa_records"]
               if not h["found"] and not h["error"]]
    if result["has_tlsa"] and missing:
        _add_issue(
            "warning",
            f"DANE not configured on all MX hosts ({result['mx_hosts_with_tlsa']}/{_answered})",
            f"Some MX hosts have TLSA records but others do not: {', '.join(missing)}. "
            "Sending MTAs may fall back to opportunistic TLS for those hosts.",
            f"Add TLSA records for: {', '.join(missing)}",
        )

    # Set final status
    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"

    return result


# ============================================================
# Certificate Transparency (crt.sh)
# ============================================================

def _raw_check_ct(domain: str, raw_results: Dict[str, Any]) -> Dict[str, Any]:
    """CT check with 24-hour caching and stale-cache fallback on timeout.

    A timeout is remembered for CT_TIMEOUT_CACHE_TTL and served as
    unavailable_reason "timeout_cached" without asking crt.sh again. A real
    past result still wins over it.
    """
    cached = _get_cached_ct(domain)
    if cached is not None:
        return cached

    timed_out = _get_cached_ct_timeout(domain)
    if timed_out is not None:
        stale = _get_stale_ct(domain)
        return stale if stale is not None else timed_out

    result = _raw_check_ct_uncached(domain, raw_results)

    if result.get("unavailable_reason") == "timeout":
        _set_cached_ct_timeout(domain, result)

    # On failure, try returning stale cache
    if result.get("unavailable_reason") in ("timeout", "request_error"):
        stale = _get_stale_ct(domain)
        if stale is not None:
            return stale
        return result

    _set_cached_ct(domain, result)
    return result


def retry_ct_card(domain: str) -> Dict[str, Any]:
    """The Certificate Transparency card alone, asked again (2026-10-25).

    The page calls this through /api/ct when an audit's card came back Not
    checked. It asks crt.sh and Cert Spotter again even inside the timeout
    memory, which would only replay the failure, but serves a real cached
    result first. CAA is read so the card can still compare certificates
    with the CAs the domain allows.
    """
    # CAA is read on every call, a cached certificate list included: the
    # list is kept for a day and the CAA record may have changed since.
    try:
        caa = _raw_check_caa(domain)
    except Exception:
        caa = {}
    raw = _get_cached_ct(domain)
    if raw is None:
        raw = _raw_check_ct_uncached(domain, {"caa": caa})
        if not raw.get("unavailable_reason"):
            _set_cached_ct(domain, raw)
            with _ct_cache_lock:
                _ct_timeout_cache.pop(domain, None)
    raw = _ct_compare_with_caa(raw, caa)
    card = transform_ct(raw, domain)
    attach_what_this_is([card])
    return card


def _parse_ct_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse a crt.sh not_before/not_after string into an aware datetime."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(
            value.replace("T", " ").split(".")[0]
        ).replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        return None


# Days left at which a certificate with no successor in the logs is flagged.
# ACME clients renew with about a third of the lifetime left, 30 days on a
# 90-day certificate and 15 on a 45-day one, so a 30-day window caught
# healthy automation mid-cycle on most domains.
CT_EXPIRING_DAYS = 10


def _ct_names(cert: Dict[str, Any]) -> Set[str]:
    """The lowercased names a CT row covers: its SANs, or its CN if none."""
    names = {n.strip().lower() for n in (cert.get("name_value") or "").split("\n")}
    names.discard("")
    if not names and cert.get("common_name"):
        names.add(cert["common_name"].strip().lower())
    return names


def _ct_name_covered(name: str, names: Set[str]) -> bool:
    """True when name is in names, directly or under a one-label wildcard."""
    if name in names:
        return True
    head, _, parent = name.partition(".")
    return bool(parent) and not head.startswith("*") and f"*.{parent}" in names


def _ct_renewed(cert: Dict[str, Any], not_after: datetime,
                later: List[Tuple[datetime, Set[str]]]) -> bool:
    """True when every name on cert is covered by a certificate in later
    that expires after it.

    CT logs keep every certificate ever issued, so the one a renewal replaced
    stays listed until it runs out. Without this, a domain whose renewals all
    work was told its certificates were expiring.
    """
    names = _ct_names(cert)
    if not names:
        return False
    return all(
        any(end > not_after and _ct_name_covered(name, covered) for end, covered in later)
        for name in names
    )


# CAA issuer domains and the certificate issuer names each one covers. A CA
# is named in CAA by a domain (RFC 8659 section 4.2) and in a certificate by
# an Organization and a CN, and the two share no text for most current
# intermediates (letsencrypt.org issues as "O=Let's Encrypt, CN=R11"), so the
# comparison needs this table. Each entry: (CAA issuer domains, lowercase
# markers looked for in the certificate's issuer DN).
_CT_CA_GROUPS: List[Tuple[frozenset, Tuple[str, ...]]] = [
    (frozenset({"letsencrypt.org"}),
     ("let's encrypt", "internet security research group")),
    (frozenset({"pki.goog"}), ("google trust services",)),
    (frozenset({"sectigo.com", "comodoca.com", "comodo.com", "usertrust.com",
                "trust-provider.com"}),
     ("sectigo", "comodo", "usertrust", "zerossl")),
    (frozenset({"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com",
                "aws.amazon.com"}),
     ("amazon",)),
    (frozenset({"digicert.com", "www.digicert.com", "digicert.ne.jp",
                "cybertrust.ne.jp", "symantec.com", "thawte.com", "geotrust.com",
                "rapidssl.com", "quovadisglobal.com", "digitalcertvalidation.com"}),
     ("digicert", "geotrust", "thawte", "rapidssl", "quovadis")),
    (frozenset({"godaddy.com", "starfieldtech.com"}),
     ("godaddy", "go daddy", "starfield")),
    (frozenset({"globalsign.com"}), ("globalsign", "alphassl")),
    (frozenset({"entrust.net", "affirmtrust.com"}), ("entrust", "affirmtrust")),
    (frozenset({"buypass.com", "buypass.no"}), ("buypass",)),
    (frozenset({"ssl.com"}), ("ssl.com", "ssl corp")),
    (frozenset({"certum.pl"}), ("certum", "asseco", "unizeto")),
    (frozenset({"microsoft.com"}), ("microsoft",)),
    (frozenset({"identrust.com"}), ("identrust",)),
    (frozenset({"actalis.it"}), ("actalis",)),
    (frozenset({"harica.gr"}), ("harica", "hellenic academic")),
]


def _ct_issuer_group(issuer_dn: str) -> Optional[int]:
    """Index in _CT_CA_GROUPS of the CA a certificate issuer DN belongs to."""
    dn = (issuer_dn or "").lower()
    for idx, (_domains, markers) in enumerate(_CT_CA_GROUPS):
        if any(m in dn for m in markers):
            return idx
    return None


def _ct_caa_group(caa_domain: str) -> Optional[int]:
    """Index in _CT_CA_GROUPS of the CA a CAA issuer domain names."""
    for idx, (domains, _markers) in enumerate(_CT_CA_GROUPS):
        if caa_domain in domains:
            return idx
    return None


def _ct_compare_with_caa(ct: Dict[str, Any], raw_caa: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The CT result with its issuers held against the CAs CAA allows.

    Returns a copy, so a cached CT result is never changed, and replaces any
    earlier comparison: the certificate list is cached for a day, while the
    CAA record it is compared with is read on every audit.

    An issuer is a mismatch only when this audit knows which CA it is, knows
    every CA the record names, and the two do not meet. A pair it cannot
    place either way is reported as not matched, never as a mismatch.
    """
    if not isinstance(ct, dict) or ct.get("unavailable_reason") or ct.get("status") == "unavailable":
        return ct
    result = dict(ct)
    issues = [i for i in (ct.get("issues") or []) if not i.get("caa_comparison")]
    mismatches: List[Dict[str, Any]] = []
    unmatched: List[Dict[str, Any]] = []

    raw_caa = raw_caa if isinstance(raw_caa, dict) else {}
    # issuewild governs wildcard certificates (RFC 8659 section 4.3), and the
    # issuer list here does not say which certificates were wildcards, so a
    # CA named in either property counts as allowed.
    allowed: List[str] = []
    if not raw_caa.get("lookup_failed"):
        for ca in list(raw_caa.get("authorized_cas") or []) + list(raw_caa.get("wildcard_cas") or []):
            ca = str(ca).lower().strip().strip('"').rstrip(".")
            if ca and ca not in allowed:
                allowed.append(ca)

    issuer_dns = result.get("issuer_dns") or {}
    if allowed:
        allowed_groups = {_ct_caa_group(ca) for ca in allowed}
        every_caa_known = None not in allowed_groups
        for issuer_info in result.get("issuers") or []:
            name = issuer_info.get("name") or ""
            dn = (issuer_dns.get(name) or name).lower()
            group = _ct_issuer_group(dn)
            matched = group is not None and group in allowed_groups
            if not matched:
                for ca in allowed:
                    # The CAA domain itself, or its registrable label, in
                    # the issuer's name: digicert.com and "DigiCert Inc".
                    labels = ca.split(".")
                    label = labels[-2] if len(labels) >= 2 else labels[0]
                    if ca in dn or (len(label) >= 4 and label in dn):
                        matched = True
                        break
            if matched:
                continue
            entry = {"cert_issuer": name, "caa_allows": list(allowed)}
            if group is not None and every_caa_known:
                mismatches.append(entry)
            else:
                unmatched.append(entry)

    caa_issues = []
    for mm in mismatches:
        caa_issues.append({
            "severity": "warning",
            "issue": f"Certificate from {mm['cert_issuer']} not in CAA",
            "plain_english": (
                f"CT logs show certificates issued by {mm['cert_issuer']}, but CAA only allows: "
                f"{', '.join(mm['caa_allows'])}. "
                "These may be older certs issued before CAA was configured, or certs for a "
                "subdomain that publishes its own CAA record."
            ),
            "fix": "Verify these certificates are expected. Update CAA to include this issuer or revoke unauthorized certs.",
            "caa_comparison": True,
        })
    for um in unmatched:
        caa_issues.append({
            "severity": "info",
            "issue": f"Could not match {um['cert_issuer']} to a CAA entry",
            "plain_english": (
                f"CT logs show certificates issued by {um['cert_issuer']}. This audit cannot tell "
                f"whether that issuer belongs to a CA the CAA record allows "
                f"({', '.join(um['caa_allows'])}), so it was not compared. Check it by hand."
            ),
            "fix": None,
            "caa_comparison": True,
        })

    result["caa_mismatches"] = mismatches
    result["caa_unmatched"] = unmatched
    result["issues"] = caa_issues + issues
    if any(i.get("severity") == "warning" for i in result["issues"]):
        result["status"] = "warning"
    elif result.get("status") == "warning":
        # The warning came from a comparison that no longer holds.
        result["status"] = "ok" if result.get("active_certs") else "info"
    return result


def _raw_check_ct_uncached(domain: str, raw_results: Dict[str, Any]) -> Dict[str, Any]:
    """Query crt.sh for Certificate Transparency logs and analyze findings.

    Surfaces:
      - CAA enforcement mismatches (certs from unauthorized CAs)
      - Wildcard certificate inventory
      - Expiring/expired certificates
      - Subdomain discovery via SAN fields
      - Certificate sprawl (too many CAs)
    """
    import requests
    import http_tls

    result: Dict[str, Any] = {
        "check": "Certificate Transparency",
        "domain": domain,
        "total_certs": 0,
        "active_certs": 0,
        "issuers": [],
        "wildcards": [],
        "expiring_soon": [],
        "expired_recent": [],
        "subdomains_found": [],
        "caa_mismatches": [],
        "issues": [],
        "status": "info",
        # Which log index answered: "crt.sh", or "Cert Spotter" when crt.sh
        # did not (2026-10-25). The card names it.
        "source": None,
        # True when the source returned only the first page of a longer
        # list: the counts are a floor and expiry is not judged.
        "partial": False,
    }

    def _add_issue(severity, issue, plain_english, fix=None):
        result["issues"].append({
            "severity": severity,
            "issue": issue,
            "plain_english": plain_english,
            "fix": fix,
        })

    spotter_failure = None

    def _from_cert_spotter():
        """The same certificates from SSLMate's Cert Spotter, in crt.sh's
        field names, or None when it does not answer (429 included).

        Cert Spotter pages its answer, oldest issuance first, and wants an
        `after` cursor (the last id seen) for each later page; an empty page
        is the end of the list (sslmate.com/help/reference/ct_search_api_v1).
        Up to CT_SPOTTER_MAX_PAGES pages are read inside CT_SPOTTER_BUDGET_S.
        When the reads stop before an empty page the list is marked partial,
        so the card says how many certificates were checked instead of
        reporting a full inventory.
        On failure `spotter_failure` records why: "timeout" or "request_error".
        """
        nonlocal spotter_failure
        deadline = time.monotonic() + CT_SPOTTER_BUDGET_S
        rows: List[Dict[str, Any]] = []
        after = None
        for page in range(CT_SPOTTER_MAX_PAGES):
            remaining = deadline - time.monotonic()
            if page and remaining < 1:
                result["partial"] = True
                break
            params = [("domain", domain), ("include_subdomains", "true"),
                      ("expand", "dns_names"), ("expand", "issuer")]
            if after:
                params.append(("after", after))
            try:
                r = http_tls.get(
                    "https://api.certspotter.com/v1/issuances",
                    params=params,
                    # Cert Spotter usually answers in under a second; four
                    # keeps the fallback from stretching a slow audit much
                    # past crt.sh. Later pages get what is left of the budget.
                    timeout=(3, 4 if not page else max(1, min(4, remaining))),
                    headers={"User-Agent": "dns-audit.com/1.0"},
                    allow_redirects=False,
                )
                if r.status_code != 200 or len(r.content) > 10 * 1024 * 1024:
                    raise ValueError("Cert Spotter gave no usable page")
                chunk = r.json()
                if not isinstance(chunk, list):
                    raise ValueError("Cert Spotter gave no list")
            except requests.exceptions.Timeout:
                spotter_failure = "timeout"
                chunk = None
            except (requests.exceptions.RequestException, ValueError):
                spotter_failure = "request_error"
                chunk = None
            if chunk is None:
                if not rows:
                    return None
                # A later page failed: keep the certificates read so far.
                spotter_failure = None
                result["partial"] = True
                break
            # The only end of the list Cert Spotter documents is an empty
            # page. Its docs name no Link header or count, so a page with rows
            # means more may follow and the next one has to be asked for.
            if not chunk:
                break
            rows.extend(chunk)
            after = chunk[-1].get("id") if isinstance(chunk[-1], dict) else None
            if not after or page == CT_SPOTTER_MAX_PAGES - 1:
                result["partial"] = True
                break
        out = []
        for row in rows:
            names = row.get("dns_names") or []
            out.append({
                # One certificate, one row: the certificate's hash stands in
                # for crt.sh's serial in the dedupe below.
                "serial_number": row.get("cert_sha256") or row.get("tbs_sha256"),
                "issuer_name": (row.get("issuer") or {}).get("name", "Unknown"),
                "common_name": names[0] if names else "",
                "name_value": "\n".join(names),
                "not_before": row.get("not_before"),
                "not_after": row.get("not_after"),
            })
        return out

    # Query crt.sh, then Cert Spotter when crt.sh does not answer.
    crt_failure = None
    try:
        resp = http_tls.get(
            "https://crt.sh/",
            # exclude=expired keeps a domain with a long certificate history
            # from burying every currently-valid cert under thousands of
            # expired rows before the 200-cert cap below ever sees them.
            # deduplicate=Y drops the precertificate twin of each leaf, which
            # the serial dedupe below would strip anyway, so the response is
            # about half the size.
            params={"q": f"%.{domain}", "output": "json", "exclude": "expired",
                    "deduplicate": "Y"},
            # Three seconds to connect, five to read. A query crt.sh has not
            # answered in five seconds it has not answered in ten either, and
            # Phase 2 waits for its slowest check.
            timeout=(3, 5),
            headers={"User-Agent": "dns-audit.com/1.0"},
            allow_redirects=False,
        )
        resp.raise_for_status()
        if len(resp.content) > 10 * 1024 * 1024:  # 10 MB hard limit
            result["status"] = "unavailable"
            result["unavailable_reason"] = "response_too_large"
            _add_issue(
                "warning",
                "crt.sh response too large to process",
                "The Certificate Transparency log query returned too much data to process. "
                "This domain likely has a very large number of certificates.",
            )
            return result
        elif not resp.text or not resp.text.strip():
            certs = []
        else:
            certs = resp.json()
    except requests.exceptions.Timeout:
        crt_failure = "timeout"
    except (requests.exceptions.RequestException, ValueError):
        crt_failure = "request_error"
    if crt_failure:
        certs = _from_cert_spotter()
        if certs is None:
            _add_issue("warning", "CT data temporarily unavailable",
                       "Neither certificate log service (crt.sh, Cert Spotter) answered, so "
                       "this check is incomplete. The other checks are unaffected.")
            result["status"] = "warning"
            # "timeout" means both services timed out. When Cert Spotter failed
            # some other way (429, bad JSON) the honest reason is the generic
            # one, so the card does not claim neither answered in time.
            result["unavailable_reason"] = (
                "timeout" if crt_failure == "timeout" and spotter_failure == "timeout"
                else "request_error"
            )
            return result
        result["source"] = "Cert Spotter"
    else:
        result["source"] = "crt.sh"

    if not certs:
        result["status"] = "info"
        return result

    # Deduplicate by serial number (crt.sh returns pre-cert + leaf dupes)
    seen_serials = set()
    unique_certs = []
    for cert in certs:
        serial = cert.get("serial_number")
        if serial and serial in seen_serials:
            continue
        if serial:
            seen_serials.add(serial)
        unique_certs.append(cert)

    # Cap at 200 for analysis, ordered by expiry so a domain with a long
    # history keeps its longest-valid certs first rather than whichever
    # 200 rows happened to sort first by issuance date.
    unique_certs.sort(key=lambda c: c.get("not_after", ""), reverse=True)
    unique_certs = unique_certs[:200]

    now = datetime.now(timezone.utc)
    result["total_certs"] = len(unique_certs)

    # Analyze certs
    issuer_counts: Dict[Any, int] = {}
    # Short name to the full issuer DN: the CAA comparison reads the
    # Organization, which the short name (the CN) leaves out.
    issuer_dns: Dict[Any, str] = {}
    active_count = 0
    wildcards = []
    expiring_soon = []
    expired_recent = []
    subdomains = set()

    # Every certificate not yet expired can stand in for one it outlasts,
    # a scheduled renewal that is not valid yet included.
    unexpired = []
    for cert in unique_certs:
        end = _parse_ct_timestamp(cert.get("not_after"))
        if end and end > now:
            unexpired.append((end, _ct_names(cert)))

    for cert in unique_certs:
        # crt.sh sends null, not an absent key, for a missing field.
        issuer_name = cert.get("issuer_name") or "Unknown"
        # Extract the CN or O from the issuer DN
        issuer_short = issuer_name
        for part in issuer_name.split(","):
            part = part.strip()
            if part.startswith("CN="):
                issuer_short = part[3:]
                break
            elif part.startswith("O="):
                issuer_short = part[2:]

        issuer_counts[issuer_short] = issuer_counts.get(issuer_short, 0) + 1
        issuer_dns.setdefault(issuer_short, issuer_name)

        # Parse dates
        not_after_str = cert.get("not_after")
        not_before_str = cert.get("not_before")
        not_after = _parse_ct_timestamp(not_after_str)
        not_before = _parse_ct_timestamp(not_before_str)

        # A certificate is active only inside its validity window. Checking
        # not_after alone counted not-yet-valid certificates as active.
        is_active = bool(
            not_after and not_after > now and not (not_before and not_before > now)
        )
        if is_active:
            active_count += 1

        # Wildcard detection
        # Let's Encrypt's newer profiles leave the CN out (crt.sh: null), so
        # the first SAN names the certificate instead.
        common_name = cert.get("common_name") or next(
            (n.strip() for n in (cert.get("name_value") or "").split("\n") if n.strip()), "")
        if not common_name.startswith("*."):
            # A wildcard can be any name on the certificate, not only the
            # first one (Cert Spotter lists dns_names in no set order).
            common_name = next(
                (n.strip() for n in (cert.get("name_value") or "").split("\n")
                 if n.strip().startswith("*.")), common_name)
        if common_name.startswith("*."):
            wildcards.append({
                "common_name": common_name,
                "issuer": issuer_short,
                "not_after": not_after_str or "",
            })

        # Expiring soon: active, inside the window, and not already renewed.
        # A partial list cannot show the renewal, so it makes no claim.
        if is_active and not_after and not result.get("partial"):
            days_left = (not_after - now).days
            if days_left <= CT_EXPIRING_DAYS and not _ct_renewed(cert, not_after, unexpired):
                expiring_soon.append({
                    "common_name": common_name,
                    "not_after": not_after_str or "",
                    "days_left": days_left,
                })

        # Recently expired (within 90 days). "not active" now also covers
        # not-yet-valid certs, whose not_after is in the future, so test the
        # expiry directly rather than inferring it from is_active. The
        # exclude=expired query param above means crt.sh itself now filters
        # these out before we ever see them, so this rarely finds anything;
        # it stays in case crt.sh's own definition of "expired" lags ours.
        if not_after and not_after <= now:
            days_expired = (now - not_after).days
            if days_expired <= 90:
                expired_recent.append({
                    "common_name": common_name,
                    "not_after": not_after_str or "",
                })

        # Subdomain discovery from SAN (name_value field)
        name_value = cert.get("name_value") or ""
        for name in name_value.split("\n"):
            name = name.strip().lower()
            if name and name != domain and name.endswith("." + domain):
                # Strip wildcard prefix
                if name.startswith("*."):
                    name = name[2:]
                if name != domain:
                    subdomains.add(name)

    result["active_certs"] = active_count

    # Sort issuers by count
    result["issuers"] = sorted(
        [{"name": k, "count": v} for k, v in issuer_counts.items()],
        key=lambda x: x["count"],
        reverse=True,
    )

    result["issuer_dns"] = issuer_dns

    # Deduplicate wildcards by common_name
    seen_wc = set()
    unique_wc = []
    for wc in wildcards:
        if wc["common_name"] not in seen_wc:
            seen_wc.add(wc["common_name"])
            unique_wc.append(wc)
    result["wildcards"] = unique_wc[:10]

    result["expiring_soon"] = expiring_soon[:10]
    result["expired_recent"] = expired_recent[:10]
    result["subdomains_found"] = sorted(subdomains)[:50]

    if expiring_soon:
        result["status"] = "warning"
        _add_issue(
            "warning",
            f"{len(expiring_soon)} certificate{'s' if len(expiring_soon) != 1 else ''} expiring within {CT_EXPIRING_DAYS} days",
            f"{len(expiring_soon)} active certificate{'s' if len(expiring_soon) != 1 else ''} "
            f"expire{'s' if len(expiring_soon) == 1 else ''} within {CT_EXPIRING_DAYS} days "
            "and the logs show no newer certificate for the same names. Check that renewal is working.",
        )

    if result["status"] == "info" and active_count > 0:
        result["status"] = "ok"

    return _ct_compare_with_caa(result, raw_results.get("caa"))


# ============================================================
# APRF (draft-ietf-mailmaint-aprf-01, 2026-10-31; it replaced -00 and the
# individual draft-brotman-aggregate-performance-reporting)
# ============================================================
#
# Informational only. The card goes in the response's draft_standards list,
# never in checks, so no tally, score, plan or summary can see it.

APRF_SCOPES = {"complete", "email_security", "deliverability", "senders"}
APRF_SELECTOR_CAP = 10
APRF_DESTINATION_CAP = 4

_APRF_KIND_ORDER = {"selector": 0, "wildcard": 1, "bare": 2}


def _aprf_random_label() -> str:
    """A label no one publishes, fresh per audit, so an answer means a wildcard."""
    return "dnsaudit" + secrets.token_hex(6)


def _aprf_tags(txt: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    for part in txt.split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


def _aprf_candidate(txt: str) -> bool:
    """Whether a TXT answer is meant as an APRF record.

    A DKIM wildcard (*._domainkey) or an apex wildcard answers these names
    too, with a record that has nothing to do with APRF. Only a v tag that
    starts APRF, or no v tag and an rua tag, is read as an attempt at one.
    """
    tags = _aprf_tags(txt)
    if "v" in tags:
        return tags["v"].upper().startswith("APRF")
    return "rua" in tags


def _parse_aprf(txt: str) -> Dict[str, Any]:
    """Apply the section 4.1 rules to one record.

    v must be APRFv1 and rua must hold at least one mailto: destination, or a
    provider ignores the record. sdi is shown as published, not validated.
    """
    tags = _aprf_tags(txt)
    destinations = []
    unprefixed = []  # bare addresses: the card shows the mailto: form
    for item in (tags.get("rua") or "").split(","):
        item = item.strip()
        if item[:7].lower() != "mailto:":
            if "@" in item and ":" not in item:
                unprefixed.append(item)
            continue
        address = item[7:].split("!", 1)[0].strip()
        if "@" in address:
            destinations.append(address)
    ignored_reason = None
    if tags.get("v") != "APRFv1":
        ignored_reason = "v_tag"
    elif not destinations:
        ignored_reason = "no_rua"
    return {
        "record": txt,
        "valid": ignored_reason is None,
        "ignored_reason": ignored_reason,
        "rua": destinations,
        "rua_unprefixed": unprefixed,
        "sdi": tags.get("sdi") or None,
    }


def _aprf_lookup(name: str) -> List[str]:
    """APRF candidates at one name. Raises when the lookup did not complete."""
    return [t for t in _lookup_txt(name, raise_on_failure=True) if _aprf_candidate(t)]


def _raw_check_aprf(domain: str, raw_dkim: Optional[Dict],
                    tree_walk_result: Optional[Dict] = None) -> Dict[str, Any]:
    """Look for APRF records keyed on this domain's DKIM signatures.

    Section 4 names the record <s>._aprf._domainkey.<d>, a wildcard to the
    left of _aprf, or the bare _aprf._domainkey.<d>; the most specific match
    wins (section 4.2). Earlier drafts left _aprf out of the selector form in
    section 4.2; -01 fixed that, and section 4 was always what is queried.

    Any failure on those names sets lookup_failed: a failed query is not an
    absent record. A failure on a section 9 authorization lookup only marks
    that destination as not checked.
    """
    domain = domain.lower().rstrip(".")
    bare = f"_aprf._domainkey.{domain}"
    probe = f"{_aprf_random_label()}.{bare}"

    # None means the DKIM check produced nothing (it raised); that is as
    # incomplete as a timeout, not a finding that no selector exists.
    dkim_incomplete = (raw_dkim is None or raw_dkim.get("timed_out")
                       or raw_dkim.get("status") == "unavailable")
    raw_dkim = raw_dkim or {}
    live = _live_dkim_selectors(raw_dkim)
    selectors = sorted({s["selector"] for s in live if s.get("selector")})
    if dkim_incomplete:
        selectors = []
        selectors_skipped = "dkim_incomplete"
    elif not selectors:
        selectors_skipped = "no_live_selectors"
    else:
        selectors_skipped = None
    selectors_total = len(selectors)
    selectors = selectors[:APRF_SELECTOR_CAP]

    result: Dict[str, Any] = {
        "domain": domain,
        "bare_name": bare,
        "records": [],
        "selectors_checked": selectors,
        "selectors_total": selectors_total,
        "selectors_skipped": selectors_skipped,
        "destinations": [],
        "lookup_failed": False,
    }

    names = [("bare", None, bare), ("wildcard", None, probe)]
    names += [("selector", s, f"{s}._aprf._domainkey.{domain}") for s in selectors]

    def _query(item):
        kind, selector, name = item
        try:
            return item, _aprf_lookup(name), None
        except Exception as e:  # SERVFAIL, REFUSED, timeout, anything else
            return item, None, e

    # _probe_executor, not _shared_executor (this runs on that pool) and not
    # _dkim_executor, which the DKIM starvation fix needs kept light.
    answers = list(_probe_executor.map(_query, names))
    for (kind, selector, name), found, error in answers:
        if error is not None:
            log.info("APRF lookup did not complete for %s: %s", name, error)
            result["lookup_failed"] = True
            result["lookup_target"] = name
            return result

    wildcard_records = next(found for (kind, _s, _n), found, _e in answers if kind == "wildcard")
    for (kind, selector, name), found, _err in answers:
        if not found:
            continue
        # Under a wildcard, every selector name answers with the wildcard's
        # own record. Only a different record is a selector-specific one.
        if kind == "selector" and sorted(found) == sorted(wildcard_records):
            continue
        location = f"*._aprf._domainkey.{domain}" if kind == "wildcard" else name
        parsed = _parse_aprf(found[0])
        parsed.update({"kind": kind, "selector": selector, "location": location,
                       "records_at_name": len(found)})
        result["records"].append(parsed)
    result["records"].sort(key=lambda r: (_APRF_KIND_ORDER[r["kind"]], r["selector"] or ""))

    # Section 9: a destination outside the organizational domain should
    # publish <selector>.<DKIM domain>._aprf.<destination domain>.
    org_domain = _report_org_domain(domain, tree_walk_result)
    seen = set()
    for rec in result["records"]:
        if not rec["valid"]:
            continue
        for address in rec["rua"]:
            dest_domain = address.split("@", 1)[1].lower().rstrip(".")
            if not _is_external_destination(dest_domain, org_domain):
                continue
            key = (rec["selector"], dest_domain)
            if key in seen:
                continue
            seen.add(key)
            result["destinations"].append({
                "address": address, "domain": dest_domain, "selector": rec["selector"],
                "authorized": None, "check_failed": False,
            })
    result["destinations_total"] = len(result["destinations"])
    result["destinations"] = result["destinations"][:APRF_DESTINATION_CAP]

    def _authorize(dest):
        label = dest["selector"] or _aprf_random_label()
        dest["auth_name"] = f"{label}.{domain}._aprf.{dest['domain']}"
        try:
            records = _lookup_txt(dest["auth_name"], raise_on_failure=True)
            dest["authorized"] = any(_aprf_tags(r).get("v") == "APRFv1" for r in records)
        except Exception:
            dest["check_failed"] = True

    if result["destinations"]:
        list(_probe_executor.map(_authorize, result["destinations"]))
    return result


# ============================================================
# Main Audit Orchestrator
# ============================================================

# Sized against the load the audit can actually place on it, not a round
# number. Phase 2 submits one task per check and blocks on as_completed with a
# CHECK_TIMEOUT + 5 budget, and Future.result counts queue wait, so a check can
# report "timed out" having issued no DNS query at all. At 20 workers and the
# 8-audit concurrency cap, 8 audits times a ~10 check Phase 2 is 80 tasks
# queued on 20 workers, and the tail of that queue exhausts the budget on wait
# alone: warnings on the report caused by server load rather than by the
# domain. That is the same failure the subdomain probe pool was split out to
# fix, one level up. The threads are idle DNS waits, so the cost of the
# headroom is address space, not CPU, and ThreadPoolExecutor only creates them
# on demand.
# config has no project imports, so this cannot introduce a cycle.
from config import MAX_CONCURRENT_AUDITS as _MAX_CONCURRENT_AUDITS

_PHASE2_WIDTH = 9  # mta_sts, tls_rpt, bimi, dnssec, caa, nameservers, dane, dkim, ct
_shared_executor = ThreadPoolExecutor(
    max_workers=max(20, _MAX_CONCURRENT_AUDITS * _PHASE2_WIDTH),
    thread_name_prefix="audit",
)

# Subdomain probing gets its own pool. _audit_subdomains is itself submitted to
# _shared_executor and then blocks waiting on the probes it submits, so running
# both on one pool makes a task wait on a queue it is holding a worker in. At
# the 8 audit concurrency cap that leaves 8 of 20 workers held by blocked
# parents and 160 probes queued behind them, and at 20 parents no probe runs at
# all. No task may submit into the pool it is running on.
#
# Sized the same way _shared_executor is, off the concurrency cap: a fixed 20
# was fine for one audit at a time, but 8 concurrent audits each probing
# len(_SUBDOMAIN_PREFIXES) subdomains queues far more than 20 workers can hold,
# so the tail waits out its own timeout budget before a probe ever runs.
# len(_SUBDOMAIN_PREFIXES) (20, defined below) plus one wildcard canary
# (_probe_wildcard). It was 44 while the vendor CNAME wave (23 labels and a
# canary) ran here too; Sendermap asks those labels itself, on its own pool.
_PROBE_WIDTH = 21
_probe_executor = ThreadPoolExecutor(
    max_workers=max(20, _MAX_CONCURRENT_AUDITS * _PROBE_WIDTH),
    thread_name_prefix="probe",
)

# DKIM selector discovery gets its own pool for the same reason. smart_dkim_check
# runs as a Phase 2 task on _shared_executor and then blocks on the selector
# probes it submits, so handing it _shared_executor would make it wait on a
# queue it is holding a worker in. Before this it built a private
# ThreadPoolExecutor(15) per call, which is 15 fresh threads per audit and up
# to 120 at the concurrency cap; one long-lived pool replaces all of them.
#
# Also sized off the concurrency cap, for the same reason as _probe_executor:
# a fixed 20 workers under 8 concurrent audits each submitting a full wave is
# the starvation this pool exists to fix. The width is the most probes one
# audit submits at once. Since Doc 102 both the priority wave (since Doc
# 105 Sendermap's sweep plus LOCAL_SELECTORS) and the generic fallback go
# out in chunks of DKIM_WAVE_CHUNK (52, equal to DKIM_FALLBACK_CHUNK), so
# 52 x MAX_CONCURRENT_AUDITS (8) = 416 workers. It was 86 x 8 = 688 when the
# priority wave went out whole. Never size it below DKIM_FALLBACK_CHUNK per
# audit, or concurrent fallback chunks queue behind each other.
_dkim_executor = ThreadPoolExecutor(
    max_workers=max(20, _MAX_CONCURRENT_AUDITS * _DKIM_WAVE_CHUNK),
    thread_name_prefix="dkim",
)

# The most threads the three audit pools can hold at once. ThreadPoolExecutor
# never retires an idle worker, so under enough overlapping traffic the
# process climbs to this and stays there. The systemd unit's TasksMax must
# exceed it plus about 100 for uvicorn, anyio, the per-audit stream thread in
# server.py and sentry: on 2026-10-15 the default TasksMax (1107) sat below
# the pools' 1112 and every audit failed with "can't start new thread" until
# a restart. server.py logs a warning at startup when the unit's limit is too
# low, and /api/health reports this beside the live thread count. The sender
# maps share one pool of MAP_THREADS per concurrent audit (sendermap_adapter).
AUDIT_THREAD_CEILING = (_shared_executor._max_workers + _probe_executor._max_workers
                        + _dkim_executor._max_workers
                        + _MAX_CONCURRENT_AUDITS * MAP_THREADS)


# ============================================================
# Subdomain Discovery & Audit
# ============================================================

_SUBDOMAIN_PREFIXES = [
    "mail", "email", "smtp", "mx", "newsletter", "marketing",
    "support", "helpdesk", "portal", "app", "dev", "staging",
    "test", "api", "shop", "store", "billing", "secure", "login",
    "accounts",
]

_SUBDOMAIN_TIMEOUT = 2.0  # seconds per DNS query

# Budget for the whole probe batch. Deliberately below CHECK_TIMEOUT so the
# batch gives up and returns partial results before the caller's hard timeout
# kills the thread and discards them.
_SUBDOMAIN_BATCH_TIMEOUT = CHECK_TIMEOUT - 3


def _has_answer(resolver, name: str, rdtypes) -> bool:
    """True when a query for any of rdtypes returns at least one record.

    NXDOMAIN, NOERROR with no data, and a failed lookup are all False.
    """
    for rdtype in rdtypes:
        try:
            answer = resolver.resolve(name, rdtype)
        except dns.exception.DNSException:
            continue
        if answer is not None and getattr(answer, "rrset", None):
            return True
    return False


def _probe_wildcard(domain: str) -> bool:
    """True when a label nobody would publish still gets an address back.

    A wildcard record makes every probed name answer, so each one really
    does exist to a receiver and takes sp=, not np=. The section says so
    rather than presenting twenty guessed names as discovered.
    """
    import secrets
    canary = f"dns-audit-{secrets.token_hex(6)}.{domain}"
    resolver = _get_resolver(timeout=_SUBDOMAIN_TIMEOUT)
    return _has_answer(resolver, canary, ("A", "AAAA"))


def _probe_subdomain(subdomain: str) -> Dict[str, Any]:
    """Probe a single subdomain for DNS existence, DMARC, SPF, and MX records.

    Returns a dict with probe results.  All DNS errors are caught and treated
    as "record not found" so a single slow or broken subdomain never blocks
    the audit.
    """
    result = {
        "subdomain": subdomain,
        "exists": False,
        "has_mx": False,
        "has_spf": False,
        "has_dmarc": False,
        "dmarc_record": None,
        "spf_record": None,
        "mx_hosts": [],
    }
    resolver = _get_resolver(timeout=_SUBDOMAIN_TIMEOUT)

    # Check existence (A / AAAA / CNAME). Only an answer that carries
    # records counts. A NOERROR reply with no data is not existence: zones
    # signed with compact denial (RFC 9824, Cloudflare's default) answer
    # every name that does not exist with NOERROR, no data and an NSEC
    # bitmap holding NXNAME, never NXDOMAIN. This loop used to pass
    # raise_on_no_answer=False and count any reply, so on dns-audit.com and
    # example.com all twenty probed names showed as existing and took the
    # sp= policy where np= applies. RFC 9091 section 2.7, carried into RFC
    # 9989, calls a name with no A, AAAA or MX data non-existent.
    if _has_answer(resolver, subdomain, ("A", "AAAA", "CNAME")):
        result["exists"] = True

    # MX records
    try:
        mx_ans = resolver.resolve(subdomain, "MX")
        mx_list = [str(r.exchange).rstrip(".") for r in mx_ans]
        if mx_list:
            result["has_mx"] = True
            result["mx_hosts"] = mx_list
            result["exists"] = True  # MX implies existence
    except dns.exception.DNSException:
        pass

    # SPF record
    try:
        txt_ans = resolver.resolve(subdomain, "TXT")
        for rdata in txt_ans:
            txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
            # Case insensitive on purpose. RFC 7208 S12 writes the version
            # as a plain "v=spf1" literal with no %s prefix, which RFC 7405
            # S2 makes case insensitive. The DMARC line below looks identical
            # and is not: RFC 9989 writes %s"DMARC1". Do not unify them.
            if is_spf_record(txt):
                result["has_spf"] = True
                result["spf_record"] = txt
                result["exists"] = True
                break
    except dns.exception.DNSException:
        pass

    # DMARC record
    dmarc_name = f"_dmarc.{subdomain}"
    try:
        txt_ans = resolver.resolve(dmarc_name, "TXT")
        for rdata in txt_ans:
            txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
            # Same matcher as the apex path in _raw_check_dmarc. These two
            # used to disagree: this line lowercased, so it counted a
            # v=dmarc1 record the apex reports as a syntax error, and it had
            # no whitespace tolerance, so it missed the v = DMARC1 the apex
            # accepts. The subdomain answer feeds the spoofable-subdomain
            # finding, so the two must read a record the same way.
            if is_dmarc_version_tag(txt):
                result["has_dmarc"] = True
                result["dmarc_record"] = txt
                break
    except dns.exception.DNSException:
        pass

    return result


def _positive_non_mail_signal(raw_mx: Optional[Dict], raw_spf: Optional[Dict]) -> bool:
    """True only on a POSITIVE declaration that the domain does not handle
    mail: an RFC 7505 null MX, or an SPF record that is exactly
    ``v=spf1 -all``. Merely-absent MX is never a signal: an ordinary
    send-only subdomain has no MX and still sends (and should sign) real
    mail. Shared by the defensive-DNS classifier and the per-check
    "not applicable" gating so the two can never disagree."""
    return _publishes_null_mx(raw_mx) or _publishes_null_spf(raw_spf)


def _detect_defensive_dns(raw_results: Dict[str, Any]) -> Tuple[List[str], bool]:
    """Return the domain's defensive-DNS signals and their combined verdict.

    A null MX or null SPF is required, alongside at least one other signal.
    DMARC reject counts only when it is the domain's own policy.
    """
    if not all(key in raw_results for key in ("dmarc", "mx", "spf")):
        return [], False

    raw_mx = raw_results["mx"]
    raw_spf = raw_results["spf"]
    raw_dmarc = raw_results["dmarc"]
    signals: List[str] = []

    if bool(raw_mx.get("has_null_mx")):
        signals.append("null_mx")
    if (raw_spf.get("record") or "").strip().lower() == "v=spf1 -all":
        signals.append("null_spf")
    if (raw_dmarc.get("policy") or "").lower() == "reject":
        signals.append("dmarc_reject")

    is_defensive = (
        _positive_non_mail_signal(raw_mx, raw_spf) and len(signals) >= 2
    )
    return signals, is_defensive


# Null SPF and null MX each speak for one direction of mail. RFC 7208 SPF
# describes who may send as the domain, so "v=spf1 -all" says the domain
# sends nothing and is silent about receiving. RFC 7505 null MX says the
# domain accepts nothing. A domain with null SPF and a working MX (the shape
# of a receive-only mailbox domain) still needs the inbound protections, and
# reading the null SPF as "non-mail" waived MTA-STS and TLS-RPT for it while
# DANE, which keys on MX hosts, still asked for TLSA records.
#
# A declaration for one direction stands in for the other only when the
# domain publishes nothing about that other direction: null SPF with no MX at
# all, or null MX with no ordinary SPF record. Absent MX alone is still never
# a signal (send-only subdomains have no MX).

def _publishes_null_mx(raw_mx: Optional[Dict]) -> bool:
    return bool((raw_mx or {}).get("has_null_mx"))


def _publishes_null_spf(raw_spf: Optional[Dict]) -> bool:
    # Terms compared, not the raw string: "v=spf1  -all" is the same record,
    # and result_transformer._is_null_spf already reads it that way.
    record = " ".join(((raw_spf or {}).get("record") or "").split()).lower()
    return record == "v=spf1 -all"


def _has_working_mx(raw_mx: Optional[Dict]) -> bool:
    """At least one MX record that is not the RFC 7505 null MX."""
    raw_mx = raw_mx or {}
    return not _publishes_null_mx(raw_mx) and bool(
        raw_mx.get("records") or raw_mx.get("mx_details")
    )


def _has_sending_spf(raw_spf: Optional[Dict]) -> bool:
    """An SPF record that authorizes some sender, i.e. not null SPF."""
    record = ((raw_spf or {}).get("record") or "").strip()
    return bool(record) and not _publishes_null_spf(raw_spf)


def _receives_no_mail(raw_mx: Optional[Dict], raw_spf: Optional[Dict]) -> bool:
    """Inbound protections (MTA-STS, TLS-RPT, DANE) do not apply."""
    if _publishes_null_mx(raw_mx):
        return True
    # Null SPF says nothing about receiving. Only a finished MX lookup that
    # found no working host lets it stand in for "no inbound mail"; a lookup
    # that timed out or failed leaves inbound unknown, not inapplicable.
    mx_done = raw_mx is not None and bool(raw_mx) and raw_mx.get("status") != "unavailable" and not raw_mx.get("timed_out")
    return _publishes_null_spf(raw_spf) and mx_done and not _has_working_mx(raw_mx)


def _sends_no_mail(raw_mx: Optional[Dict], raw_spf: Optional[Dict]) -> bool:
    """Outbound items (DKIM, BIMI, the DMARC and DKIM cross-checks) do not apply."""
    if _publishes_null_spf(raw_spf):
        return True
    return _publishes_null_mx(raw_mx) and not _has_sending_spf(raw_spf)


def _audit_subdomains(domain: str) -> Dict[str, Any]:
    """Probe common subdomains in parallel and return raw discovery results.

    All queries run concurrently with a 2-second per-query timeout.
    The entire batch is bounded by CHECK_TIMEOUT to stay within budget.
    """
    subdomains = [f"{prefix}.{domain}" for prefix in _SUBDOMAIN_PREFIXES]

    futures = {}
    for sub in subdomains:
        future = _probe_executor.submit(_probe_subdomain, sub)
        futures[future] = sub
    wildcard_future = _probe_executor.submit(_probe_wildcard, domain)

    results = []
    try:
        for future in as_completed(futures, timeout=_SUBDOMAIN_BATCH_TIMEOUT):
            try:
                results.append(future.result(timeout=_SUBDOMAIN_TIMEOUT + 1))
            except Exception:
                # Skip subdomains that time out or error
                pass
    except FuturesTimeoutError:
        # as_completed raises from the for statement itself. Without this the
        # exception escapes to the caller, which treats it as "no data" and
        # drops the whole subdomain section instead of showing what completed.
        log.warning(
            "Subdomain batch for %s hit the %ss budget; returning %d of %d probes",
            domain, _SUBDOMAIN_BATCH_TIMEOUT, len(results), len(futures),
        )

    try:
        wildcard = bool(wildcard_future.result(timeout=_SUBDOMAIN_TIMEOUT + 1))
    except Exception:
        wildcard = False

    return {
        "domain": domain,
        "probes": results,
        "wildcard": wildcard,
    }


def _run_with_timeout(func, *args, timeout=CHECK_TIMEOUT, **kwargs):
    """Run a check function with a timeout. Raises TimeoutError on expiry."""
    future = _shared_executor.submit(func, *args, **kwargs)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeoutError:
        # Future.result counts queue wait, so a check can time out having
        # issued no DNS query at all. Cancelling stops a still-queued task
        # from running later and burning a worker on a result nobody wants.
        future.cancel()
        raise


def _count_checks_for_scope(scope_set) -> int:
    """Count how many check steps will run for a given scope."""
    count = 0
    needs_dmarc = scope_set is None or "dmarc" in scope_set
    needs_mx = scope_set is None or bool(scope_set & (_MX_DEPENDENTS | {"mx"}))
    needs_spf = scope_set is None or bool(scope_set & (_SPF_DEPENDENTS | {"spf"}))

    # Tree walk runs only when DMARC is needed
    if needs_dmarc:
        count += 1  # tree walk
        count += 1  # dmarc check
    if needs_mx:
        count += 1
    if needs_spf:
        count += 1

    other_checks = ["mta_sts", "tls_rpt", "bimi", "dnssec", "caa",
                     "nameservers", "dane", "dkim", "ct"]
    for ck in other_checks:
        if _should_include(ck, scope_set):
            count += 1

    # The sender map runs when email checks are in scope
    _email_checks = {"dmarc", "spf", "dkim", "mx"}
    if scope_set is None or bool(scope_set & _email_checks):
        count += 1
    # Scoring always runs
    count += 1
    return count


_SPF_QUALIFIERS = "+-~?"


def _spf_terms(record: str) -> List[str]:
    """Every term after the v=spf1 version tag, in the order it was published."""
    parts = (record or "").strip().split()
    if not parts or not is_spf_record(record):
        return []
    return parts[1:]


def _spf_authorization_sources(record: str) -> set:
    """The terms of an SPF record that authorize a sender.

    Everything except the version tag, the all mechanism and the exp=
    modifier counts, so a rebuilt record can be compared term for term
    against the record it would replace.
    """
    sources = set()
    for term in _spf_terms(record):
        bare = term.lstrip(_SPF_QUALIFIERS).lower()
        if bare == "all" or bare.startswith("exp="):
            continue
        sources.add(term.lower())
    return sources


def _build_suggested_spf(current_spf: str, missing_includes: List[str],
                         all_mechanism: Optional[str] = None) -> Optional[str]:
    """Add missing vendor includes to the operator's existing mechanism list.

    The suggestion is the published record with the new includes spliced in
    ahead of the all mechanism, so ip4, ip6, a, mx and exists terms survive
    in their original order and the qualifier on all is left alone. Returns
    None when the result would authorize fewer sources than the record it
    replaces: a lossy suggestion stops the sender's own hosts from passing
    SPF the moment it is pasted, so no suggestion is better than that one.
    Also returns None for a record with a redirect= modifier, which defers
    to the record at another name. The lookup budget is checked by the
    caller, which has the resolved lookup counts.
    """
    current = (current_spf or "").strip()
    if not current:
        # ~all, the same default the plan's record uses (plan_records.py),
        # so the card and the plan offer one record for a domain with none.
        return " ".join(["v=spf1"] + list(missing_includes) + [all_mechanism or "~all"])

    terms = _spf_terms(current)
    if not terms:
        return None

    published = {t.lower() for t in terms}
    new_includes = [inc for inc in missing_includes if inc.lower() not in published]
    if not new_includes:
        return None

    # A redirect= record hands evaluation to the record at another name, so
    # the vendor belongs in that record. Tacking an include onto this one
    # changes a record the operator manages somewhere else.
    if any(t.lower().startswith("redirect=") for t in terms):
        return None

    all_index = next(
        (i for i, t in enumerate(terms)
         if t.lstrip(_SPF_QUALIFIERS).lower() == "all"),
        None,
    )
    # The suggestion fixes the ending in the same record the card's fix
    # text asks for: ?all says nothing about unlisted servers, and a record
    # with no all gives them neutral (RFC 7208 section 4.7). Both become
    # ~all, so the card, the plan text and the change set offer one record.
    if all_index is None:
        rebuilt = terms + new_includes + ["~all"]
    else:
        ending = terms[all_index]
        if ending.lower() == "?all":
            ending = "~all"
        rebuilt = terms[:all_index] + new_includes + [ending] + terms[all_index + 1:]

    suggested = " ".join(["v=spf1"] + rebuilt)

    # The suggested record has to be a superset of the published one. If any
    # authorization source went missing, drop the suggestion entirely.
    lost = _spf_authorization_sources(current) - _spf_authorization_sources(suggested)
    if lost:
        log.warning(
            "Skipping SPF suggestion for a record that would lose %s",
            ", ".join(sorted(lost)),
        )
        return None
    return suggested


def _cname_target(domain: str) -> Optional[str]:
    """The CNAME target published at domain, or None.

    MX and TXT queries follow a CNAME, so the checks that read them cannot
    tell an alias from a name that publishes nothing. The difference matters
    only when a card would offer a record at this name: nothing can sit
    beside a CNAME (RFC 1034 section 3.6.2), so a null MX or null SPF there
    could not be published. Any failed lookup reads as "not a CNAME", which
    leaves the cards as they were before this was asked.
    """
    try:
        answers = _get_resolver(timeout=3.0).resolve(domain, "CNAME")
    except dns.exception.DNSException:
        return None
    for rdata in answers:
        return str(rdata.target).rstrip(".")
    return None


def _spf_tree_names(current_spf: str, spf_recursive: Optional[Dict]) -> set:
    """Every include and redirect target in the resolved SPF tree that
    authorizes senders.

    The chain from spf_recursive covers names nested inside includes and
    redirects. Not counted, because they authorize nothing (RFC 7208
    sections 4.6.4 and 5.2): an include with a "-", "~" or "?" qualifier, at
    any depth, whose match rejects or neutralizes instead of passing, and
    every term after "all", which is never evaluated. The top-level terms are
    added as well, so a target the recursive walk did not reach (a macro)
    still counts.
    """
    names = set()
    # chain[0] is the audited domain itself, not an include target.
    for entry in ((spf_recursive or {}).get("chain") or [])[1:]:
        if entry.get("authorizing") is False:
            continue
        name = (entry.get("domain") or "").lower().rstrip(".")
        if name:
            names.add(name)
    for term in _spf_terms(current_spf):
        bare = term.lstrip(_SPF_QUALIFIERS).lower()
        if bare == "all":
            break
        if term[:1] in "-~?":
            continue
        for prefix in ("include:", "redirect="):
            if bare.startswith(prefix):
                names.add(bare[len(prefix):].rstrip("."))
    return names


# Sources that put a vendor's sending on a subdomain of its own (a bounce or
# link tracking name CNAMEd into the vendor), whose SPF the vendor publishes
# there. Seen only that way, the vendor needs nothing in the apex record:
# allbirds.com has a Mailgun tracking CNAME and was told to add mailgun.org.
_SUBDOMAIN_ONLY_SOURCES = {"tracking CNAME", "return path CNAME", "NS delegation",
                           "subdomain MX"}


def _needs_apex_spf_include(v: Dict) -> bool:
    """Whether a vendor in the panel is evidence the apex SPF record should
    name it: a sender, seen by more than a bounce or tracking CNAME."""
    sources = set(v.get("sources") or [])
    return v.get("role") not in ("reporting", "account") and not (
        sources and sources <= _SUBDOMAIN_ONLY_SOURCES)


def _receiving_only(v: Dict) -> bool:
    """Whether every record that put this vendor in the panel is on the
    inbound side (MX, subdomain MX, MTA-STS). Such a vendor is in use for
    receiving; no outbound signal (a DKIM selector, a return path or tracking
    CNAME, an SPF include or network) shows it sends as the domain."""
    return v.get("detected_via") == "inbound"


def _signals_at(v: Dict, domain: str) -> List[Dict]:
    """The vendor's signals found at the domain itself, not at a subdomain.
    A signal's where is the mail domain its record serves (a DKIM key at
    google._domainkey.events.example.org serves events.example.org)."""
    apex = domain.lower().rstrip(".")
    return [sig for sig in v.get("signals") or []
            if (sig.get("where") or "").lower().rstrip(".") == apex]


def _seen_only_below(v: Dict, domain: str) -> bool:
    """Whether every record that put this vendor in the panel serves a
    subdomain. Its sending, if any, uses that subdomain's SPF record, so the
    apex record owes it nothing: wordpress.org shows Google Workspace only at
    events.wordpress.org (MX, SPF and DKIM there) and was told to add
    include:_spf.google.com to its own record. A row with no signals says
    nothing either way and is left alone."""
    return bool(v.get("signals")) and not _signals_at(v, domain)


# Sources that show a vendor signs mail as the domain without showing whose
# address goes in the envelope sender, the address SPF checks.
_SIGNING_SOURCES = {"DKIM", "DKIM CNAME"}


def _signs_only(v: Dict, domain: str) -> bool:
    """Whether a DKIM key is the vendor's only outbound record at the domain
    and the domain does not receive there. A key proves the vendor signs as
    the domain, not that it sends with the domain as the envelope sender;
    most sending services use a bounce domain of their own, which SPF checks
    instead. python.org publishes a Mailjet key and nothing else for Mailjet
    and was told to add include:spf.mailjet.com. A mailbox provider that
    receives at the MX and signs with its key sends people's mail from their
    own addresses, so it keeps the plain include."""
    sources = {sig.get("source") for sig in _signals_at(v, domain)}
    return bool(sources) and sources <= _SIGNING_SOURCES | {None}


def _spf_signal_at(v: Dict, domain: str) -> bool:
    """Whether the sender map credits this vendor from the SPF record at the
    domain itself (an include, a range it owns, or an evaluated pass)."""
    apex = domain.lower().rstrip(".")
    return any(sig.get("source") == "SPF"
               and (sig.get("where") or "").lower().rstrip(".") == apex
               for sig in v.get("signals") or [])


def _spf_managed_by(current_spf: str) -> Optional[str]:
    """The hosted SPF service (Valimail, OnDMARC, EasyDMARC, AutoSPF, as
    Sendermap's catalog lists them) or "a macro include" when
    the record authorizes through one: either can authorize a vendor without
    naming it, so no include can be called missing. glossier.com publishes
    only a Valimail macro include and was told to add include:_spf.google.com.

    Only terms that authorize count: a bare or "+" include, or a redirect,
    before the all term. "-include:" or a term after all says nothing about
    who may send. Hosted services sit in the top-level record.
    """
    targets = []
    for term in _spf_terms(current_spf):
        bare = term.lstrip(_SPF_QUALIFIERS).lower()
        if bare == "all":
            break
        if term[:1] in "-~?" or not bare.startswith(("include:", "redirect=")):
            continue
        targets.append(bare.split(":", 1)[1] if bare.startswith("include:")
                       else bare.split("=", 1)[1])
    for t in targets:
        if hosted := hosted_spf_service(t.rstrip(".")):
            return hosted
    if any("%{" in t for t in targets):
        return "a macro include"
    return None


def _vendor_in_spf_tree(vendor: str, spf_inc: str, tree_names: set) -> bool:
    """True when the vendor's include, a name under it, or any other include
    host Sendermap's catalog knows for the vendor appears anywhere in the
    SPF tree: an older or regional include covers the vendor too."""
    target = spf_inc.split(":", 1)[1].lower().rstrip(".")
    zones = (target,) + tuple(h.lower() for h in spf_hosts(vendor))
    return any(n == z or n.endswith("." + z) for n in tree_names for z in zones)


def _spf_include_cost(spf_inc: str):
    """Lookups an include adds: one for the include itself plus everything
    its own record resolves to. Second value is True when part of that tree
    did not answer, so the cost is only a floor."""
    target = spf_inc.split(":", 1)[1]
    resolved = count_spf_lookups(target)
    return 1 + (resolved.get("total_lookups") or 0), bool(resolved.get("indeterminate"))


def _dns_host(domain: str, raw_results: Dict) -> Optional[Dict]:
    """Where this domain's records are edited. Reuses the nameserver check's
    answer when that check ran, else asks NS once; a failure is None."""
    try:
        ns = [n.get("hostname", "") for n in
              (raw_results.get("nameservers") or {}).get("nameservers") or []]
        if ns:
            # The name has its own NS record, so it is the zone.
            return dns_host_block(domain, ns)
        zone, ns = lookup_zone(domain, _get_resolver(4.0))
        return dns_host_block(domain, ns, zone)
    except Exception:
        return None


# ============================================================
# Orchestration helpers: the steps of run_full_audit
# ============================================================
# Each one is a single step of the audit, named for what it does. They read
# the raw results and edit the finished cards in place; none of them starts
# a check of its own except where its docstring says so.

Card = Dict[str, Any]

_STATUS_RANK = {"pass": 0, "warn": 1, "fail": 2}

_DEFAULT_PILLS: Dict[Any, str] = {
    "pass": PILL_PASS, "warn": PILL_WARN, "fail": PILL_FAIL,
    "absent": PILL_ABSENT, "unavailable": "Not checked",
}

_ENFORCING_POLICIES = ("quarantine", "reject")


def _find_card(checks: List[Card], name: str) -> Optional[Card]:
    """The first card with this name, or None when the check made no card."""
    return next((card for card in checks if card.get("name") == name), None)


def _deadline_passed(deadline: Optional[float]) -> bool:
    """True once a time.monotonic() deadline is behind us. None never passes."""
    return deadline is not None and time.monotonic() >= deadline


def _prepend_fix(card: Card, html: str) -> None:
    """Put a note above the card's own fix text, or make it the fix."""
    card["fix"] = html + ("<br><br>" + card["fix"] if card.get("fix") else "")


# --- DMARC report authorization ---

def _report_source(raw_dmarc: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
    """Where the report addresses are read from, and the domain that owns them.

    A domain with its own record is its own source and the owner is None. An
    inherited record's destinations are checked against the domain the
    policy came from (RFC 9990 section 4, #454).
    """
    if (raw_dmarc.get("record") or not raw_dmarc.get("inherited_record")
            or not raw_dmarc.get("inherited_from")):
        return raw_dmarc, None
    tags: Dict[str, str] = {}
    for part in str(raw_dmarc["inherited_record"]).split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags.setdefault(key.strip().lower(), value.strip())
    return {"rua": tags.get("rua"), "ruf": tags.get("ruf")}, raw_dmarc["inherited_from"]


def _attach_report_authorization(raw_dmarc: Dict[str, Any], domain: str,
                                 tree_walk_result: Optional[Dict]) -> Optional[Dict[str, Any]]:
    """Check the rua and ruf destinations (RFC 7489 section 7.1) and attach
    what was found to raw_dmarc. Returns the report chain for the response.

    Has to run before transform_dmarc: the card is built from a snapshot of
    raw_dmarc, so report_destinations and the issues must be there first.
    """
    source, policy_domain = _report_source(raw_dmarc)
    if not (raw_dmarc.get("record") or policy_domain):
        return None
    if not (source.get("rua") or source.get("ruf")):
        return None
    report_auth = None
    try:
        report_auth = _run_with_timeout(
            _check_report_authorization, domain, source,
            tree_walk_result, policy_domain, timeout=10,
        )
        if report_auth:
            raw_dmarc["report_destinations"] = report_auth["report_destinations"]
            raw_dmarc["ruf_provider_note"] = report_auth.get("ruf_provider_note", False)
            # Popped: the issues join the DMARC card's own, and the
            # report_chain section in the response does not repeat them.
            raw_dmarc["issues"].extend(report_auth.pop("report_auth_issues", []))
    except Exception:
        # The section used to vanish here with no note, so a domain whose
        # reports really are going to an unauthorized destination looked
        # identical to one that was never checked. Mark it indeterminate.
        log.debug("Report auth enrichment failed", exc_info=True)
        raw_dmarc["report_auth_indeterminate"] = True
    return report_auth


# --- SPF views ---

def _spf_views(raw_spf: Optional[Dict[str, Any]]) -> Tuple[Any, Any]:
    """The SPF execution trace and include tree, built from the walk already
    made. Zero DNS queries. Either is None when it cannot be built.
    """
    if not raw_spf or not raw_spf.get("spf_recursive"):
        return None, None
    execution = tree = None
    try:
        from spf_execution_engine import build_spf_execution_trace
        execution = build_spf_execution_trace(raw_spf["spf_recursive"], raw_spf.get("record"))
    except Exception:
        log.debug("SPF execution trace failed", exc_info=True)
    try:
        from spf_execution_engine import build_spf_tree_viz
        tree = build_spf_tree_viz(raw_spf["spf_recursive"])
    except Exception:
        log.debug("SPF tree viz failed", exc_info=True)
    return execution, tree


# --- BIMI ---

def _bimi_dmarc_context(domain: str, raw_dmarc: Dict[str, Any],
                        tree_walk_result: Optional[Dict]) -> Dict[str, Any]:
    """check_bimi's keyword arguments, read from this audit's DMARC result so
    the BIMI check does not look the policy up a second time.
    """
    policy = (raw_dmarc.get("policy") or raw_dmarc.get("inherited_policy") or "").lower() or None
    org_domain = _report_org_domain(domain, tree_walk_result)
    try:
        blockers = _bimi_dmarc_blockers(domain, raw_dmarc, tree_walk_result, org_domain)
    except Exception:
        log.warning("BIMI DMARC prerequisite read failed", exc_info=True)
        blockers = []
    return {
        "dmarc_enforcing_override": policy in _ENFORCING_POLICIES,
        "dmarc_found_override": bool(raw_dmarc.get("record")) or bool(raw_dmarc.get("inherited_policy")),
        "dmarc_pct_override": raw_dmarc.get("pct"),
        "dmarc_policy_override": policy,
        "org_domain": org_domain,
        "dmarc_blockers_override": blockers,
    }


# --- MX ---

def _note_null_mx_on_sending_domain(checks: List[Card], raw_results: Dict[str, Any]) -> None:
    """A null MX beside an SPF record that authorizes a sender: the domain
    sends mail from an address that cannot take a reply or a bounce.

    RFC 7505 section 4.2 says such a domain SHOULD NOT publish a null MX and
    "risks having its mail rejected". A note on the card, not a grade: the
    null MX itself is published correctly.
    """
    if not (_publishes_null_mx(raw_results.get("mx")) and _has_sending_spf(raw_results.get("spf"))):
        return
    for check in checks:
        if check.get("name") == "MX Records" and check.get("status") == "pass":
            check["details"].append({"type": "info", "text": (
                "This domain's SPF record authorizes a sender, so it appears to "
                "send mail, and its null MX says replies and bounces to that mail "
                "cannot be delivered. Some receivers refuse mail whose sender "
                "address cannot receive: RFC 7505 section 4.2 says a domain used "
                "in sender addresses should not publish a null MX.")})


# --- DNSSEC ---

def _dnssec_not_established(domain: str, **why: Any) -> Dict[str, Any]:
    """The DNSSEC result recorded when the check did not finish.

    Recorded rather than left absent, so DANE does not take its guard branch
    and run the whole check a second time after the budget has already
    blown. lookup_failed is what stops DANE reading these False values as
    facts: nothing was learned, so "has_dnssec: False" here means "not
    established", not "not published".
    """
    return {
        "check": "DNSSEC", "domain": domain, "has_dnssec": False,
        "has_ds": False, "chain_valid": None, **why,
        "lookup_failed": True,
    }


# --- DKIM, one named selector ---

def _lookup_dkim_selector(domain: str, selector: str) -> Dict[str, Any]:
    """Read the one DKIM selector the operator named.

    Three outcomes are kept apart: a key was found, the name has no key
    (not found, or TXT without p=), and the lookup did not complete.
    """
    fqdn = f"{selector}._domainkey.{domain}"
    # Counted before the lookup: the success branch never set it,
    # so a found key sat beside "Tested 0 selectors".
    raw: Dict[str, Any] = {"domain": domain, "found_selectors": [], "selector_queried": selector,
            "tested_count": 1}
    try:
        # _get_resolver, not the bare module resolver: this is the
        # only DNS call in the audit that skipped the shared answer
        # cache and the shared timeout.
        answers = _get_resolver().resolve(fqdn, "TXT")
        # The alias target, if any: the evidence that attributes a
        # selector1/selector2 key to Microsoft 365.
        canon = str(getattr(answers, "canonical_name", "") or "").rstrip(".").lower()
        # One joined string per rdata. Joining a record's own
        # strings is right, that is how a TXT value over 255
        # bytes is reassembled, but joining across records merges
        # a domain verification token or a second key mid
        # rotation into the key and nothing decodes. errors is
        # set because a bare decode() raises UnicodeDecodeError,
        # which the DNSException handler below does not catch and
        # which would take the whole DKIM check down.
        txts = [
            "".join(
                s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                for s in rdata.strings
            )
            for rdata in answers
        ]
        # Chosen by the key record parser, not a "p=" substring:
        # a valid record may write "p = ...", and a token ending
        # in base64 padding or a DMARC record is not a key.
        key_txts = dkim_key_records(txts)
        if key_txts:
            txt = key_txts[0]
            key_analysis = analyze_dkim_key_strength(txt)
            raw["found_selectors"].append({
                "selector": selector, "record": txt,
                "cname_target": canon if canon and canon != fqdn.lower() else None,
                "key_type": key_analysis.get("key_type"),
                "key_bits": key_analysis.get("key_bits"),
            })
            if len(key_txts) > 1:
                raw.setdefault("issues", []).append({
                    "severity": "warning",
                    "issue": f"{len(key_txts)} DKIM keys published at {fqdn}",
                    "plain_english": (
                        DKIM_MULTIPLE_KEYS_TEXT.format(n=len(key_txts), fqdn=fqdn)
                    ),
                })
        else:
            # TXT is published at the name but none of it carries
            # p=. RFC 6376 section 3.6.1 makes p= required, so this
            # is a published, broken key (or not a DKIM record at
            # all), not a selector this audit failed to find.
            raw["selector_no_key"] = {"selector": selector, "records": txts}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        # The name genuinely has no TXT record. "Not found" is a
        # true statement about the domain here.
        raw["selector_not_found"] = selector
    except dns.exception.DNSException:
        # SERVFAIL, REFUSED or a timeout. Nothing was learned, so
        # "Selector 'x' not found. Verify the selector name is
        # correct." was advice drawn from a query that never
        # completed. Same distinction _lookup_txt draws with
        # raise_on_failure for the apex and _dmarc lookups.
        log.info("DKIM selector lookup did not complete for %s", fqdn)
        raw["status"] = "unavailable"
        raw["unavailable_reason"] = "dns_lookup_failed"
        raw["lookup_target"] = fqdn
    return raw

# --- Sender map ---

class _SenderMapRun:
    """The sender map's one background run: started at most once, read once.

    The map starts as soon as the DKIM check has its answer, beside the rest
    of Phase 2, and not after the slowest of them. On a full audit the
    certificate log read takes most of the wall clock, and the map used to
    wait for it and then add its own seconds on top. It still starts after
    DKIM: the map reads the selector answers the sweep cached.
    """

    def __init__(self, domain: str, deadline: Optional[float], in_scope: bool) -> None:
        self.domain = domain
        self.deadline = deadline
        self.in_scope = in_scope
        self._future: Any = None
        self._budget = 0.0
        self._started = 0.0

    def start(self, raw_dkim: Optional[Dict[str, Any]]) -> None:
        """Submit the map unless it has started, is out of scope or out of time."""
        if self._future is not None or not self.in_scope or _deadline_passed(self.deadline):
            return
        # Doc 72: a zone that dropped the DKIM sweep's probes keeps dropping
        # for seconds after, so the map would spend its whole budget on
        # silence. It is not drawn, and the panel says the nameservers
        # stopped answering.
        if _dkim_queries_dropped(raw_dkim):
            return
        budget: float = SENDER_MAP_BUDGET
        if self.deadline is not None:
            budget = min(budget, self.deadline - time.monotonic())
        if budget <= 0:
            return
        self._budget = budget
        self._started = time.monotonic()
        self._future = _shared_executor.submit(map_senders, self.domain, budget)

    def result(self) -> Optional[SenderMap]:
        """The finished map, or None when it never started, ran out of time
        or failed. The vendor panel is then not assessed.
        """
        if self._future is None:
            return None
        try:
            # map_senders keeps its own budget; this ceiling only guards a
            # map that fails to give up.
            return self._future.result(timeout=max(
                0.0, self._started + self._budget + 2 - time.monotonic()))
        except FuturesTimeoutError:
            self._future.cancel()
            log.warning("Sender map for %s exceeded its %gs budget", self.domain, self._budget)
        except Exception:
            log.debug("Sender map failed", exc_info=True)
        return None


def _dkim_queries_dropped(raw_dkim: Optional[Dict[str, Any]]) -> bool:
    return (raw_dkim or {}).get("stopped_reason") == "queries_dropped"


# --- APRF (draft standard) ---

def _aprf_card(domain: str, raw_dkim: Optional[Dict[str, Any]],
               tree_walk_result: Optional[Dict], deadline: Optional[float],
               non_mail: bool) -> Card:
    """Run the APRF check inside what is left of the deadline and build its
    card. A check with no time left, or one that fails, reads as a lookup
    that did not complete.
    """
    unread = {"lookup_failed": True,
              "lookup_target": f"_aprf._domainkey.{domain.lower().rstrip('.')}"}
    budget: float = CHECK_TIMEOUT
    if deadline is not None:
        budget = min(budget, deadline - time.monotonic())
    raw_aprf = unread
    if budget > 0:
        try:
            raw_aprf = _run_with_timeout(
                _raw_check_aprf, domain, raw_dkim,
                tree_walk_result, timeout=budget,
            )
        except Exception as e:
            log.info("APRF check did not complete for %s: %s", domain, e)
    return transform_aprf(raw_aprf, domain, non_mail=non_mail)


# --- Defensive (non-mail) domains ---

def _waive_mail_cards_on_defensive_domain(checks: List[Card], *, receives_no_mail: bool,
                                          sends_no_mail: bool) -> None:
    """Defensive domains intentionally do not send or receive mail, so their
    mail cards do not show as failures or warnings.

    Per direction, like the cards themselves: a defensive domain with null
    SPF and a working MX still receives mail, so its inbound cards keep
    their own verdicts.
    """
    waived: Set[str] = set()
    if receives_no_mail:
        waived |= {"MTA-STS", "TLS-RPT", "DANE"}
    if sends_no_mail:
        waived |= {"BIMI", "DKIM"}
    for check in checks:
        if check.get("name") in waived and check.get("status") not in ("pass", "absent"):
            # DKIM is essential, so its waiver stays a pass. The optional
            # protocols are absent, the same as their own non-mail cards.
            check["status"] = "pass" if check["name"] == "DKIM" else "absent"
            check["pill_label"] = PILL_NOT_APPLICABLE
            check["verdict"] = "Not applicable (non-mail domain)"
            check["fix"] = None
            check["fix_records"] = None


def _soften_warnings_on_absent_cards(checks: List[Card]) -> None:
    """An absent card says nothing is wrong, so its rows cannot carry the
    warning icon: "No DNSKEY records found" is the card's own fact, not a
    second finding. Error rows stay, since they report something broken.
    """
    for check in checks:
        if check.get("status") == "absent":
            for detail in check.get("details") or []:
                if detail.get("type") == "warning":
                    detail["type"] = "info"


def _regrade_dmarc_card_as_no_mail(checks: List[Card], raw_dmarc: Optional[Dict[str, Any]],
                                   defensive_signals: List[str],
                                   tree_walk_result: Optional[Dict],
                                   scope: Optional[str]) -> None:
    """Rebuild the DMARC card once the domain is known to be defensive.

    The card names the signals actually present: null SPF with a working MX
    is a domain that still receives mail.
    """
    if not raw_dmarc:
        return
    for i, card in enumerate(checks):
        if card.get("name") == "DMARC":
            checks[i] = transform_dmarc({**raw_dmarc, "no_mail_signals": list(defensive_signals)},
                                        tree_walk=tree_walk_result, is_no_mail=True,
                                        scope=scope)
            break


# --- DMARC alignment cross-check ---

@dataclass(frozen=True)
class _AlignmentFacts:
    """What the DMARC alignment cross-check needs to know about a domain."""

    policy: str
    adkim: str
    aspf: str
    has_spf: bool
    # DKIM is three-state, not a boolean. A selector publishing an empty p=
    # is a retired key (RFC 6376 3.6.1), so revoked-only is not "has DKIM";
    # google.com's five retired selectors once read as True. And probing that
    # finds nothing establishes only that the guessed names did not resolve,
    # so unconfirmed is not "no DKIM"; proton.me publishes three live keys
    # behind a CNAME and once read as False. Both readings put a claim on
    # the DMARC card that the DKIM card refuses to make.
    has_live_dkim: bool
    # A live key the DKIM card fails as unusable (it does not decode, it is
    # under 1024 bits, receivers ignore the record) is no DKIM path.
    has_usable_dkim: bool
    selector_not_found: bool

    @property
    def enforcing(self) -> bool:
        return self.policy in _ENFORCING_POLICIES

    @property
    def dkim_confirmed_absent(self) -> bool:
        """True only when this audit settled the question. Probing cannot
        prove absence, so "no DKIM" is assertable only when the operator
        named a selector and it did not resolve, or when every key found is
        one no receiver can use.
        """
        return self.selector_not_found or (self.has_live_dkim and not self.has_usable_dkim)

    @property
    def dkim_unconfirmed(self) -> bool:
        return not self.has_usable_dkim and not self.dkim_confirmed_absent


def _alignment_facts(raw_results: Dict[str, Any],
                     tree_walk_result: Optional[Dict]) -> Optional[_AlignmentFacts]:
    """Gather the cross-check's inputs, or None when it has nothing to say:
    DMARC, SPF and DKIM have not all been read, no policy applies, or the
    domain does not send mail.
    """
    raw_dmarc = raw_results.get("dmarc")
    if not raw_dmarc or "spf" not in raw_results or "dkim" not in raw_results:
        return None
    raw_spf, raw_dkim = raw_results["spf"], raw_results["dkim"]
    # Every finding reads "no SPF record" off an empty record field. When
    # the SPF lookup did not complete that is unknown, not absent, and the
    # cross-check would state it as a finding on the DMARC card.
    if raw_spf.get("status") == "unavailable":
        return None

    walk = tree_walk_result or {}
    own_record = bool(raw_dmarc.get("record"))
    inherited = not own_record and bool(walk.get("policy_source")) and bool(walk.get("is_subdomain"))
    if inherited:
        policy = (walk.get("effective_policy") or "").lower()
        # Alignment tags are NOT inherited per spec; defaults apply (relaxed)
        adkim = aspf = "r"
    elif own_record:
        policy = (raw_dmarc.get("policy") or "").lower()
        adkim = (raw_dmarc.get("adkim") or "r").lower()
        aspf = (raw_dmarc.get("aspf") or "r").lower()
    else:
        return None

    found = raw_dkim.get("found_selectors") or []
    live, _revoked = _split_dkim_selectors(found)
    facts = _AlignmentFacts(
        policy=policy, adkim=adkim, aspf=aspf,
        has_spf=bool(raw_spf.get("record")),
        has_live_dkim=bool(live),
        has_usable_dkim=bool(_usable_dkim_selectors(found)),
        selector_not_found=bool(raw_dkim.get("selector_not_found")),
    )

    # Skip for non-mail / defensive DNS (null SPF + no DKIM = intentional).
    # DMARC alignment is about outbound mail, so this follows the sending
    # direction: a null MX beside an ordinary SPF record still sends.
    spf_record = (raw_spf.get("record") or "").strip().lower()
    if ((_publishes_null_mx(raw_results.get("mx")) and not _has_sending_spf(raw_spf))
            or (spf_record == "v=spf1 -all" and not facts.has_usable_dkim)):
        return None
    return facts


def _alignment_findings(facts: _AlignmentFacts) -> List[Dict[str, Any]]:
    """Detail rows for a DMARC record whose alignment settings conflict with
    the SPF and DKIM the domain actually publishes.
    """
    # 1. Enforcement with neither auth method: all mail will fail DMARC
    if facts.enforcing and not facts.has_spf and facts.dkim_confirmed_absent:
        return [{
            "type": "error",
            "text": (
                f"DMARC policy is {facts.policy} but neither SPF nor DKIM is configured. "
                f"All legitimate email will fail DMARC and be "
                f"{'rejected' if facts.policy == 'reject' else 'sent to spam'}"
            ),
        }]

    findings: List[Dict[str, Any]] = []

    # 2. Strict DKIM alignment but no DKIM keys detected
    if facts.adkim == "s" and facts.dkim_confirmed_absent:
        findings.append({
            "type": "warning",
            "text": (
                "Strict DKIM alignment (adkim=s) is set but "
                + ("the DKIM key found is one receivers cannot use"
                   if facts.has_live_dkim else
                   "the selector you supplied publishes no key")
                + ". DMARC can only pass via SPF "
                "alignment. If mail forwarding breaks SPF, messages will fail DMARC"
            ),
        })
    elif facts.adkim == "s" and facts.dkim_unconfirmed:
        # The alignment question cannot be answered without knowing whether
        # the domain signs. Say that, rather than asserting the absence the
        # DKIM card explicitly refuses to assert.
        findings.append({
            "type": "info",
            "text": (
                "Strict DKIM alignment (adkim=s) is set. This audit could not "
                "confirm a DKIM key by probing, so it cannot say whether DKIM "
                "alignment is available. Re-run the audit at dns-audit.com with "
                "the selector entered to settle it"
            ),
        })

    # 3. Strict SPF alignment but no SPF record
    if facts.aspf == "s" and not facts.has_spf:
        findings.append({
            "type": "warning",
            "text": (
                "Strict SPF alignment (aspf=s) is set but no SPF record found. "
                "DMARC can only pass via DKIM alignment"
            ),
        })

    # 4. Enforcement with a single auth method
    #    (skipped when strict alignment already flagged the missing method above)
    if facts.enforcing and facts.has_spf and facts.dkim_confirmed_absent and facts.adkim != "s":
        findings.append({
            "type": "info",
            # Tagged so the reject note can replace it (result_transformer
            # attach_reject_dkim_note); kept at p=quarantine.
            "xc": "spf_only_path",
            "text": (
                "DMARC enforcement relies solely on SPF ("
                + ("no usable DKIM key" if facts.has_live_dkim else "no DKIM detected")
                + "). "
                "Adding DKIM provides a second authentication path that survives mail forwarding"
            ),
        })
    elif facts.enforcing and facts.has_spf and facts.dkim_unconfirmed and facts.adkim != "s":
        # Not "relies solely on SPF": that asserts there is no DKIM, which
        # probing cannot establish. The useful half of the advice survives
        # without the claim, because SPF breaking on forwarding is true
        # whether or not a second path exists.
        findings.append({
            "type": "info",
            "xc": "spf_only_path",
            "text": (
                "DMARC enforcement has a working SPF path. This audit could not "
                "confirm a DKIM key by probing, so it cannot say whether a second "
                "path exists. DKIM is the one that survives mail forwarding"
            ),
        })
    elif facts.enforcing and facts.has_usable_dkim and not facts.has_spf and facts.aspf != "s":
        findings.append({
            "type": "warning",
            "text": (
                "DMARC enforcement relies solely on DKIM (no SPF record). "
                "Adding SPF provides defense-in-depth and is expected by receivers"
            ),
        })
    return findings


def _crosscheck_dmarc_alignment(checks: List[Card], raw_results: Dict[str, Any],
                                tree_walk_result: Optional[Dict]) -> None:
    """Put the alignment findings on the DMARC card and lower its status to
    the worst of them: an error row fails the card, a warning row makes a
    passing card a warning, an info row leaves the grade alone.
    """
    facts = _alignment_facts(raw_results, tree_walk_result)
    if facts is None:
        return
    findings = _alignment_findings(facts)
    card = _find_card(checks, "DMARC")
    if not findings or card is None:
        return
    card["details"].extend(findings)
    kinds = {finding["type"] for finding in findings}
    downgrade = "fail" if "error" in kinds else "warn" if "warning" in kinds else None
    if downgrade and _STATUS_RANK[downgrade] > _STATUS_RANK.get(card.get("status", "pass"), 0):
        card["status"] = downgrade
        # No longer a pass, so no longer graded for the scope's question.
        card["graded_for_scope"] = None


# --- SPF card: the services the sender map found ---

@dataclass
class _SpfVendorGaps:
    """Detected services whose SPF include is not in the domain's record,
    sorted by what the evidence says each one does.
    """

    # Seen sending as the domain: the include belongs in the record.
    missing_vendors: List[str] = field(default_factory=list)
    missing_includes: List[str] = field(default_factory=list)
    # Seen only in MX: in use for receiving, and nothing shows it sends as
    # the domain, so its include is a conditional note (issue 270).
    receiving_vendors: List[str] = field(default_factory=list)
    receiving_includes: List[str] = field(default_factory=list)
    # Seen only by a DKIM key: it signs as the domain, but nothing shows it
    # puts the domain in the envelope sender.
    signing_vendors: List[str] = field(default_factory=list)
    signing_includes: List[str] = field(default_factory=list)


def _spf_vendor_gaps(vendors: List[Dict], domain: str, raw_spf: Dict[str, Any],
                     current_spf: str) -> _SpfVendorGaps:
    """Sort the detected services the SPF record does not cover."""
    # A vendor counts as present when its include appears anywhere in the
    # resolved tree, not only in the top-level record. A substring test on
    # the top level missed vendors covered inside an include or a redirect
    # target and suggested adding them a second time.
    tree_names = _spf_tree_names(current_spf, raw_spf.get("spf_recursive"))
    spf_open = bool(raw_spf.get("open_terms")
                    or (raw_spf.get("all_mechanism") or "").lower() in ("+all", "all"))
    gaps = _SpfVendorGaps()
    for v in vendors:
        # A reporting service (found only as a DMARC or TLS-RPT report
        # address) receives reports, and a verification token alone is an
        # account with nothing set up to send: neither sends as the domain.
        # A bounce or tracking CNAME alone puts the sending on a subdomain.
        if not _needs_apex_spf_include(v):
            continue
        if _seen_only_below(v, domain):
            continue
        # The map already found the vendor in this record: an include, a
        # range it owns inside a flattened record, or a pass for one of its
        # addresses. allbirds.com publishes EasyDMARC's flattened record and
        # was told to check four services with EasyDMARC. An open record
        # (+all, or a term that passes every address) passes every vendor,
        # which says nothing about whether the record names it: the closing
        # record would drop it (#449).
        if _spf_signal_at(v, domain) and not spf_open:
            continue
        spf_inc = spf_include(v["name"])
        if not spf_inc or _vendor_in_spf_tree(v["name"], spf_inc, tree_names):
            continue
        if _receiving_only(v):
            gaps.receiving_vendors.append(v["name"])
            gaps.receiving_includes.append(spf_inc)
        elif _signs_only(v, domain):
            gaps.signing_vendors.append(v["name"])
            gaps.signing_includes.append(spf_inc)
        else:
            gaps.missing_vendors.append(v["name"])
            gaps.missing_includes.append(spf_inc)
    return gaps


def _conditional_include_notes(gaps: _SpfVendorGaps) -> str:
    """What the SPF card says about services seen only receiving or only
    signing: their include belongs in the record if they also send.
    """
    notes = []
    if gaps.receiving_vendors:
        one = len(gaps.receiving_vendors) == 1
        notes.append(
            f"<strong>Receiving mail at:</strong> {_e(', '.join(gaps.receiving_vendors))}. "
            f"If {'this service' if one else 'any of these services'} also sends your mail, "
            f"{'its include' if one else 'their includes'} ({_e(' '.join(gaps.receiving_includes))}) "
            f"{'belongs' if one else 'belong'} in your SPF record."
        )
    if gaps.signing_vendors:
        one = len(gaps.signing_vendors) == 1
        notes.append(
            f"<strong>Signing your mail:</strong> {_e(', '.join(gaps.signing_vendors))}. "
            f"A DKIM key shows {'this service signs' if one else 'these services sign'} "
            f"as your domain, not that {'it sends' if one else 'they send'} with your domain "
            f"as the envelope sender, the address SPF checks. "
            + (f"If it does, its include ({_e(gaps.signing_includes[0])}) belongs in your SPF record."
               if one else
               f"Any that does needs its include in your SPF record: "
               f"{_e(' '.join(gaps.signing_includes))}.")
        )
    return "<br><br>".join(notes)


def _hosted_spf_hint(vendors: List[str], managed_by: str) -> str:
    """The record authorizes through a hosted SPF service or a macro include,
    which can cover a vendor without naming it: point at the service.
    """
    one = len(vendors) == 1
    vendor_list = ", ".join(vendors)
    where = ("the service that operates it" if managed_by == "a macro include"
             else _e(managed_by))
    return (
        f"<strong>Detected services:</strong> {_e(vendor_list)}<br><br>"
        f"This SPF record uses {_e(managed_by)}, which can authorize "
        f"{_e(vendor_list)} without naming {'it' if one else 'them'} "
        f"here. Check that {_e(vendor_list)} {'is' if one else 'are'} "
        f"enabled with {where} rather than adding includes to this record."
    )


def _projected_spf_lookups(raw_spf: Dict[str, Any], includes: List[str],
                           deadline: Optional[float]) -> Tuple[int, bool]:
    """What the record would cost with these includes added, and whether
    that count is unknown (a walk did not finish, or time ran out).
    """
    projected = raw_spf.get("lookup_count") or 0
    unknown = bool(raw_spf.get("spf_indeterminate"))
    for inc in includes:
        if _deadline_passed(deadline):
            return projected, True
        # count_spf_lookups walks a whole tree synchronously, so it runs
        # inside the audit's remaining budget; a timeout makes the count
        # unknown and suppresses the suggestion.
        budget: float = CHECK_TIMEOUT
        if deadline is not None:
            budget = min(budget, max(deadline - time.monotonic(), 0.1))
        try:
            cost, inc_unknown = _run_with_timeout(_spf_include_cost, inc, timeout=budget)
        except Exception:
            log.debug("Could not count lookups for %s", inc, exc_info=True)
            return projected, True
        projected += cost
        unknown = unknown or inc_unknown
    return projected, unknown


def _spf_base_is_unsafe(raw_spf: Dict[str, Any]) -> bool:
    """A record that is itself broken or open is no base for a suggestion
    (#341): two records or an unreadable one leave the current record empty,
    and the suggestion dropped every published term; +all and syntax errors
    were carried into the suggestion. The plan's row fixes that record first.
    """
    return bool(
        raw_spf.get("multiple_records") or raw_spf.get("malformed_record")
        or raw_spf.get("repaired_record") or raw_spf.get("syntax_errors")
        or raw_spf.get("open_terms")
        or raw_spf.get("all_mechanism") == "+all"
        or any(i.get("severity") == "error"
               for i in raw_spf.get("issues") or []))


def _missing_include_hint(card: Card, raw_spf: Dict[str, Any], current_spf: str,
                          gaps: _SpfVendorGaps, deadline: Optional[float]) -> str:
    """The SPF card's note for services that send as the domain and are not
    in its record. Sets the card's suggested record when one is safe to offer.
    """
    includes, vendors = gaps.missing_includes, gaps.missing_vendors
    vendor_list = ", ".join(vendors)
    hint = f"<strong>Detected services:</strong> {_e(vendor_list)}"

    # RFC 7208 section 4.6.4: past 10 lookups every message fails SPF with a
    # PermError. Count what the record would cost with the new includes and
    # never suggest one past the limit.
    projected, count_unknown = _projected_spf_lookups(raw_spf, includes, deadline)
    if projected > SPF_LOOKUP_LIMIT:
        return hint + (
            f"<br><br>{_e(vendor_list)} "
            f"{'is' if len(vendors) == 1 else 'are'} not authorized "
            f"in this SPF record, and the record has no lookup budget left. "
            f"Adding {_e(' '.join(includes))} would take it to "
            f"{projected} DNS lookups, past the limit of 10 (RFC 7208 section "
            f"4.6.4). Receivers would return PermError, and some or all of your mail would fail SPF, "
            f"depending on the order of the record. Free up lookups before adding it. " + ARTICLE_SPF_LOOKUPS
        )
    if count_unknown:
        return hint

    # The plan's closing record for +all keeps these (#449).
    card["detected_includes"] = list(includes)
    card["detected_senders"] = list(vendors)
    terms = _spf_terms(current_spf)
    unsafe_base = _spf_base_is_unsafe(raw_spf)
    # The vendor's include is there with a ?, ~ or - qualifier. A second
    # copy after it never takes effect: the first matching mechanism decides
    # (RFC 7208 section 4.6.2).
    wanted = {inc.lower() for inc in includes}
    qualified = [t for t in terms if t[:1] in "?~-" and t[1:].lower() in wanted]
    # Built from the operator's own terms, so ip4, a, mx and exists survive
    # alongside the new includes.
    suggested = None if (unsafe_base or qualified) else _build_suggested_spf(
        current_spf, includes, raw_spf.get("all_mechanism"))
    if qualified and not unsafe_base:
        hint += (
            f"<br><br>The record lists {_e(' '.join(qualified))}, which does "
            f"not authorize that service: only an include with no qualifier "
            f"(or +) gives its servers an SPF pass. Remove the "
            f"{_e(qualified[0][:1])} in front of it."
        )
    redirect_target = next(
        (t.split("=", 1)[1] for t in terms if t.lower().startswith("redirect=")),
        None,
    )
    if suggested:
        card["suggested_record"] = suggested
        hint += (
            f"<br><br><strong>Suggested SPF record:</strong><br>"
            f"<code>{_e(suggested)}</code>"
        )
    elif redirect_target:
        hint += (
            f"<br><br>This record hands SPF evaluation to "
            f"<strong>{_e(redirect_target)}</strong> with redirect=, so "
            f"add {_e(' '.join(includes))} to the record published "
            f"there rather than to this one."
        )
    return hint


def _add_vendor_hints_to_spf_card(checks: List[Card], raw_spf: Dict[str, Any],
                                  vendors: List[Dict], domain: str,
                                  deadline: Optional[float]) -> None:
    """Tell the SPF card about detected services its record does not cover.

    Skipped when the SPF lookup did not complete: _build_suggested_spf
    treats an empty current record as "no SPF published" and offers a
    from-scratch record, which would be a lossy replacement for whatever
    the domain actually publishes.
    """
    if not vendors or raw_spf.get("status") == "unavailable":
        return
    current_spf = raw_spf.get("record", "") or ""
    gaps = _spf_vendor_gaps(vendors, domain, raw_spf, current_spf)
    managed_by = _spf_managed_by(current_spf)
    # A hosted SPF service can authorize the receiving-only and signing-only
    # vendors without naming them, so a record that uses one gets no note.
    conditional = "" if managed_by else _conditional_include_notes(gaps)
    card = _find_card(checks, "SPF")
    if card is None:
        return
    if gaps.missing_includes and managed_by:
        _prepend_fix(card, _hosted_spf_hint(gaps.missing_vendors, managed_by))
    elif gaps.missing_includes:
        hint = _missing_include_hint(card, raw_spf, current_spf, gaps, deadline)
        _prepend_fix(card, hint + ("<br><br>" + conditional if conditional else ""))
    elif conditional:
        _prepend_fix(card, conditional)


# --- Closing steps ---

def _fill_default_pills(checks: List[Card]) -> None:
    """Every card carries a pill: its own, or the default for its status."""
    for check in checks:
        if not check.get("pill_label"):
            check["pill_label"] = _DEFAULT_PILLS.get(check.get("status"), check.get("status", ""))


def _build_advisories(domain: str, errors: List[str]) -> List[Dict[str, str]]:
    """Notes about the audit itself, shown above the cards."""
    advisories = []
    labels = domain.split(".")
    if labels[0] == "www" and len(labels) > 2:
        root_domain = ".".join(labels[1:])
        advisories.append({
            "type": "info",
            "title": "Auditing www subdomain",
            "message": (
                f"You are auditing the www subdomain. "
                f"To audit the root domain, use {root_domain}."
            ),
        })
    # Partial results: some checks timed out or errored.
    if errors:
        advisories.append({
            "type": "warning",
            "title": "Incomplete results",
            "message": (
                "Some DNS queries timed out or failed. Results may be incomplete. "
                "Try again in a few minutes."
            ),
        })
    return advisories


def _audit_subdomain_section(domain: str, raw_dmarc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Probe the common subdomains and read them against the DMARC policy."""
    try:
        probes = _run_with_timeout(_audit_subdomains, domain, timeout=CHECK_TIMEOUT)
    except Exception as e:
        log.warning("Subdomain audit failed: %s", e, exc_info=True)
        return None
    if not probes:
        return None
    return build_subdomain_audit(
        probes,
        policy=raw_dmarc.get("policy"),
        sp=raw_dmarc.get("sp"),
        np=raw_dmarc.get("np"),
        has_record=bool(raw_dmarc.get("record")),
    )


def _track_record_changes(domain: str, raw_results: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Store this audit's records and report what changed since the last one."""
    # Whether anything was stored for this domain before this audit: the
    # snapshot written below would otherwise make every audit look like a
    # later one, and the page's "now tracked" line would never show.
    try:
        first_tracked_audit = not get_all_history(domain, limit_per_type=1)
    except Exception:
        first_tracked_audit = False

    try:
        store_audit_snapshots(domain, raw_results)
        purge_old_snapshots()
    except Exception as e:
        log.debug("Snapshot storage failed: %s", e)

    record_history = {}
    try:
        record_history = get_all_history(domain)
    except Exception as e:
        log.debug("History retrieval failed: %s", e)

    change_detection = build_change_detection(raw_results, record_history)
    if first_tracked_audit:
        return {"status": "first_audit", "changes": []}
    return change_detection


def _add_cards_for_checks_never_run(checks: List[Card], domain: str, scope_set: Any) -> None:
    """A deadline that ran out skips whole phases rather than raising, so a
    scoped-in check can finish the audit having never run at all: not timed
    out, just never attempted. That is still "did not complete", the same
    state a single check's own timeout produces, so it gets the same card
    rather than silently missing from the result.
    """
    present = {c.get("name") for c in checks}
    _stub_subjects = [
        ("dmarc", "DMARC", "DMARC record"),
        ("mx", "MX Records", "MX records"),
        ("spf", "SPF", "SPF record"),
        ("dkim", "DKIM", "DKIM public key"),
        ("mta_sts", "MTA-STS", "MTA-STS policy record"),
        ("tls_rpt", "TLS-RPT", "TLS-RPT record"),
        ("bimi", "BIMI", "BIMI record"),
        ("dnssec", "DNSSEC", "DNSSEC records"),
        ("caa", "CAA", "CAA records"),
        ("nameservers", "Nameservers", "nameserver records"),
        ("dane", "DANE", "MX records, which DANE is keyed on"),
        ("ct", "Certificate Transparency", "certificate transparency logs"),
    ]
    for check_key, display_name, subject in _stub_subjects:
        if _should_include(check_key, scope_set) and display_name not in present:
            checks.append(_lookup_unavailable_card(
                display_name, {"domain": domain}, subject,
            ))


def run_full_audit(domain: str, dkim_selector: Optional[str] = None,
                   scope: Optional[str] = None,
                   progress_callback=None,
                   deadline: Optional[float] = None) -> Dict[str, Any]:
    """
    Run all security checks and return the complete audit result
    in the format expected by the frontend.

    Each check runs in a try/except so one failure doesn't kill the audit.
    Per-check timeouts prevent hung DNS queries from blocking the entire audit.

    If progress_callback is provided, it is called after each check with:
        progress_callback(step_name: str, completed: int, total: int)

    deadline: an optional time.monotonic() value. The six serial per-check
        timeouts in Phase 1 alone sum to well over a minute in the worst
        case, on top of the Phase 2 batch, the sender map and subdomain
        probing, so a caller with its own wall-clock budget (e.g. the 90s
        an HTTP request can hold open before its own proxy or load balancer
        gives up) needs to bound the whole audit, not just one check.
        Past the deadline, remaining phases are skipped rather than run, and
        any check that never got to run is marked unavailable rather than
        silently missing from the result -- the same "did not complete" that
        a single check's own timeout already reports, not a new state.
    """
    start_time = datetime.now(timezone.utc)
    checks: List[Card] = []
    raw_results: Dict[str, Any] = {}
    errors: List[str] = []

    def _time_up() -> bool:
        return _deadline_passed(deadline)

    def _failure_card(label: str, card_name: str, exc: Exception) -> Card:
        """Record a check that did not complete and return the card for it."""
        if isinstance(exc, FuturesTimeoutError):
            errors.append(f"{label}: timed out")
            return _timeout_card(card_name)
        log.warning("%s check failed: %s", label, exc, exc_info=exc)
        errors.append(f"{label}: check failed")
        return _error_card(card_name, exc)

    # Resolve scope to a set of check keys (None = run everything)
    scope = resolve_scope(scope)
    scope_set = SCOPE_CHECKS.get(scope) if scope else None
    total_checks = _count_checks_for_scope(scope_set)
    completed = 0

    def _notify(step_name):
        nonlocal completed
        completed += 1
        if progress_callback:
            progress_callback(step_name, completed, total_checks)

    # Determine which dependency checks must run even if not in scope
    needs_dmarc = scope_set is None or "dmarc" in scope_set
    needs_mx = scope_set is None or bool(scope_set & (_MX_DEPENDENTS | {"mx"}))
    needs_spf = scope_set is None or bool(scope_set & (_SPF_DEPENDENTS | {"spf"}))

    # ================================================================
    # Phase 1: tree walk, DMARC, MX, SPF and the hoisted DNSSEC check
    # ================================================================
    # The five raw checks share no inputs, so they are submitted together
    # and transformed afterwards, in the order they used to run. Only
    # transform_spf reads MX (for has_mx); _raw_check_spf does not. Each
    # future keeps the budget _run_with_timeout gave it, counted from its
    # own submission.
    _phase1 = {}

    def _submit(key, func, *args, **kwargs):
        _phase1[key] = (_shared_executor.submit(func, *args, **kwargs), time.monotonic())

    def _await(key, timeout=CHECK_TIMEOUT):
        future, submitted = _phase1[key]
        try:
            return future.result(timeout=max(0.0, submitted + timeout - time.monotonic()))
        except FuturesTimeoutError:
            # Same as _run_with_timeout: a still-queued task must not run
            # later and burn a worker on a result nobody wants.
            future.cancel()
            raise

    if not _time_up():
        if needs_dmarc:
            _submit("tree_walk", dmarc_tree_walk, domain)
            _submit("dmarc", _raw_check_dmarc, domain)
        if needs_mx:
            _submit("mx", check_mx, domain, executor=_probe_executor)
        if needs_spf:
            _submit("spf", _raw_check_spf, domain)
        if _should_include("dnssec", scope_set) or _should_include("dane", scope_set):
            _submit("dnssec", _raw_check_dnssec, domain)

    # --- DMARC Tree Walk (RFC 9989 Section 4.10) ---
    # Awaited before the DMARC card so inherited policy can inform the card
    tree_walk_result: Any = None
    if "tree_walk" in _phase1:
        try:
            tree_walk_result = _await("tree_walk")
        except Exception as e:
            log.warning("Tree Walk failed: %s", e, exc_info=True)
            errors.append("Tree Walk: check failed")
        _notify("Tree Walk")

    # --- 1. DMARC ---
    report_auth: Optional[Dict[str, Any]] = None
    if "dmarc" in _phase1:
        try:
            raw_dmarc = _await("dmarc")
            # Enrich with inherited policy (tree walk first, PSL fallback)
            _enrich_dmarc_inheritance(raw_dmarc, domain, tree_walk_result)
            raw_results["dmarc"] = raw_dmarc

            report_auth = _attach_report_authorization(raw_dmarc, domain, tree_walk_result)

            if _should_include("dmarc", scope_set):
                # Graded as a mail domain here. The card is rebuilt below if
                # the finished results show a defensive, non-mail domain.
                checks.append(transform_dmarc(raw_dmarc, tree_walk=tree_walk_result, is_no_mail=False,
                                              scope=scope))
        except Exception as e:
            failed = _failure_card("DMARC", "DMARC", e)
            if _should_include("dmarc", scope_set):
                checks.append(failed)
        _notify("DMARC")

    # Asked at most once, and only when a card is about to offer a null
    # record at this name. See _cname_target.
    _cname_memo = {}

    def _domain_cname():
        if "target" not in _cname_memo:
            _cname_memo["target"] = _cname_target(domain)
        return _cname_memo["target"]

    # --- 2. MX Records (transformed before SPF so has_mx is known) ---
    if "mx" in _phase1:
        try:
            raw_mx = _await("mx")
            raw_results["mx"] = raw_mx
            if (not raw_mx.get("records") and not raw_mx.get("has_null_mx")
                    and raw_mx.get("status") != "unavailable"):
                raw_mx["cname_target"] = _domain_cname()
            if _should_include("mx", scope_set):
                checks.append(transform_mx(raw_mx))
        except Exception as e:
            failed = _failure_card("MX", "MX Records", e)
            if _should_include("mx", scope_set):
                checks.append(failed)
        _notify("MX")

    # MX hosts this audit actually read: what the anomalies and the plan need.
    mx_seen = bool(raw_results.get("mx", {}).get("records")) or bool(raw_results.get("mx", {}).get("mx_details"))
    # An MX lookup that did not complete (SERVFAIL, timeout, an error on our
    # side) is not "no MX records". The cards that grade a domain without MX
    # differently (SPF "No mail", MTA-STS and TLS-RPT "Does not apply") grade
    # this one as a mail domain, so nothing is concluded from the unknown.
    _mx_read = raw_results.get("mx")
    mx_unread = needs_mx and (
        _mx_read is None or _mx_read.get("status") == "unavailable"
        or bool(_mx_read.get("timed_out")))
    has_mx = mx_seen or mx_unread

    # --- 3. SPF ---
    spf_record = None
    if "spf" in _phase1:
        try:
            raw_spf = _await("spf")
            raw_results["spf"] = raw_spf
            spf_record = raw_spf.get("record")
            if (not spf_record and not has_mx and raw_spf.get("status") != "unavailable"
                    and not raw_spf.get("malformed_record") and not raw_spf.get("multiple_records")):
                raw_spf["cname_target"] = _domain_cname()
            if _should_include("spf", scope_set):
                checks.append(transform_spf(raw_spf, has_mx=has_mx))
        except Exception as e:
            failed = _failure_card("SPF", "SPF", e)
            if _should_include("spf", scope_set):
                checks.append(failed)
        _notify("SPF")

    spf_execution, spf_tree_viz = _spf_views(raw_results.get("spf"))

    # ================================================================
    # Phase 2: Parallel checks (all inputs from Phase 1 are ready)
    # ================================================================
    # Positive non-mail declarations, per direction (see _receives_no_mail).
    # Absent MX alone never waives DKIM / MTA-STS / TLS-RPT / BIMI:
    # send-only subdomains have no MX and still send real mail.
    receives_no_mail = _receives_no_mail(raw_results.get("mx"), raw_results.get("spf"))
    sends_no_mail = _sends_no_mail(raw_results.get("mx"), raw_results.get("spf"))

    _note_null_mx_on_sending_domain(checks, raw_results)

    # DNSSEC is hoisted out of Phase 2 because DANE needs its verdict.
    #
    # DANE used to read it from a dict(raw_results) snapshot taken here, while
    # Phase 2 was still being assembled and before a single future had been
    # submitted. DNSSEC is itself a Phase 2 check whose result is only written
    # in the as_completed loop below, so the snapshot could never contain it
    # and _raw_check_dane fell through to its fallback branch on every audit:
    # a second full DNSKEY query, bogus probe, both DS resolution methods
    # including the parent NS walk, and a chain re-fetch, running concurrently
    # with the copy already in flight. The email_security scope runs DANE
    # with no DNSSEC card at all and still paid for a whole DNSSEC run.
    #
    # Running it once, submitted with the Phase 1 checks and awaited here,
    # removes the duplicate. DANE cannot wait on it as a future itself: DANE
    # runs on _shared_executor, and a task on that pool may not block on
    # another task in the same pool.
    _dnssec_raw = None
    _dnssec_error: Any = None
    if "dnssec" in _phase1:
        try:
            _dnssec_raw = _await("dnssec")
            raw_results["dnssec"] = _dnssec_raw
        except FuturesTimeoutError:
            _dnssec_error = "timeout"
            raw_results["dnssec"] = _dnssec_not_established(domain, timed_out=True)
        except Exception as e:
            _dnssec_error = e
            raw_results["dnssec"] = _dnssec_not_established(domain, error=str(e))

    # Each independent check is (key, run, transform, label). The label names
    # the card a timeout or an error produces.
    _parallel_checks: List[Tuple[str, Any, Any, str]] = []

    if _should_include("mta_sts", scope_set):
        _parallel_checks.append(("mta_sts",
            lambda: check_mta_sts(domain),
            lambda raw: transform_mta_sts(raw, domain, has_mx=has_mx, non_mail=receives_no_mail),
            "MTA-STS"))

    if _should_include("tls_rpt", scope_set):
        _parallel_checks.append(("tls_rpt",
            lambda: check_tls_rpt(domain),
            lambda raw: transform_tls_rpt(raw, domain, has_mx=has_mx, non_mail=receives_no_mail),
            "TLS-RPT"))

    if _should_include("bimi", scope_set):
        _bimi_context = _bimi_dmarc_context(domain, raw_results.get("dmarc") or {}, tree_walk_result)
        _parallel_checks.append(("bimi",
            lambda: check_bimi(domain, **_bimi_context),
            lambda raw: transform_bimi(raw, domain, has_mx=has_mx, non_mail=sends_no_mail),
            "BIMI"))

    if _should_include("dnssec", scope_set):
        # Already computed above. Re-raising here routes a failed hoist through
        # the same timeout and error card handling every other Phase 2 check
        # gets, rather than duplicating that logic at the hoist.
        def _dnssec_hoisted():
            if isinstance(_dnssec_error, Exception):
                raise _dnssec_error
            if _dnssec_error == "timeout":
                raise FuturesTimeoutError("DNSSEC check timed out")
            return _dnssec_raw
        _parallel_checks.append(("dnssec",
            _dnssec_hoisted,
            lambda raw: transform_dnssec(raw, domain),
            "DNSSEC"))

    if _should_include("caa", scope_set):
        _parallel_checks.append(("caa",
            lambda: _raw_check_caa(domain),
            lambda raw: transform_caa(raw, domain),
            "CAA"))

    if _should_include("nameservers", scope_set):
        _parallel_checks.append(("nameservers",
            lambda: _raw_check_nameservers(domain),
            lambda raw: transform_nameservers(raw, domain),
            "Nameservers"))

    if _should_include("dane", scope_set):
        # DANE needs raw_results for MX info and the DNSSEC verdict. The
        # snapshot now carries dnssec because it is hoisted above.
        _dane_raw = dict(raw_results)
        _parallel_checks.append(("dane",
            lambda: _raw_check_dane(domain, _dane_raw),
            lambda raw: transform_dane(raw, domain),
            "DANE"))

    if _should_include("dkim", scope_set):
        if dkim_selector and dkim_selector.strip():
            _dkim_sel = dkim_selector.strip()
            _parallel_checks.append(("dkim",
                lambda: _lookup_dkim_selector(domain, _dkim_sel),
                lambda raw: transform_dkim(raw, domain, has_mx=has_mx, non_mail=sends_no_mail), "DKIM"))
        else:
            _spf_rec = spf_record  # capture
            # A hosted mailbox provider (Google Workspace, Microsoft 365) or a
            # resigning relay (Proofpoint, Mimecast) both receive and sign
            # mail on the same platform, so its MX hostnames imply the same
            # DKIM selectors an SPF include for it would. Already resolved in
            # Phase 1, so this costs no extra lookup.
            _mx_hosts = [
                d["hostname"] for d in raw_results.get("mx", {}).get("mx_details", [])
                if d.get("hostname")
            ]
            def _dkim_progress(found_count):
                if progress_callback:
                    progress_callback(f"DKIM:{found_count}", completed, total_checks)
            _parallel_checks.append(("dkim",
                lambda: smart_dkim_check(domain, _spf_rec, mx_hosts=_mx_hosts,
                                         progress_callback=_dkim_progress,
                                         executor=_dkim_executor),
                lambda raw: transform_dkim(raw, domain, has_mx=has_mx, non_mail=sends_no_mail), "DKIM"))

    if _should_include("ct", scope_set):
        _ct_raw = dict(raw_results)
        _parallel_checks.append(("ct",
            lambda: _raw_check_ct(domain, _ct_raw),
            lambda raw: transform_ct(raw, domain),
            "Certificate Transparency"))

    # Submit all Phase 2 checks in parallel. None if the deadline already
    # passed in Phase 1: every one of these would need the same "did not
    # complete" stub the individual per-check timeout already produces, and
    # skipping the submission does that in one place instead of one per
    # check.
    _p2_futures = {}
    if not _time_up():
        for key, run_fn, transform_fn, label in _parallel_checks:
            future = _shared_executor.submit(run_fn)
            _p2_futures[future] = (key, transform_fn, label)

    # --- Sender map (Sendermap), started here and read after Phase 2 ---
    # Started once DKIM has its answer (see _SenderMapRun); with no DKIM
    # check in this run there is nothing to wait for.
    _email_checks = {"dmarc", "spf", "dkim", "mx"}
    _map_in_scope = scope_set is None or bool(scope_set & _email_checks)
    sender_map_run = _SenderMapRun(domain, deadline, _map_in_scope)
    if not any(key == "dkim" for key, _t, _l in _p2_futures.values()):
        sender_map_run.start(raw_results.get("dkim"))

    # Desired card ordering (DKIM inserted at position 2 later)
    _CARD_ORDER = ["mta_sts", "tls_rpt", "bimi", "dnssec", "caa",
                    "nameservers", "dane", "ct"]
    _p2_cards: Dict[str, Card] = {}
    _p2_transforms: Dict[str, Any] = {}  # key -> transform, for a card built from a completed lookup
    _dkim_timed_out = {"found_selectors": [], "tested_count": 0, "timed_out": True}

    # The budget belongs on as_completed, not on future.result. as_completed
    # only ever yields futures that are already done, so a timeout on result()
    # below can never fire and the batch would block until the slowest check
    # finishes. That matters because the DNSSEC retry resolver runs with a 60
    # second lifetime, and one stalled DNSKEY query would hold a concurrency
    # slot for a minute with nothing above it capping the wall clock.
    try:
        for future in as_completed(_p2_futures, timeout=CHECK_TIMEOUT + 5):
            key, transform_fn, label = _p2_futures[future]
            try:
                raw = future.result(timeout=CHECK_TIMEOUT + 5)
                raw_results[key] = raw
                _p2_cards[key] = transform_fn(raw)
                _p2_transforms[key] = transform_fn
            except Exception as e:
                if key == "dkim" and isinstance(e, FuturesTimeoutError):
                    raw_results["dkim"] = dict(_dkim_timed_out)
                _p2_cards[key] = _failure_card(label, label, e)
            if key == "dkim":
                sender_map_run.start(raw_results.get("dkim"))
            _notify(label)
    except FuturesTimeoutError:
        # The batch budget expired. Everything still unfinished gets the same
        # timeout card the per-future handler would have given it.
        log.warning(
            "Phase 2 batch for %s hit the %ss budget; %d of %d checks finished",
            domain, CHECK_TIMEOUT + 5, len(_p2_cards), len(_p2_futures),
        )
        for future, (key, transform_fn, label) in _p2_futures.items():
            if key not in _p2_cards:
                future.cancel()
                if key == "dkim":
                    raw_results["dkim"] = dict(_dkim_timed_out)
                _p2_cards[key] = _failure_card(label, label, FuturesTimeoutError())
                _notify(label)

    # The CT check runs beside the CAA check, so it cannot read CAA's answer
    # while it runs, and its certificate list may come from a day-old cache.
    # The comparison is made here, from this audit's CAA result. With no CAA
    # result (timed out, failed) nothing is compared.
    if "ct" in _p2_transforms and isinstance(raw_results.get("ct"), dict):
        try:
            raw_results["ct"] = _ct_compare_with_caa(raw_results["ct"], raw_results.get("caa"))
            _p2_cards["ct"] = _p2_transforms["ct"](raw_results["ct"])
        except Exception:
            log.warning("CT against CAA comparison failed", exc_info=True)

    # --- Sender map (Sendermap), read ---
    # Before the DKIM card goes in, so the card names each key's provider
    # from the map. A map that does not finish leaves the vendor panel not
    # assessed: no vendors listed, no missing records claimed. A DKIM check
    # that never finished (the batch budget ran out) starts the map here.
    _zone_dropping = _dkim_queries_dropped(raw_results.get("dkim"))
    sender_map_run.start(raw_results.get("dkim"))
    sender_map = sender_map_run.result()
    if _map_in_scope:
        # The step is counted in total_checks, so a skipped map (dropping
        # zone, no time left) still completes it.
        _notify("Vendor Fingerprinting")
    if sender_map is not None:
        raw_results["sendermap"] = sender_map.to_dict()
        _map_keys = map_dkim_providers(sender_map)
        if _map_keys and "dkim" in _p2_transforms and raw_results.get("dkim"):
            raw_results["dkim"]["map_providers"] = _map_keys
            try:
                _p2_cards["dkim"] = _p2_transforms["dkim"](raw_results["dkim"])
            except Exception:
                log.warning("DKIM card with the map's providers failed", exc_info=True)

    # Insert DKIM card at position 2 (after DMARC+SPF), others in order
    if "dkim" in _p2_cards:
        dkim_pos = min(2, len(checks))
        checks.insert(dkim_pos, _p2_cards.pop("dkim"))
    for key in _CARD_ORDER:
        if key in _p2_cards:
            checks.append(_p2_cards[key])

    # --- APRF (draft standard) ---
    # After Phase 2 because the selector names come from the DKIM result.
    # Informational: the card goes in draft_standards, never in checks, so
    # the tallies, Protocol Coverage, the plan, the executive summary and the
    # biggest risk callout cannot see it.
    draft_standards: List[Card] = []
    if (scope or "complete") in APRF_SCOPES:
        draft_standards.append(_aprf_card(
            domain, raw_results.get("dkim"), tree_walk_result, deadline,
            non_mail=sends_no_mail))

    # --- Defensive DNS pattern: a domain that declares it handles no mail ---
    defensive_signals, is_defensive = _detect_defensive_dns(raw_results)

    if is_defensive:
        _waive_mail_cards_on_defensive_domain(
            checks, receives_no_mail=receives_no_mail, sends_no_mail=sends_no_mail)
    _soften_warnings_on_absent_cards(checks)
    if is_defensive:
        _regrade_dmarc_card_as_no_mail(
            checks, raw_results.get("dmarc"), defensive_signals, tree_walk_result, scope)

    # --- DMARC Evaluation Summary (post-processor, zero DNS queries) ---
    dmarc_eval = None
    if raw_results.get("dmarc"):
        try:
            from spf_execution_engine import build_dmarc_evaluation
            _dkim_card = _find_card(checks, "DKIM") or {}
            dmarc_eval = build_dmarc_evaluation(
                raw_results.get("dmarc", {}),
                raw_results.get("spf", {}),
                raw_results.get("dkim", {}),
                tree_walk_result,
                dkim_confirmed=_dkim_card.get("status") != "unavailable",
                is_no_mail=is_defensive,
                # The DKIM card's own outbound rule, not is_defensive: a null
                # MX with a sending SPF record still sends, and signs.
                dkim_not_applicable=sends_no_mail,
            )
        except Exception:
            log.debug("DMARC evaluation failed", exc_info=True)

    # --- DMARC Alignment Cross-Check ---
    if _should_include("dmarc", scope_set):
        _crosscheck_dmarc_alignment(checks, raw_results, tree_walk_result)

    # --- Vendor list for frontend ---
    # "assessed" when the sender map finished, "unavailable" when it ran out
    # of time or failed (the panel then reads like a DKIM card whose lookup
    # did not complete), None when the scope has no email checks.
    vendors = _format_vendors(sender_map,
                              _unusable_dkim_names(raw_results.get("dkim"), domain))
    vendors_status = None
    if _map_in_scope:
        vendors_status = "assessed" if sender_map is not None else "unavailable"
    # Why the panel is not checked when the reason is not time: the page and
    # the PDF pick their words from it.
    vendors_reason = ("queries_dropped"
                      if vendors_status == "unavailable" and _zone_dropping else None)

    # --- Provider Intelligence (Prompt 19) ---
    provider_intelligence = _build_provider_intelligence(raw_results, checks)

    _add_vendor_hints_to_spf_card(checks, raw_results.get("spf", {}), vendors, domain, deadline)

    # The banner flag (is_defensive) counts signals; this is the narrower
    # fact the texts need. A null MX speaks for receiving only (RFC 7505), so
    # a null MX domain with a sending SPF record still sends mail.
    no_mail_domain = is_defensive and sends_no_mail
    _notify("Scoring")

    # --- Anomaly Detection ("What's Unusual") ---
    try:
        anomalies = detect_anomalies(raw_results, mx_seen, no_mail_domain, tree_walk=tree_walk_result)
    except Exception:
        log.debug("Anomaly detection failed", exc_info=True)
        anomalies = []

    # --- Authentication Resilience Analysis ---
    try:
        resilience_result = _build_resilience_analysis(raw_results, checks, has_mx,
                                                       no_mail_domain, tree_walk=tree_walk_result)
    except Exception:
        log.debug("Resilience analysis failed", exc_info=True)
        resilience_result = None

    _fill_default_pills(checks)
    advisories = _build_advisories(domain, errors)

    # --- Subdomain Discovery & Audit ---
    subdomain_audit = None
    if needs_dmarc and not raw_results.get("dmarc", {}).get("is_subdomain") and not _time_up():
        subdomain_audit = _audit_subdomain_section(domain, raw_results.get("dmarc", {}))

    # --- Snapshot storage & change detection ---
    change_detection = _track_record_changes(domain, raw_results)
    consistency = build_consistency_findings(raw_results, checks)

    if _time_up():
        _add_cards_for_checks_never_run(checks, domain, scope_set)

    # Doc 67: every card says what its protocol is before it says what is
    # wrong with it. Stamped here, on the finished list, so the stub cards a
    # deadline produced above get the line too.
    attach_what_this_is(checks)
    attach_reject_dkim_note(checks, raw_results.get("dkim"), non_mail=sends_no_mail)

    # --- Assemble final response ---
    elapsed = (datetime.now(timezone.utc) - start_time).total_seconds()
    _roadmap = build_security_roadmap(checks, is_no_mail=is_defensive, has_mx=mx_seen,
                                      domain=domain, scope=scope, vendors=vendors)

    return {
        "domain": domain,
        "timestamp": start_time.isoformat(),
        "elapsed_seconds": round(elapsed, 2),
        "checks": checks,
        "anomalies": anomalies,
        "vendors": vendors,
        "vendors_status": vendors_status,
        "vendors_reason": vendors_reason,
        # Sendermap's map as it made it (SenderMap.to_dict(), the
        # sendermap/1 contract), or None when it did not run or finish.
        "sendermap": raw_results.get("sendermap"),
        "provider_intelligence": provider_intelligence,
        "tree_walk": tree_walk_result,
        "spf_execution": spf_execution,
        "dmarc_eval": dmarc_eval,
        "report_chain": report_auth,
        "spf_tree": spf_tree_viz,
        "scope": scope or "complete",
        # The selector this run was given, so the PDF's re-test link can
        # carry it. None when the audit probed the common names.
        "dkim_selector": (dkim_selector or "").strip() or None,
        # When the lookups ran. A cached result is served later, so the web
        # page and the PDF print this rather than their own clock.
        "audited_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "defensive_dns": is_defensive,
        "defensive_signals": defensive_signals,
        "resilience": resilience_result,
        "security_roadmap": _roadmap,
        "executive_summary": build_executive_summary(checks, _roadmap,
                                                     is_no_mail=no_mail_domain, scope=scope),
        # Gmail, Yahoo and Microsoft sender requirements (2026-10-25); None
        # when this run did not read SPF, DKIM and DMARC.
        "sender_requirements": (None if no_mail_domain else build_sender_requirements(checks)),
        # The DNS host and its steps for adding a record (dns_hosts.py), or
        # None when the nameservers do not all belong to one known host.
        "dns_host": _dns_host(domain, raw_results),
        "subdomain_audit": subdomain_audit,
        "change_detection": change_detection,
        "consistency_findings": consistency,
        "advisories": advisories if advisories else None,
        "draft_standards": draft_standards,
    }


# ============================================================
# Vendor Detection
# ============================================================

def _live_dkim_selectors(raw_dkim: Optional[Dict]) -> List[Dict]:
    from result_transformer import _split_dkim_selectors
    live, _retired = _split_dkim_selectors((raw_dkim or {}).get("found_selectors") or [])
    return live


# What each kind of claim in the sender map reads as in the panel's source
# list, and which side of the domain's mail it shows: MX kinds are inbound;
# SPF, DKIM, bounce and tracking kinds are outbound. A delegation, a token,
# an autodiscover CNAME, a revoked or dangling key and a report address show
# neither. A kind not listed (the website and certificate log sources, which
# the audit's DNS-only map never runs) reads as Sendermap words it.
_KIND_SOURCE = {
    Kind.MX: ("MX", "inbound"),
    Kind.SUBDOMAIN_MAILBOX: ("subdomain MX", "inbound"),
    Kind.SUBDOMAIN_MX: ("subdomain MX", "inbound"),
    Kind.MTA_STS: ("MTA-STS", "inbound"),
    Kind.SPF_INCLUDE: ("SPF", "outbound"),
    Kind.SPF_NETWORK: ("SPF", "outbound"),
    Kind.SPF_EVALUATED: ("SPF", "outbound"),
    Kind.DKIM_CNAME: ("DKIM CNAME", "outbound"),
    Kind.DKIM_NAME: ("DKIM", "outbound"),
    Kind.RETURN_PATH: ("return path CNAME", "outbound"),
    Kind.TRACKING: ("tracking CNAME", "outbound"),
    Kind.DELEGATION: ("NS delegation", None),
    Kind.TOKEN: ("TXT", None),
    Kind.AUTODISCOVER: ("autodiscover CNAME", None),
    Kind.DKIM_REVOKED: ("revoked DKIM key", None),
    Kind.DKIM_DANGLING: ("dangling DKIM CNAME", None),
    Kind.DMARC_REPORTS: ("DMARC reports", None),
    Kind.TLSRPT_REPORTS: ("TLS-RPT reports", None),
}
_SIDES = ("outbound", "inbound")

# Sendermap's four tiers, strongest first. In use: MX, mail is delivered
# there now. Configured: an SPF include or network, a DKIM key the vendor
# hosts through a CNAME, a return path, tracking or delegation. Likely: a
# DKIM key known only by its selector name. Account only: a verification
# token, an autodiscover CNAME or a revoked or dangling key, a trace of an
# account with nothing set up to send through it. A reporting service has
# no tier: nothing shows that it sends.
VENDOR_TIERS = tuple(t.value for t in Tier)


def _claim_signal(claim: Claim) -> Dict:
    """One claim as the panel reads it: what kind of record, where, and the
    record itself."""
    source, _side = _KIND_SOURCE.get(claim.kind, (claim.kind.value, None))
    return {"source": source, "where": claim.where, "record": str(claim.evidence)}


def _receiving_only_spf_line(name: str, where: str) -> str:
    """What a vendor seen only on the receiving side is told about SPF: the
    include is conditional on the service also sending (issue 270)."""
    return (f"{name} receives your mail. If it also sends your mail, its "
            f"include belongs in your SPF record at {where}.")


def _signing_only_spf_line(name: str, where: str) -> str:
    """What a vendor seen only by a DKIM key is told about SPF: the key shows
    it signs as the domain, not whose address is in the envelope sender."""
    return (f"{name} signs your mail with a DKIM key. If it also sends with "
            f"your domain as the envelope sender, its include belongs in your "
            f"SPF record at {where}.")


def _setup_missing(service: Service, receiving_only: bool = False,
                   signing_only: bool = False) -> List[str]:
    """The records a service's documented setup requires that the map shows
    missing, each with what was asked. An optional record the domain does
    not publish is a choice, not a gap, and an item the map could not check
    says nothing, so neither is listed.

    receiving_only is True when the only evidence for the service is MX (or
    another inbound record). Its SPF item is then conditional: an MX says
    mail is delivered there, not that the service sends as the domain."""
    missing = []
    for setup in service.setups:
        for item in setup.items:
            if item.state is not State.MISSING or item.need is not Need.REQUIRED:
                continue
            if receiving_only and item.record == "spf":
                missing.append(_receiving_only_spf_line(service.name, setup.where))
                continue
            if signing_only and item.record == "spf":
                missing.append(_signing_only_spf_line(service.name, setup.where))
                continue
            word = SETUP_WORDS.get(item.record, item.record)
            line = f"No {word} for {service.name} at {setup.where}"
            if item.detail:
                line += f": {item.detail}"
            if item.asked:
                line += f". Asked: {item.asked}"
            missing.append(line + ".")
    return missing


def _unusable_dkim_names(raw_dkim: Optional[Dict], domain: str) -> Set[str]:
    """The selector names whose key the DKIM check read and receivers cannot
    use (dkim_formatter.dkim_key_usable), as "<selector>._domainkey.<domain>".
    The sender map credits a service with the key at such a name; the vendor
    panel reads this to say the key is not a working one."""
    return {
        f"{sel['selector']}._domainkey.{domain}".lower()
        for sel in _live_dkim_selectors(raw_dkim)
        if sel.get("selector") and sel.get("record") and not dkim_key_usable(sel["record"])
    }


def _format_vendors(sender_map: Optional[SenderMap],
                    unusable_keys: Optional[Set[str]] = None) -> List[Dict]:
    """The vendor panel's rows, one per service in the sender map.

    Each row keeps the fields the page and the PDF read: name, category,
    tier, detected_via (the sides its claims show), sources (one label per
    kind of record), role (sender, account or reporting) and missing. signals
    carries every claim with the record it shows, the record that decided
    the tier first. Account only and reporting services list nothing
    missing: a token or a report address says nothing about a setup.

    unusable_keys names the DKIM keys the DKIM card fails as unusable
    (_unusable_dkim_names). The map sees a key at the name and calls the
    setup complete, so a sender whose key is one of them gets a line saying
    the key does not work.
    """
    if sender_map is None:
        return []
    vendors = []
    for service in sender_map.services:
        decided = service.decided_by
        claims = [decided] + [c for c in service.claims if c is not decided]
        sides, sources = set(), []
        for claim in claims:
            source, side = _KIND_SOURCE.get(claim.kind, (claim.kind.value, None))
            if source not in sources:
                sources.append(source)
            if side:
                sides.add(side)
        if service.role is Role.REPORTING:
            role = "reporting"
        elif service.tier is Tier.ACCOUNT_ONLY:
            role = "account"
        else:
            role = "sender"
        detected_via = " + ".join(s for s in _SIDES if s in sides)
        apex = sender_map.domain.lower().rstrip(".")
        at_apex = {_KIND_SOURCE.get(c.kind, (c.kind.value, None))[0] for c in claims
                   if (c.where or "").lower().rstrip(".") == apex}
        signing_only = bool(at_apex) and at_apex <= _SIGNING_SOURCES
        vendors.append({
            "name": service.name,
            "category": service.category,
            "tier": service.tier.value if service.tier else None,
            "detected_via": detected_via or None,
            "sources": sources,
            "signals": [_claim_signal(c) for c in claims],
            "role": role,
            "missing": (_setup_missing(service, receiving_only=sides == {"inbound"},
                                       signing_only=signing_only)
                        if role == "sender" else []),
        })
        if role == "sender":
            for name in dict.fromkeys(
                    c.evidence.name.lower() for c in claims
                    if c.kind in (Kind.DKIM_CNAME, Kind.DKIM_NAME)):
                if name in (unusable_keys or ()):
                    vendors[-1]["missing"].append(
                        f"The DKIM key for {service.name} at {name} is one receivers "
                        "cannot use. See the DKIM card.")
    # Strongest tier first; reporting services last.
    return sorted(vendors, key=lambda v: (v["role"] == "reporting",
                                          VENDOR_TIERS.index(v["tier"]) if v["tier"] else len(VENDOR_TIERS),
                                          v["name"].lower()))


# ============================================================
# Authentication Resilience Analysis
# ============================================================

def _build_resilience_analysis(
    raw_results: Dict,
    checks: List[Dict],
    has_mx: bool,
    is_defensive: bool,
    tree_walk: Optional[Dict] = None,
) -> Dict:
    """Analyze authentication resilience posture.

    Evaluates how well the domain can survive the failure of any single
    authentication mechanism (SPF, DKIM, DMARC) and returns a structured
    summary suitable for frontend display.

    Args:
        raw_results: Raw check outputs keyed by check name.
        checks: Transformed frontend-ready check cards.
        has_mx: True if the domain has MX records.
        is_defensive: True if the domain is a non-mail defensive DNS domain.
        tree_walk: Tree walk result for inherited DMARC policy detection.

    Returns:
        Dict with keys: level, summary, mechanisms, risk.
    """
    raw_spf = raw_results.get("spf") or {}
    raw_dkim = raw_results.get("dkim") or {}
    raw_dmarc = raw_results.get("dmarc") or {}

    # A lookup that never completed leaves "record" and "policy" empty, and
    # every branch below reads that emptiness as absence. Without these flags
    # this section states that records are missing when it never read them.
    # The DKIM branch already models the inconclusive case; SPF and DMARC
    # follow the same shape.
    spf_unavailable = raw_spf.get("status") == "unavailable"
    dmarc_unavailable = (
        raw_dmarc.get("status") == "unavailable"
        or bool(raw_dmarc.get("inheritance_lookup_failed"))
    )

    from spf_execution_engine import _spf_permerror

    # -- SPF mechanism status --
    spf_record = raw_spf.get("record")
    # Two v=spf1 records leave "record" None with both in multiple_records, and
    # the else branch below reads that emptiness as "No SPF record found." The
    # card says "2 SPF records published" in the same report.
    spf_multiple = raw_spf.get("multiple_records") or []
    spf_lookup_count = raw_spf.get("lookup_count") or 0
    if spf_unavailable:
        spf_status = "inconclusive"
        spf_note = (
            "The SPF lookup did not complete, so this audit did not learn whether an "
            "SPF record exists. This is not a finding about the domain. Re-run the "
            "audit in a few minutes."
        )
    elif spf_multiple:
        # Same status as the lookup overflow, and for the same reason: a
        # PermError means SPF supplies no alignment path for DMARC.
        spf_status = "broken"
        spf_note = (
            f"{len(spf_multiple)} SPF records are published. RFC 7208 section 4.5 "
            "requires exactly one, so receivers return PermError instead of choosing "
            "between them. SPF cannot provide a DMARC alignment path in this state, "
            "which leaves DKIM as the only viable authentication mechanism."
        )
    elif spf_record and spf_lookup_count > 10:
        spf_status = "broken"
        spf_note = (
            f"SPF record exceeds the 10-lookup limit ({spf_lookup_count} lookups). "
            "Receivers will return PermError, which means SPF cannot provide a DMARC alignment path. "
            "This leaves DKIM as the only viable authentication mechanism."
        )
    elif spf_record and _spf_permerror(raw_spf):
        # Every other PermError the SPF card fails on: a syntax error, a
        # broken include, a loop, more than two void lookups. This block
        # said "SPF record is valid" and "SPF is functional" beside the red
        # card (#342).
        spf_status = "broken"
        spf_note = (
            "The SPF record has an error that makes receivers return PermError "
            "(see the SPF card), so SPF cannot provide a DMARC alignment path. "
            "This leaves DKIM as the only viable authentication mechanism."
        )
    elif _publishes_null_spf(raw_spf):
        # v=spf1 -all authorizes nobody. The generic note below said SPF
        # "verifies that the sending server's IP address is authorized" and
        # warned about forwarding, for a record that authorizes no server.
        spf_status = "pass"
        spf_note = (
            "The SPF record is v=spf1 -all, which authorizes no server to send "
            "mail as this domain. That is correct for a domain that sends no "
            "mail: any message claiming to come from it fails SPF."
        )
    elif spf_record:
        spf_status = "pass"
        spf_note = (
            (f"An SPF record is published. At least {spf_lookup_count} of the 10 "
               "lookups are used; one did not complete, so the total is not known. "
               if raw_spf.get("spf_indeterminate") or raw_spf.get("lookup_truncated")
               else f"SPF record is valid ({spf_lookup_count}/10 lookups used). ") +
            "SPF verifies that the sending server's IP address is authorized by the domain owner. "
            "However, SPF breaks when mail is forwarded because the forwarding server's IP "
            "is not in the original domain's SPF record."
        )
    elif not has_mx and (raw_results.get("mx") or {}).get("status") != "unavailable":
        # The SPF card grades no SPF on a domain with no MX as amber "No
        # mail", not red "Missing", and this row has to say the same. An MX
        # lookup that timed out is not "no MX": it falls through to missing.
        spf_status = "no_mail"
        spf_note = (
            "No SPF record and no MX records. This domain does not appear to send "
            "email, so SPF has nothing to authorize."
        )
    else:
        spf_status = "missing"
        spf_note = (
            "No SPF record found. Without SPF, receivers cannot verify "
            "whether a sending server is authorized to send mail for this domain."
        )

    # -- DKIM mechanism status --
    # A selector publishing an empty p= is a retired key, not a working one.
    # Counting those as detected told a domain with four revoked selectors and
    # nothing live that it had "broad coverage across multiple email services".
    from result_transformer import _split_dkim_selectors, _usable_dkim_selectors
    _live_selectors, revoked_selectors = _split_dkim_selectors(
        raw_dkim.get("found_selectors") or []
    )
    # Detected means a key receivers can verify against. A live key the DKIM
    # card fails as unusable is a broken path, not a second one.
    found_selectors = _usable_dkim_selectors(raw_dkim.get("found_selectors") or [])
    _broken_selectors = [s for s in _live_selectors if s not in found_selectors]
    dkim_tested = "dkim" in raw_results
    dkim_timed_out = raw_dkim.get("timed_out", False) or any(
        c.get("name") == "DKIM" and "timed out" in (c.get("verdict") or "").lower()
        for c in checks
    )
    # The DKIM card reads a domain with no live key and a null MX or null SPF
    # as not applicable, and this row has to say the same. It used to say
    # DKIM "may well be configured" beside a card reading N/A.
    _non_mail = _sends_no_mail(raw_results.get("mx"), raw_results.get("spf"))
    if not dkim_tested:
        dkim_status = "inconclusive"
        dkim_note = "DKIM check was not included in this audit scope."
    elif _non_mail and not found_selectors:
        dkim_status = "not_applicable"
        dkim_note = (
            "This domain declares that it does not send email (null MX or a null "
            "SPF record), so it has nothing to sign. DKIM does not apply."
        )
    elif dkim_timed_out:
        dkim_status = "inconclusive"
        dkim_note = (
            "DKIM selector lookups went unanswered by this domain's nameservers. "
            if raw_dkim.get("stopped_reason") in ("queries_dropped", "queries_failed")
            else "DKIM check timed out before completing. "
        ) + "DKIM may be configured with custom selectors. Cannot determine status."
    elif found_selectors:
        dkim_status = "detected"
        sel_names = [s.get("selector", "") for s in found_selectors if s.get("selector")]
        sel_count = len(sel_names)
        sel_list = f"Selectors found: {', '.join(sel_names)}." if sel_names else ""
        if sel_count >= 5:
            coverage = (
                f"{sel_count} DKIM selectors detected. "
            )
        elif sel_count >= 2:
            coverage = (
                f"{sel_count} DKIM selectors detected across multiple services. "
            )
        else:
            coverage = "DKIM key detected. "
        dkim_note = (
            f"{coverage}"
            "DKIM signs each message with a cryptographic signature that travels with the email. "
            "Unlike SPF, DKIM survives forwarding because the signature is attached to the message itself, "
            f"not tied to the sending server's IP. {sel_list}"
        )
    elif _broken_selectors:
        # Keys are published and none of them can verify a signature.
        dkim_status = "broken"
        _n = len(_broken_selectors)
        _names = ", ".join(s.get("selector", "") for s in _broken_selectors if s.get("selector"))
        dkim_note = (
            f"{'A DKIM key is' if _n == 1 else f'{_n} DKIM keys are'} published"
            f"{f' ({_names})' if _names else ''}, but receivers cannot use "
            f"{'it' if _n == 1 else 'them'}, so no signature made with "
            f"{'it' if _n == 1 else 'them'} can pass. The DKIM card says what is wrong. "
            "Until it is fixed, DKIM is not a working path to DMARC alignment."
        )
    elif raw_dkim.get("wildcard_detected"):
        dkim_status = "inconclusive"
        dkim_note = (
            "DKIM selector names were not looked up, because a wildcard DNS record on "
            "this domain answers every selector name with a key. This audit did not "
            "establish whether DKIM is in use."
        )
    elif revoked_selectors:
        # Retired keys and nothing live. Not detected, but not absent either:
        # the probe can only look up names it guessed.
        dkim_status = "inconclusive"
        _n = len(revoked_selectors)
        dkim_note = (
            f"{_n} selector{'s' if _n != 1 else ''} publish"
            f"{'' if _n != 1 else 'es'} an empty p=, which is how RFC 6376 retires a "
            "key, so nothing signs with "
            f"{'them' if _n != 1 else 'it'} and nothing is wrong with "
            f"{'them' if _n != 1 else 'it'}. No live key was found. DKIM selector names "
            "are chosen by each mail service and are not publicly enumerable, so this "
            "audit cannot say whether the domain signs under a selector it did not test."
        )
    else:
        dkim_status = "inconclusive"
        dkim_note = (
            "No DKIM keys were found among common selectors tested. "
            "DKIM selector names are chosen by each mail service and are not publicly enumerable, "
            "so DKIM may well be configured with selectors this audit did not test. "
            "This audit did not establish whether DKIM is in use."
        )

    # -- DMARC mechanism status --
    # Check for inherited policy (set by _enrich_dmarc_inheritance)
    _inherited = (
        not dmarc_unavailable
        and (not raw_dmarc.get("record") or raw_dmarc.get("multiple_records"))
        and raw_dmarc.get("is_subdomain")
        and raw_dmarc.get("inherited_policy")
    )
    if _inherited:
        _inh_policy = raw_dmarc["inherited_policy"].lower()
        _inh_source = raw_dmarc.get("inherited_from", "organizational domain")
        _inh_tag = raw_dmarc.get("applied_tag", "p")
        _tag_label = {"sp": "sp=", "np": "np=", "p": "p="}.get(_inh_tag, f"{_inh_tag}=")
        _inh_method = raw_dmarc.get("inheritance_method", "psl")
        _method_label = "RFC 9989 tree walk" if _inh_method == "tree_walk" else "RFC 7489 organizational domain fallback (Public Suffix List)"
        dmarc_policy = _inh_policy
    else:
        dmarc_policy = (raw_dmarc.get("policy") or "").lower().strip()

    if dmarc_unavailable:
        dmarc_status = "inconclusive"
        dmarc_note = (
            "The DMARC lookup did not complete, so this audit did not learn whether a "
            "DMARC record exists or what policy it sets. This is not a finding about "
            "the domain. Re-run the audit in a few minutes."
        )
    elif _inherited and _inh_policy in ("reject", "quarantine"):
        dmarc_status = _inh_policy
        dmarc_note = (
            f"No DMARC record at this subdomain, but it inherits {_tag_label}{_inh_policy} "
            f"from the organizational domain {_inh_source}. "
        )
        if _inh_policy == "reject":
            dmarc_note += (
                "Messages that fail both SPF and DKIM alignment will be rejected."
            )
        else:
            dmarc_note += (
                "Failing messages will be routed "
                "to the spam or junk folder."
            )
        dmarc_note += (
            f" Discovery method: {_method_label}. "
            ""
        )
    elif _inherited and _inh_policy == "none":
        dmarc_status = "none"
        dmarc_note = (
            f"No DMARC record at this subdomain. It inherits {_tag_label}none "
            f"from {_inh_source} (monitoring only, no enforcement). "
            f"Discovery method: {_method_label}. "
            "Publishing a dedicated record with p=quarantine or p=reject would provide "
            "direct protection for this subdomain."
        )
    elif not raw_dmarc.get("record"):
        dmarc_status = "missing"
        dmarc_note = (
            "No DMARC record found. Without DMARC, there is no policy telling receivers "
            "what to do with messages that fail SPF and DKIM. Receivers have no policy for "
            "mail that fails authentication for this domain."
        )
    elif (any(e.get("severity") == "error" for e in raw_dmarc.get("syntax_errors") or [])
          or any(i.get("severity") == "error"
                 and not (i.get("issue") or "").startswith("External report destination")
                 for i in raw_dmarc.get("issues") or [])):
        # The DMARC card fails on these (a duplicated tag, an unreadable
        # separator, a character receivers cannot parse). Reading the policy
        # out of such a record said "DMARC is enforcing" beside a headline
        # that said receivers ignore it (#362).
        dmarc_status = "none"
        dmarc_note = (
            "A DMARC record is published, but it has an error that can make "
            "receivers ignore it (see the DMARC card), so this audit does not "
            "count its policy as enforced."
        )
    elif dmarc_policy == "reject":
        dmarc_status = "reject"
        dmarc_note = (
            "DMARC policy is p=reject, the strongest enforcement level. "
            "Messages that fail both SPF and DKIM alignment will be rejected. "
            "Spoofed mail from this domain should not reach inboxes."
        )
    elif dmarc_policy == "quarantine":
        dmarc_status = "quarantine"
        dmarc_note = (
            "DMARC policy is p=quarantine. Messages that fail authentication are routed "
            "to the spam or junk folder instead of the inbox. This is one step below p=reject, "
            "which blocks failing messages entirely."
        )
    elif dmarc_policy == "none":
        dmarc_status = "none"
        dmarc_note = (
            "DMARC policy is p=none (monitoring only). p=none requests no action, so each "
            "receiver applies only its own filtering to mail that fails. This is useful for "
            "collecting aggregate reports "
            "before enforcing, but provides no protection against spoofing."
        )
    else:
        dmarc_status = "none"
        dmarc_note = "DMARC record exists but policy could not be determined."

    mechanisms = {
        "spf": {"status": spf_status, "note": spf_note},
        "dkim": {"status": dkim_status, "note": dkim_note},
        "dmarc": {"status": dmarc_status, "note": dmarc_note},
    }

    # -- Non-mail domain: short-circuit --
    # is_defensive is the caller's "declares it sends no mail", which a null
    # MX domain with a sending SPF record is not. The text is built from the
    # records read: only a published reject policy is called one.
    if is_defensive and not (spf_unavailable or dmarc_unavailable):
        _declares = (
            "Its SPF record authorizes no senders" if _publishes_null_spf(raw_spf)
            else "It publishes a null MX and no SPF record that authorizes a sender"
        )
        _lead = "This domain is set up to send no email. "
        if dmarc_status == "reject":
            level = "high"
            summary = (
                f"{_lead}{_declares}, and its DMARC policy tells receivers to reject "
                "any message claiming to be from this domain."
            )
            risk = ("Low risk. Mail claiming to be from this domain fails authentication, "
                    "and receivers that honor DMARC reject it.")
        elif dmarc_status == "quarantine":
            level = "moderate"
            summary = (
                f"{_lead}{_declares}, and its DMARC policy is p=quarantine, so mail "
                "claiming to be from this domain goes to spam instead of being rejected."
            )
            risk = ("This domain sends nothing, so no real mail is at stake. Move the "
                    "DMARC policy to p=reject so forged mail is refused outright.")
        elif dmarc_status == "none":
            level = "low"
            summary = (
                f"{_lead}{_declares}, but its DMARC policy is p=none, which asks "
                "receivers to take no action on mail that fails. Mail forged in this "
                "domain's name can still be delivered."
            )
            risk = ("This domain sends nothing, so no real mail is at stake. Move the "
                    "DMARC policy to p=reject so forged mail is refused.")
        else:
            level = "none"
            summary = (
                f"{_lead}{_declares}, but there is no DMARC record, so receivers have "
                "no policy for mail that claims to be from this domain. A message with "
                "a forged From address can still be delivered."
            )
            risk = ("Publish a DMARC record at p=reject. This domain sends nothing, so "
                    "no real mail is at stake and there is no need to start at p=none.")
        return {"level": level, "summary": summary, "mechanisms": mechanisms, "risk": risk}

    # -- Derive resilience level and risk text --
    spf_functional = spf_status == "pass"
    dkim_functional = dkim_status == "detected"
    # Finding no key means the names this audit guessed did not resolve, not
    # that DKIM is absent, so it never penalizes the level. That branch now
    # reports "inconclusive" directly; "not_detected" is kept here only so a
    # stored result from before the change still reads correctly.
    dkim_inconclusive = dkim_status in ("inconclusive", "not_detected")
    dmarc_enforcing = dmarc_status in ("quarantine", "reject")

    # Alignment explainer fragments (used in several branches)
    _alignment_how = (
        "DMARC requires identifier alignment: the domain authenticated by SPF or DKIM "
        "must match the domain in the visible From address. For SPF, the Return-Path domain "
        "must align with the From domain. For DKIM, the d= domain in the signature must align "
        "with the From domain. In relaxed mode (the default), subdomains of the same "
        "organizational domain satisfy alignment (e.g. mail.example.com aligns with example.com)."
    )

    # Check if this is a non-sending subdomain with inherited DMARC
    _is_inherited_dmarc = _inherited and dmarc_enforcing
    _is_non_sending_sub = _is_inherited_dmarc and not has_mx and not spf_functional

    if spf_unavailable or dmarc_unavailable:
        # Ahead of every branch below. Those read a missing record as a
        # finding and hand the operator a plan to publish one they may
        # already have.
        _unread = [n for n, u in (("SPF", spf_unavailable),
                                  ("DMARC", dmarc_unavailable)) if u]
        _which = " and ".join(_unread)
        _verb = "lookups did" if len(_unread) > 1 else "lookup did"
        level = "inconclusive"
        summary = (
            f"The {_which} {_verb} not complete, so this domain's authentication "
            "resilience was not assessed. The report cannot say whether these records "
            "exist, and nothing below should be read as a finding about the domain."
        )
        risk = (
            "No conclusion is available. This audit did not get a usable DNS answer. "
            "That can be the domain's nameservers or the audit's own resolver, and "
            "the audit cannot tell which from here. Confirm the domain resolves, "
            "then re-run the audit."
        )
    elif _is_non_sending_sub:
        _inh_source = raw_dmarc.get("inherited_from", "organizational domain")
        level = "high" if dmarc_status == "reject" else "moderate"
        summary = (
            f"This subdomain does not send email (no MX records, no SPF). "
            f"It inherits DMARC {dmarc_status} from {_inh_source}, which instructs receivers to "
            + ("reject" if dmarc_status == "reject" else "quarantine")
            + " any message claiming to be from this subdomain. "
            "This is the expected configuration for a non-sending subdomain."
        )
        risk = (
            "No action needed. The inherited DMARC policy protects this subdomain against spoofing. "
            "SPF and DKIM are not required because this subdomain does not send email."
        )
    elif not has_mx and spf_status == "no_mail":
        # No MX and no SPF: nothing says the domain sends, so SPF includes
        # and DKIM keys are the wrong advice. The one thing that matters is
        # stopping others from sending as it. Nothing is said about
        # receiving: with no MX, mail still goes to the domain's own address
        # (RFC 5321 section 5.1).
        level = "not_applicable"
        summary = (
            "This domain has no MX records and no SPF record, so it does not appear to "
            "send mail. Publish v=spf1 -all and a DMARC record at p=reject to stop "
            "others sending as it."
        )
        risk = ""
    elif dmarc_status == "missing":
        level = "none"
        summary = (
            "No DMARC record found. Without a DMARC policy, receivers have no instructions "
            "for handling messages that fail authentication. SPF and DKIM results alone "
            "do not protect against spoofing without DMARC tying them together."
        )
        risk = (
            "Publishing a DMARC record is the first step. "
            "Start with p=none and a rua= address to collect aggregate reports showing who is "
            "sending mail as this domain. Once legitimate sources are identified and authenticated, "
            "move to p=quarantine and then p=reject."
        )
    elif spf_status == "broken" and not dkim_functional:
        level = "low"
        summary = (
            "SPF is broken (PermError) and "
            + ("the DKIM key found is one receivers cannot use"
               if dkim_status == "broken" else "no DKIM was detected")
            + ". This domain has no reliable "
            "path to DMARC pass. Messages may be rejected or junked depending on the DMARC policy."
        )
        # A PermError is not always a lookup overflow: two SPF records, a
        # syntax error or too many void lookups end the same way.
        risk = (
            "Fix the SPF error shown on the SPF check first. Until SPF works, this domain "
            + ("can pass DMARC only through DKIM, which this audit could not confirm."
               if dkim_inconclusive else "has no way to pass DMARC.")
        )
    elif not spf_functional and not dkim_functional:
        level = "low"
        summary = (
            "Neither SPF nor DKIM is providing a working authentication path. Even with a DMARC record, "
            "there is no mechanism that can pass and satisfy alignment."
        )
        risk = (
            "Publish an SPF record listing authorized sending IPs and enable DKIM signing "
            "for all mail services. Both should be configured so the domain has redundant "
            "alignment paths. DKIM is especially important because it survives mail forwarding."
        )
    elif spf_functional and dkim_functional and dmarc_enforcing:
        level = "high"
        summary = (
            "SPF and DKIM both provide independent paths to DMARC alignment, and DMARC is enforcing. "
            "This is the strongest configuration. If one mechanism fails for a given message, "
            "the other can still satisfy DMARC on its own."
        )
        if dmarc_status == "quarantine":
            policy_note = (
                "The current policy is p=quarantine, which sends failing messages to the spam or junk folder. "
                "This is effective but not the strongest option. With p=reject, receivers block "
                "failing messages entirely rather than delivering them to spam. If all legitimate mail sources "
                "are properly authenticated with SPF and DKIM, upgrading to p=reject "
                "provides the strongest protection against spoofing."
            )
        else:
            policy_note = (
                "The current policy is p=reject, the strongest enforcement level. "
                "Messages that fail both SPF and DKIM alignment are rejected outright."
            )
        risk = (
            f"{policy_note} "
            "Having both mechanisms active matters because SPF and DKIM fail in different scenarios. "
            "SPF checks the sending server's IP against the domain's authorized list, which means it breaks "
            "when mail is forwarded through mailing lists, forwarding rules, or relay services. "
            "DKIM attaches a cryptographic signature to the message itself, so it survives forwarding. "
            "Of the two, DKIM is the more reliable alignment mechanism for this reason. "
            f"{_alignment_how}"
        )
    elif spf_status == "broken" and dkim_functional:
        level = "moderate"
        summary = (
            "SPF is broken (PermError), leaving DKIM as the only authentication path. "
            "This is a single point of failure: if DKIM fails for any message, there is no fallback."
        )
        risk = (
            "Fix the SPF error shown on the SPF check to restore the second way to pass DMARC. "
            "With only DKIM available, the domain depends entirely on every sending "
            "service signing messages correctly. SPF provides a useful safety net even though DKIM is "
            "the more resilient mechanism."
        )
    elif dkim_functional and not spf_functional and dmarc_enforcing:
        level = "moderate"
        summary = (
            "DKIM is configured and provides a path to DMARC alignment, but no SPF record was found. "
            "DKIM is the more resilient mechanism (survives forwarding), so this is stronger than SPF alone."
        )
        risk = (
            "Publishing an SPF record would add a second alignment path. While DKIM alone can satisfy "
            "DMARC, having both provides redundancy if one mechanism fails for a given message."
        )
    elif dkim_status == "broken" and spf_functional:
        # A key is published and no receiver can use it: one path, not two,
        # and not the "could not be confirmed" wording below either.
        level = "moderate"
        summary = (
            "SPF is functional. The DKIM key this audit found is one receivers cannot "
            "use, so it adds no second path to DMARC alignment."
        )
        risk = (
            "Fix the DKIM key shown on the DKIM card. Until then mail signed with it "
            "depends on SPF alone, and SPF breaks when mail is forwarded, so under an "
            "enforcing DMARC policy forwarded mail can be rejected or sent to spam."
        )
    elif dkim_inconclusive and spf_functional and dmarc_enforcing:
        # Unknown, not weak. DKIM selectors cannot be enumerated from outside,
        # so an unconfirmed DKIM does not lower the level. It used to drop to
        # moderate, an amber block beside the summary's green "Full".
        level = "high"
        summary = (
            "SPF is functional and DMARC is enforcing. DKIM status could not be confirmed "
            "because DKIM selectors are not publicly enumerable, so it is left out of "
            "this grade rather than counted against it."
        )
        risk = (
            "DKIM selector names are chosen by each mail service and cannot be discovered from "
            "the outside. This audit tested common selectors but may have missed custom ones. "
            "SPF provides one alignment path. If DKIM is also configured, the domain has "
            "redundant alignment paths and strong resilience."
        )
    elif dkim_inconclusive and spf_functional:
        level = "moderate"
        summary = (
            "SPF is functional but DKIM status could not be confirmed, "
            "and DMARC is not enforcing."
        )
        risk = (
            "Move the DMARC policy from p=none to p=quarantine or p=reject. "
            "Without enforcement, DMARC reports authentication failures but takes no action to prevent spoofing."
        )
    elif not dkim_functional and spf_functional:
        level = "moderate"
        summary = (
            "SPF is functional and provides one DMARC alignment path. "
            "DKIM status could not be confirmed."
        )
        risk = (
            "SPF provides IP-based authentication. DKIM selector names are chosen by each "
            "mail service and are not publicly enumerable, so DKIM may be configured with "
            "selectors this audit did not test."
        )
    elif not dmarc_enforcing:
        level = "moderate"
        summary = (
            f"DMARC is p={dmarc_status} (monitoring only). SPF and DKIM may be present, but "
            "receivers will not act on authentication failures. p=none requests no action, so "
            "each receiver applies only its own filtering to mail that fails."
        )
        risk = (
            "p=none is the right starting point for collecting reports, but it protects nothing yet. "
            "The steps below move you to p=quarantine, then p=reject, once your reports show every "
            "service that sends as you passing."
        )
    else:
        level = "moderate"
        summary = "Authentication is partially configured. At least one mechanism is missing or inactive."
        risk = (
            "A complete email authentication setup requires three layers: SPF to authorize sending IPs, "
            "DKIM to cryptographically sign messages, and DMARC to enforce a policy when both fail. "
            "DKIM is especially important because it is the only mechanism that survives mail forwarding."
        )

    return {
        "level": level,
        "summary": summary,
        "mechanisms": mechanisms,
        "risk": risk,
    }


# ============================================================
# Priority Fixes
# ============================================================

# ============================================================
# Error Card Helper
# ============================================================

def _timeout_card(name: str) -> Dict:
    """Generate a card for a check that timed out.

    Status is "unavailable", not "warn". Nothing about the domain was learned,
    so scoring it as a warning put a finding on the report that the domain did
    not earn: the PDF cover counted it under Warnings and the front end under
    its fail/warn tallies. "unavailable" is the state _tally, the executive
    summary, the roadmap and the front end all already understand, and it keeps
    the check visible without asserting anything. The pill still says Timeout,
    which is the part the reader needs.
    """
    return {
        "name": name,
        "status": "unavailable",
        "pill_label": "Timeout",
        "verdict": "Not checked by this audit",
        "record": None,
        "explanation": (
            f"The {name} check did not complete within {CHECK_TIMEOUT} seconds. This "
            "usually means the domain's DNS server is slow to respond. Nothing about "
            "this domain was assessed here, and it does not mean the record is missing."
        ),
        "details": [
            {"type": "info", "text": f"Check timed out after {CHECK_TIMEOUT}s"},
        ],
        "fix": "Try running the audit again. If the issue persists, the domain's DNS infrastructure may have connectivity issues.",
    }


def _error_card(name: str, error: Exception) -> Dict:
    """Generate a card for a check that threw an exception.

    The raw exception is intentionally NOT echoed to the user. Callers
    already log it with exc_info=True; including str(error) here has
    leaked filesystem paths and other server-side detail in the past.

    Status is "unavailable", not "fail", for the same reason _timeout_card is.
    An exception on our side says nothing about the domain, and grading it
    "fail" counted a server-side problem in the Issues figure on the PDF cover
    and let it drive the executive summary's verdict.
    """
    return {
        "name": name,
        "status": "unavailable",
        "pill_label": "Error",
        "verdict": "Not checked by this audit",
        "record": None,
        "explanation": (
            f"The {name} check did not complete: something went wrong while running "
            "it. Nothing about this domain was assessed here, so this is a gap in the "
            "audit rather than a finding. It does not mean the record is missing."
        ),
        "details": [
            {"type": "info", "text": f"The {name} check could not be completed. Please try again."},
        ],
        "fix": "Try running the audit again. If the issue persists, the DNS server may be unresponsive.",
    }
