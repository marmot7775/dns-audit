"""
DNS Security Auditor - Core DNS Tools
======================================
Domain normalization and shared DNS helpers. The audit entry point is
audit_engine.run_full_audit.
"""

import ipaddress
import re
import threading
import time
import types
from collections import OrderedDict
from typing import Dict, List, Optional

import dns.flags
import dns.exception
import dns.rdatatype
import dns.resolver
import idna

import config

# ============================================================
# Shared DNS resolvers
# ============================================================
#
# Nothing in this codebase cached DNS, so a single complete audit re-issued
# roughly 35 identical queries: _dmarc.<domain>/TXT five times, <domain>/TXT
# five times, _mta-sts.<domain>/TXT four times, and NS, CAA, DNSKEY and DS two
# or three times each.
#
# Two caches, not one. dnspython keys its cache on (name, rdtype, rdclass)
# alone. The DO flag and the nameserver list are not part of that key, so a
# plain answer sharing a cache with the DNSSEC resolver would satisfy a DNSSEC
# query with a response carrying no RRSIG, and the DNSSEC check would report a
# signed zone as unsigned. That is a worse bug than the duplication.
#
# LRUCache takes its own lock, so it is safe to share across threads, and it
# honors record TTLs, so entries expire on their own. Process-wide is right.

# How long a "there is no such record" answer may be reused. Deliberately
# shorter than the 5 minute result cache in server.py, so a re-audit can never
# be answered from a negative entry the previous audit created.
NEGATIVE_TTL_CAP = 120.0


class BoundedNegativeCache(dns.resolver.LRUCache):
    """LRUCache that will not hold a negative answer for long.

    dnspython caches NODATA under (qname, rdtype, rdclass) and NXDOMAIN under
    (qname, ANY, rdclass), and Answer.expiration is time.time() plus
    chaining_result.minimum_ttl, which for a negative answer comes from the
    SOA minimum in the authority section. Measured on dnspython 2.8.0:

        NXDOMAIN with SOA (minimum 86400)   900 s
        NODATA with SOA                     900 s
        NXDOMAIN with no SOA                4,294,967,295 s (136 years)

    The last one pins an entry for the life of the process, bounded only by
    LRU eviction, and it is reachable through any stub forwarder that drops
    the authority section.

    The result cache in server.py is 5 minutes, and it is 5 minutes on
    purpose: a re-audit is supposed to show a change. A 15 minute negative
    entry underneath it breaks the one workflow this tool exists for. An
    operator audits, is told "No DMARC policy published", publishes the
    record, waits out the result cache, re-runs, and is told the same thing
    again, with nothing in the report explaining why. For a tool whose job is
    to verify a fix, that is the worst failure available.

    Positive answers keep their real TTL. They are where the saving of about
    35 duplicate queries per audit came from. The negatives contribute almost
    none of it and carry all of the staleness.

    NXDOMAIN is not cached at all. dnspython stores it under (qname, ANY),
    so one NXDOMAIN answers every later query for that name whatever its
    type. Some authoritative servers answer NXDOMAIN for a type they do not
    serve while serving another type at the same name: ns.vali.email returns
    NXDOMAIN for CNAME at _dmarc.seattle.gov and the DMARC record for TXT.
    The DMARC check probes CNAME first, so the cached NXDOMAIN turned the
    TXT lookup into "no DMARC record" whenever the tree walk had not already
    cached the TXT answer. A negative answer to one type must never decide
    another type, and NODATA, which dnspython keys by type, stays cached.
    """

    def put(self, key, value):
        # rrset is None for both negative shapes: the NODATA answer and the
        # ANY-keyed NXDOMAIN answer. A positive answer always has an rrset.
        if getattr(value, "rrset", None) is None:
            if key[1] == dns.rdatatype.ANY:
                return
            cap = time.time() + NEGATIVE_TTL_CAP
            if getattr(value, "expiration", 0) > cap:
                value.expiration = cap
        super().put(key, value)


_PLAIN_CACHE = BoundedNegativeCache(max_size=2000)
_DNSSEC_CACHE = BoundedNegativeCache(max_size=1000)

# Selector probes get their own resolver with no cache at all. Auto-discovery
# tries roughly 193 unique <selector>._domainkey.<domain> names per audit and
# essentially every one is NXDOMAIN. Cached, one audit evicts about a tenth of
# a 2000 entry cache and ten audits flush it, pushing out exactly the repeated
# record lookups the cache exists for, in favour of names that will never be
# queried again for any other domain. With 193 unique names a cache buys
# nothing here.
#
# dns.resolver.Resolver() re-reads /etc/resolv.conf from disk on every
# construction (configure=True by default), and one of these gets built per
# probe: /etc/resolv.conf opened 241 times in a single audit, counted by
# patching builtins.open. Read it once at import and hand every probe
# resolver a copy of the parsed configuration instead of the file.
_resolv_conf_template = dns.resolver.Resolver()

# On a systemd host /etc/resolv.conf names only the stub, 127.0.0.53. When
# resolved misbehaves every audit query fails with it: on 2026-10-12 a scope
# on the droplet's private interface turned every NXDOMAIN through the stub
# into a timeout, and MTA-STS, TLS-RPT and BIMI read "Not checked" on every
# domain (Doc 100). This file lists the real upstreams behind the stub.
_SYSTEMD_RESOLV_CONF = "/run/systemd/resolve/resolv.conf"

# Last, so the host's own resolvers stay the normal path and these only see
# traffic when those fail.
_PUBLIC_FALLBACK_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]


def _is_loopback(nameserver: str) -> bool:
    try:
        return ipaddress.ip_address(nameserver).is_loopback
    except ValueError:
        return False


def _systemd_upstreams(path: str) -> List[str]:
    """The upstreams resolved forwards to, or [] when the file is missing or empty."""
    try:
        upstream = dns.resolver.Resolver(filename=path)
    except (dns.exception.DNSException, OSError):
        return []
    return [str(ns) for ns in upstream.nameservers if not _is_loopback(str(ns))]


def _upstream_nameservers(
    template: Optional["dns.resolver.Resolver"] = None,
    systemd_resolv_conf: str = _SYSTEMD_RESOLV_CONF,
) -> List[str]:
    """The nameservers the audit queries, in order.

    AUDIT_NAMESERVERS, when set, is the whole list. Otherwise the resolv.conf
    nameservers, with any loopback stub replaced by the upstreams behind it
    (dropped if those cannot be read), then 1.1.1.1 and 8.8.8.8.
    """
    if config.AUDIT_NAMESERVERS:
        return list(config.AUDIT_NAMESERVERS)
    if template is None:
        template = _resolv_conf_template

    servers: List[str] = []

    def add(ns: str) -> None:
        if ns not in servers:
            servers.append(ns)

    for ns in (str(n) for n in template.nameservers):
        if _is_loopback(ns):
            for upstream in _systemd_upstreams(systemd_resolv_conf):
                add(upstream)
        else:
            add(ns)
    for ns in _PUBLIC_FALLBACK_NAMESERVERS:
        add(ns)
    return servers


# Worked out once, like the template, so no probe resolver reads a file.
# dnspython moves to the next nameserver when one times out, within the
# lifetime, so a dead upstream costs one timeout per query, not the budget.
# server.py logs this list at startup, after logging is configured.
AUDIT_UPSTREAMS = _upstream_nameservers()


def set_lifetime(resolver: "dns.resolver.Resolver", lifetime: float,
                 timeout: Optional[float] = None) -> None:
    """Give `resolver` a total budget and split it across its nameservers.

    dnspython applies `lifetime` to the whole resolve() call, across every
    server it tries, while `timeout` is what one server gets per attempt. A
    per-server timeout as large as the lifetime lets one slow upstream use the
    whole budget before the next server is asked once. Dividing the lifetime
    by the number of servers gives each of them an attempt inside it: about
    two seconds each over three servers for a six second lifetime. `timeout`,
    when given, is the most one server may take; it is never raised above the
    share.
    """
    servers = max(1, len(resolver.nameservers))
    share = lifetime / servers
    resolver.lifetime = lifetime
    resolver.timeout = min(timeout, share) if timeout is not None else share


def _from_template(timeout: float, lifetime: Optional[float] = None) -> "dns.resolver.Resolver":
    """A resolver carrying the configuration read from resolv.conf at import,
    querying AUDIT_UPSTREAMS rather than the file's own nameserver list.

    Every factory below starts here, so no resolver built during an audit
    opens /etc/resolv.conf again. `lifetime` defaults to twice `timeout`.
    """
    resolver = dns.resolver.Resolver(configure=False)
    t = _resolv_conf_template
    resolver.nameservers = list(AUDIT_UPSTREAMS)
    resolver.domain = t.domain
    resolver.search = list(t.search)
    resolver.rotate = t.rotate
    resolver.ndots = t.ndots
    resolver.edns = t.edns
    resolver.ednsflags = t.ednsflags
    resolver.payload = t.payload
    set_lifetime(resolver, lifetime if lifetime is not None else timeout * 2, timeout)
    return resolver


# One resolver per (kind, timeout, lifetime, upstream list), built on first use.
#
# get_resolver() used to build a new one for every DNS query, 2534 calls over
# five audits. Each build assigns `nameservers`, which makes dnspython run
# _enrich_nameservers and inet_aton for every server: about 12 percent of
# audit CPU for nothing. A Resolver is safe to share across threads for
# resolve() calls, which keep their per-call state in a local _Resolution, as
# long as nobody changes its attributes after construction. No caller does:
# a caller that wants a different budget asks for it with the `lifetime`
# argument, which selects a different shared instance, and a one-off
# resolve(..., lifetime=n) call overrides the budget for that call alone.
_shared_resolvers: Dict[tuple, "dns.resolver.Resolver"] = {}
_shared_lock = threading.Lock()


def _shared(kind: str, timeout: float, lifetime: Optional[float], build) -> "dns.resolver.Resolver":
    # The Resolver class is part of the key so a test that swaps it in gets
    # its own instance rather than one built from the real class.
    key = (kind, timeout, lifetime, tuple(AUDIT_UPSTREAMS), dns.resolver.Resolver)
    resolver = _shared_resolvers.get(key)
    if resolver is None:
        with _shared_lock:
            resolver = _shared_resolvers.get(key)
            if resolver is None:
                resolver = build()
                _shared_resolvers[key] = resolver
    return resolver


def get_uncached_resolver(timeout: float = 5.0, lifetime: Optional[float] = None) -> "dns.resolver.Resolver":
    """A resolver that neither reads nor writes the shared answer cache.

    The instance is shared; do not change its attributes.
    """
    def build():
        resolver = _from_template(timeout, lifetime)
        resolver.cache = None
        return resolver
    return _shared("uncached", timeout, lifetime, build)

# DNSSEC-validating public resolvers. Quad9 first because its AD-bit signal is
# the strictest: it drops bogus answers rather than returning AD=0.
_DNSSEC_NAMESERVERS = ["9.9.9.9", "1.1.1.1", "1.0.0.1", "8.8.8.8"]


def get_resolver(timeout: float = 5.0) -> "dns.resolver.Resolver":
    """A plain resolver backed by the shared answer cache.

    The instance is shared; do not change its attributes.
    """
    def build():
        resolver = _from_template(timeout)
        resolver.cache = _PLAIN_CACHE
        return resolver
    return _shared("plain", timeout, None, build)


def get_dnssec_resolver(timeout: float = 8.0) -> "dns.resolver.Resolver":
    """A resolver with the DO flag set, backed by its own separate cache.

    Sets DO so DNSKEY/RRSIG/DS come back and the AD bit is meaningful, points
    at validating public resolvers instead of a possibly stub system resolver,
    and uses a 4096 byte EDNS buffer because DNSKEY responses run over 512.
    The instance is shared; do not change its attributes.
    """
    def build():
        resolver = _from_template(timeout)
        resolver.nameservers = list(_DNSSEC_NAMESERVERS)
        set_lifetime(resolver, timeout * 2, timeout)
        resolver.use_edns(0, dns.flags.DO, 4096)
        resolver.cache = _DNSSEC_CACHE
        return resolver
    return _shared("dnssec", timeout, None, build)


# ============================================================
# Selector probe answers shared between the two DKIM probes
# ============================================================
#
# An audit probes DKIM selectors twice: spf_intelligence.smart_dkim_check
# (the DKIM card) and Sendermap's map (sendermap_adapter.AuditResolver), and
# the two lists overlap, 118 queries per audit that the first one had already
# asked. Neither can read the other's results in order: the card is built in
# Phase 2 and the map runs after it. So both ask through resolve_probe, which
# remembers a definitive answer (a key, no such name, no TXT at the name) for
# PROBE_MEMO_TTL seconds, whichever probe asked first.
#
# Only definitive answers are kept. A timeout, SERVFAIL or REFUSED is raised
# to the caller and not remembered, so the second probe asks again and a name
# nobody could answer still reads as "probe incomplete", never "not found".
#
# PROBE_MEMO_TTL is far below the 5 minute result cache in server.py, the
# same rule NEGATIVE_TTL_CAP follows: an operator who publishes a key and
# re-audits must never be answered from the previous audit's memo.
PROBE_MEMO_TTL = 20.0
PROBE_MEMO_MAX = 4096
_probe_memo: "OrderedDict[tuple, tuple]" = OrderedDict()
_probe_memo_lock = threading.Lock()


def clear_probe_memo() -> None:
    with _probe_memo_lock:
        _probe_memo.clear()


def resolve_probe(resolver: "dns.resolver.Resolver", qname: str, rdtype: str = "TXT",
                  raise_on_no_answer: bool = True):
    """resolver.resolve(qname, rdtype) with its definitive outcome shared.

    Raises what resolve() raises: NXDOMAIN, NoAnswer when raise_on_no_answer,
    and any failure to get an answer.
    """
    key = (str(qname).lower().rstrip("."), rdtype)
    now = time.monotonic()
    with _probe_memo_lock:
        hit = _probe_memo.get(key)
        if hit is not None and now - hit[0] < PROBE_MEMO_TTL:
            _probe_memo.move_to_end(key)
            outcome = hit[1:]
        else:
            outcome = None
    if outcome is None:
        try:
            outcome = ("answer", resolver.resolve(qname, rdtype))
        except dns.resolver.NXDOMAIN as e:
            outcome = ("nxdomain", e)
        except dns.resolver.NoAnswer as e:
            outcome = ("noanswer", e)
        with _probe_memo_lock:
            _probe_memo[key] = (now, *outcome)
            _probe_memo.move_to_end(key)
            while len(_probe_memo) > PROBE_MEMO_MAX:
                _probe_memo.popitem(last=False)
    kind, value = outcome
    if kind == "nxdomain":
        raise value.with_traceback(None)
    if kind == "noanswer":
        if raise_on_no_answer:
            raise value.with_traceback(None)
        return types.SimpleNamespace(rrset=None, response=value.response(),
                                     canonical_name=None)
    return value


def lookup_ttl(name: str, rdtype: str = "TXT") -> Optional[int]:
    """Look up the TTL for a DNS record. Returns None on any failure."""
    try:
        answers = get_resolver().resolve(name, rdtype)
        return answers.rrset.ttl if answers.rrset else None
    except dns.exception.DNSException:
        return None


def make_issue(severity: str, issue: str, plain_english: str,
               impact: str = "", fix: str = "") -> Dict[str, str]:
    """One entry in a check's issues list (mx_check and checks_extra)."""
    return {
        "severity": severity,
        "issue": issue,
        "plain_english": plain_english,
        "impact": impact,
        "fix": fix,
    }


# ============================================================
# Record version tags
# ============================================================
#
# Five TXT record types are found by a leading version tag, and their five
# specs define that tag differently on purpose. Two properties vary, and
# normalizing them to one rule is exactly the mistake this module exists to
# prevent, so both are arguments rather than a choice baked in here.
#
# Case. RFC 7405 section 2 defines the %s prefix as case sensitive and states
# that a literal with no prefix "is case insensitive and is equivalent to
# having the %i prefix". So a version string is case sensitive if and only if
# its own spec writes %s.
#
# Whitespace. Some specs put *WSP on both sides of the equals sign and some
# write the whole tag as one literal with no room for it.
#
#   DMARC    RFC 9989 section 5.4 (obsoletes RFC 7489 section 6.4)
#              equals        = *WSP "=" *WSP
#              dmarc-version = "v" equals %s"DMARC1"
#            case sensitive, whitespace allowed
#
#   BIMI     draft-brand-indicators-for-message-identification section 4.2
#              bimi-version = "v" *WSP "=" *WSP "BIMI1"
#            no %s prefix, so case insensitive; whitespace allowed. BIMI
#            assertion records follow the RFC 6376 section 3.2 tag-value
#            syntax, whose tag-spec also permits [FWS] around the equals.
#
#   SPF      RFC 7208 section 12
#              version = "v=spf1"
#            no %s prefix, so case insensitive; no whitespace. Section 4.6.1
#            confirms mechanism and modifier names are case insensitive too.
#
#   MTA-STS  RFC 8461 section 3.1
#              sts-version = %s"v=STSv1"
#            case sensitive, no whitespace
#
#   TLS-RPT  RFC 8460 section 3
#              tlsrpt-version = %s"v=TLSRPTv1"
#            case sensitive, no whitespace
#
# SPF deliberately has no wrapper below. Its two call sites in audit_engine
# are correct as written and routing them through here would change what they
# accept after the version value, which is a separate question this helper is
# not asking.

_TAG_GAP = r"[ \t]*"


def _version_tag_pattern(value: str, allow_whitespace: bool) -> str:
    """Anchored pattern for a leading version tag, capturing the value."""
    gap = _TAG_GAP if allow_whitespace else ""
    return rf"^v{gap}={gap}({re.escape(value)})\b"


def matches_version_tag(record: str, value: str, *,
                        allow_whitespace: bool, case_sensitive: bool) -> bool:
    """True when ``record`` opens with this version tag, as its spec defines it.

    ``allow_whitespace`` permits *WSP around the equals sign. ``case_sensitive``
    requires the version value to be spelled exactly. Pass both from the record
    type's own ABNF; there is no defensible default.
    """
    flags = 0 if case_sensitive else re.IGNORECASE
    pattern = _version_tag_pattern(value, allow_whitespace)
    return re.match(pattern, record.strip(), flags) is not None


def version_tag_deviations(record: str, value: str, *,
                           allow_whitespace: bool,
                           case_sensitive: bool,
                           anywhere: bool = False) -> Optional[List[str]]:
    """Why a near-miss record will be ignored, for a record plainly meant to be one.

    Returns None when ``record`` does not carry this version tag even under the
    loosest reading, so it is some other TXT record and none of our business.
    Otherwise returns the reasons it deviates from the spec, empty when it
    conforms. A domain that published a near miss meant to turn the protocol
    on, and telling it why the record is inert beats reporting nothing at all.

    ``anywhere`` also recognizes the version tag later in the record, as one
    of its ";"-separated tags, and reports that it must come first. MTA-STS
    and TLS-RPT pass it; DMARC handles that case itself.
    """
    stripped = record.strip()
    loose = re.match(_version_tag_pattern(value, True), stripped, re.IGNORECASE)
    if not loose:
        if anywhere and any(
            re.match(_version_tag_pattern(value, True), part.strip(), re.IGNORECASE)
            for part in stripped.split(";")[1:]
        ):
            return [f"the version tag v={value} is not the first tag, and the "
                    "record has to start with it"]
        return None

    reasons = []
    if case_sensitive and loose.group(1) != value:
        reasons.append(
            f"the version value is written '{loose.group(1)}' and must be "
            f"spelled exactly '{value}'"
        )
    # Probed case insensitively on purpose: a record that is wrong on both
    # axes should be told about both, not have the case error mask the
    # whitespace one.
    if not allow_whitespace and not re.match(
        _version_tag_pattern(value, False), stripped, re.IGNORECASE
    ):
        reasons.append("there is whitespace around the equals sign")
    return reasons


def is_dmarc_version_tag(record: str) -> bool:
    """RFC 9989 section 4.8: case sensitive DMARC1, *WSP around the equals.

    The tag name is the ABNF literal "v", which RFC 5234 section 2.3 makes
    case insensitive, so V=DMARC1 is a DMARC record. Only the value carries
    %s. MTA-STS and TLS-RPT spell their whole version tag in %x codes, so
    their v stays lower case.
    """
    return re.match(rf"^[vV]{_TAG_GAP}={_TAG_GAP}DMARC1\b", (record or "").strip()) is not None


def is_bimi_version_tag(record: str) -> bool:
    """BIMI draft section 4.2: plain literal, so case insensitive, *WSP allowed."""
    return matches_version_tag(record, "BIMI1",
                               allow_whitespace=True, case_sensitive=False)


def is_mta_sts_version_tag(record: str) -> bool:
    """RFC 8461 section 3.1: case sensitive STSv1, no whitespace."""
    return matches_version_tag(record, "STSv1",
                               allow_whitespace=False, case_sensitive=True)


def is_spf_record(record: str) -> bool:
    """RFC 7208 section 4.5: exactly "v=spf1", then a space or the end.

    Case insensitive, since RFC 7208 writes the version as a plain literal.
    A prefix match accepted "v=spf10 ..." as SPF. Read on the published text,
    never stripped: a leading space or a tab after the version makes
    receivers discard the record (pyspf matches ``^v=spf1$|^v=spf1 ``).
    """
    return re.match(r"v=spf1(?: |$)", record or "", re.IGNORECASE) is not None


def mta_sts_version_deviations(record: str) -> Optional[List[str]]:
    """Reasons an intended MTA-STS record at _mta-sts is not one. See above."""
    return version_tag_deviations(record, "STSv1",
                                  allow_whitespace=False, case_sensitive=True,
                                  anywhere=True)


def is_tls_rpt_version_tag(record: str) -> bool:
    """RFC 8460 section 3: case sensitive TLSRPTv1, no whitespace."""
    return matches_version_tag(record, "TLSRPTv1",
                               allow_whitespace=False, case_sensitive=True)


def tls_rpt_version_deviations(record: str) -> Optional[List[str]]:
    """Reasons an intended TLS-RPT record at _smtp._tls is not one. See above."""
    return version_tag_deviations(record, "TLSRPTv1",
                                  allow_whitespace=False, case_sensitive=True,
                                  anywhere=True)


def normalize_domain(value: str) -> str:
    """Normalize a user-supplied string into a bare domain name.

    Handles URLs, email addresses, trailing dots, ports, and IDN domains.
    """
    if not value:
        return ""
    domain = str(value).strip().lower()
    domain = (
        domain.removeprefix("http://")
        .removeprefix("https://")
    )
    # Cut the path, query and fragment before looking for an "@": in a URL
    # only an "@" in the authority part names the host, and one in
    # a path or query such as /contact?to=a@example.net does not.
    domain = domain.split("/")[0].split("?")[0].split("#")[0]
    if "@" in domain:
        domain = domain.split("@")[-1]
    # Strip port (e.g. example.com:443)
    if ":" in domain:
        domain = domain.rsplit(":", 1)[0]
    domain = domain.rstrip(".")
    # IDNA2008 (multi-label aware). Leave invalid input for downstream rejection.
    try:
        domain = idna.encode(domain).decode("ascii")
    except idna.IDNAError:
        pass
    return domain
