"""
MX Analysis Module - DNS Security Auditor
MX record checking with provider detection, priority analysis, and RFC
compliance.

Usage:
    from mx_check import check_mx
    result = check_mx("example.com")
"""

import re
import ipaddress
from typing import Any, Dict, List, Optional

try:
    import dns.resolver
    import dns.exception

    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

from dns_tools import get_resolver as _get_resolver, make_issue as _make_issue


# ============================================================
# MX Provider Fingerprints
# ============================================================

MX_PROVIDERS = [
    (r"\.mail\.protection\.outlook\.com$", "Microsoft 365"),
    (r"\.olc\.protection\.outlook\.com$", "Outlook.com (consumer)"),
    (r"\.google\.com$", "Google Workspace"),
    (r"\.googlemail\.com$", "Google Workspace"),
    (r"aspmx\.l\.google\.com$", "Google Workspace"),
    (r"\.pphosted\.com$", "Proofpoint"),
    (r"\.ppe-hosted\.com$", "Proofpoint Essentials"),
    (r"\.mimecast\.com$", "Mimecast"),
    (r"\.mimecast-offshore\.com$", "Mimecast"),
    (r"\.barracudanetworks\.com$", "Barracuda"),
    (r"\.iphmx\.com$", "Cisco Email Security"),
    (r"\.sophos\.com$", "Sophos"),
    (r"\.reflexion\.net$", "Sophos (Reflexion)"),
    (r"\.mailcontrol\.com$", "Forcepoint"),
    (r"\.messagelabs\.com$", "Symantec/Broadcom"),
    (r"\.tmes\.trendmicro\.com$", "Trend Micro"),
    (r"\.zoho\.com$", "Zoho Mail"),
    (r"\.zohomail\.com$", "Zoho Mail"),
    (r"\.fastmail\.com$", "Fastmail"),
    (r"\.messagingengine\.com$", "Fastmail"),
    (r"\.yahoodns\.net$", "Yahoo Mail"),
    (r"\.protonmail\.ch$", "ProtonMail"),
    (r"\.proton\.me$", "Proton Mail"),
    (r"\.emailsrvr\.com$", "Rackspace"),
    # Only the SES inbound endpoints. Any other amazonaws.com name (an EC2
    # instance's public DNS name, say) is a server the customer runs.
    (r"(^|\.)inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$", "Amazon SES"),
    (r"\.awsapps\.com$", "Amazon WorkMail"),
    # Not ip-*.ip.secureserver.net, the names of GoDaddy's rented servers.
    (r"(?<!\.ip)\.secureserver\.net$", "GoDaddy"),
    (r"\.privateemail\.com$", "Namecheap"),
    # hostinger.com and its country domains (hostinger.in, hostinger.co.uk),
    # anchored at the end so ".hostinger." inside another name does not match.
    (r"\.hostinger\.(com|[a-z]{2}|com?\.[a-z]{2})$", "Hostinger"),
    (r"\.icloud\.com$", "Apple iCloud"),
    (r"\.migadu\.com$", "Migadu"),
    (r"\.mtasv\.net$", "Postmark"),
    (r"\.mailgun\.org$", "Mailgun"),
    (r"\.sendgrid\.net$", "SendGrid"),
    (r"\.spamexperts\.com$", "SpamExperts"),
    (r"\.antispamcloud\.com$", "SpamExperts"),
    (r"\.mx\.cloudflare\.net$", "Cloudflare Email Routing"),
]

COMPILED_PROVIDERS = [(re.compile(pat, re.IGNORECASE), name) for pat, name in MX_PROVIDERS]


# ============================================================
# Helpers
# ============================================================

def _detect_provider(hostname: str) -> Optional[str]:
    h = hostname.lower().rstrip(".")
    for pattern, provider in COMPILED_PROVIDERS:
        if pattern.search(h):
            return provider
    return None


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


# Addresses no sender on the internet can deliver to: loopback, RFC 1918,
# shared address space, link-local, unspecified, multicast (224.0.0.0/4,
# ff00::/8), the reserved block 240.0.0.0/4 with the limited broadcast
# address in it, and IPv6 unique local. An MX host that has only these is as
# broken as one with no address at all.
_UNREACHABLE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)]


def _is_unreachable_address(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net
               for net in _UNREACHABLE_NETWORKS)


def _resolve_host(hostname: str, rdtype: str) -> tuple:
    """(addresses, alias target) for one host's A or AAAA lookup.

    The alias target is the canonical name the answer came from when the
    host is a CNAME, else None.
    """
    try:
        answer = _get_resolver().resolve(hostname, rdtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], None
    except dns.exception.DNSException:
        return None, None
    asked = hostname.lower().rstrip(".")
    canonical = str(getattr(answer, "canonical_name", None) or "").lower().rstrip(".")
    return [str(r) for r in answer], (canonical if canonical and canonical != asked else None)


def _resolve_addresses(hostname: str, rdtype: str) -> Optional[List[str]]:
    """A or AAAA addresses for one host.

    Empty when DNS answered that there are none (NXDOMAIN, NoAnswer). None
    when the lookup itself failed (timeout, SERVFAIL): nothing was learned,
    so the host must not be called dangling on that basis.
    """
    return _resolve_host(hostname, rdtype)[0]


def _dangling_mx_issue(domain: str, hostname: str) -> Dict[str, str]:
    """The finding for an MX host with no A or AAAA records.

    A host at or below the audited name can be fixed by adding addresses.
    Any other host may sit in a zone someone else controls, even under the
    same registrable domain (mail.other.example.com for shop.example.com),
    so the audited domain can only drop the MX record.
    """
    title = f"MX host '{hostname}' does not resolve"
    impact = "Mail delivery will fail for this MX."
    host = hostname.lower().rstrip(".")
    audited = domain.lower().rstrip(".")
    if host == audited or host.endswith("." + audited):
        return _make_issue(
            "error", title, f"'{hostname}' has no A or AAAA records.", impact,
            f"Add A/AAAA records for '{hostname}'.")
    fix = f"Remove the MX record pointing at {hostname}; it does not resolve."
    if host.endswith(".mx-verification.google.com"):
        return _make_issue(
            "error", title,
            f"'{hostname}' is Google's leftover setup verification record. "
            "Google Workspace asks for this MX record once to confirm the "
            "domain is yours. It is not a mail server and has no A or AAAA "
            "records.", impact, fix)
    return _make_issue(
        "error", title,
        f"'{hostname}' has no A or AAAA records. It is outside {audited}, "
        "so only whoever runs its DNS could add them.", impact, fix)


# ============================================================
# Main MX Check
# ============================================================

def check_mx(domain: str, executor=None) -> Dict[str, Any]:
    """MX records and per-host analysis.

    executor, when given, runs the hosts' A and AAAA lookups side by side;
    run_full_audit passes its probe pool. Without one they run in order.
    """
    result: Dict[str, Any] = {
        "check": "MX Records", "domain": domain,
        "records": [], "record_count": 0, "providers": [],
        "status": "ok", "issues": [], "warnings": [],
        "recommendations": [], "mx_details": [], "has_null_mx": False,
    }

    if not DNS_AVAILABLE:
        result["status"] = "error"
        result["issues"].append(_make_issue("error", "DNS library not available",
            "Cannot perform DNS lookups.", "", "pip install dnspython"))
        return result

    resolver = _get_resolver()
    raw_mx = []

    try:
        answers = resolver.resolve(domain, "MX")
        result["ttl"] = answers.rrset.ttl if answers.rrset else None
        for rdata in answers:
            priority = rdata.preference
            host = str(rdata.exchange).rstrip(".")
            raw_mx.append((priority, host))
    except dns.resolver.NoAnswer:
        pass
    except dns.resolver.NXDOMAIN:
        result["status"] = "error"
        result["issues"].append(_make_issue(
            "error", f"Domain '{domain}' does not exist (NXDOMAIN)",
            "This domain is not registered or has no DNS records.",
            "No email can be received.",
            "Verify the domain name is correct."))
        return result
    except dns.exception.DNSException:
        # SERVFAIL, REFUSED, timeout, NoNameservers. NXDOMAIN and NoAnswer are
        # answers and are handled above; this is the case where nothing was
        # learned. Reported as "unavailable" rather than "error", because the
        # card built from an error status said "No MX records exist for this
        # domain", which is a claim about the domain that this query did not
        # establish. MX is also what has_mx is derived from, so an invented
        # absence here propagates into the checks that depend on it.
        result["status"] = "unavailable"
        result["unavailable_reason"] = "dns_lookup_failed"
        result["lookup_target"] = domain
        result["issues"].append(_make_issue(
            "info", "MX lookup did not complete",
            "This audit did not get a usable DNS answer. That can be the "
            "domain's nameservers or the audit's own resolver, and the audit "
            "cannot tell which from here.", "",
            "Re-run the audit in a few minutes."))
        return result

    if not raw_mx:
        result["status"] = "warning"
        # RFC 5321 section 5.1: with no MX the domain itself is the implicit
        # MX, which needs an A or AAAA record at the name. True, False, or
        # None when that lookup did not complete.
        _apex = [_resolve_addresses(domain, t) for t in ("A", "AAAA")]
        if any(_apex):
            result["apex_has_address"] = True
            result["issues"].append(_make_issue(
                "warning", "No MX records found",
                f"No MX records for {domain}. Senders fall back to the domain's A or AAAA "
                "record (RFC 5321 section 5.1), so mail is still attempted if that host runs SMTP.",
                "Mail arrives at the A record host, or bounces if nothing listens there.",
                "Add at least one MX record."))
        elif None in _apex:
            result["apex_has_address"] = None
            result["issues"].append(_make_issue(
                "warning", "No MX records found",
                f"No MX records for {domain}. Senders fall back to the domain's A or AAAA "
                "record when it has one (RFC 5321 section 5.1). That address lookup did not "
                "complete, so this audit cannot say whether mail is still attempted.",
                "", "Add at least one MX record."))
        else:
            result["apex_has_address"] = False
            result["issues"].append(_make_issue(
                "warning", "No MX records found",
                f"No MX records for {domain}, and no A or AAAA record either, so senders "
                "have no host to deliver to (RFC 5321 section 5.1). Mail to this domain bounces.",
                "The domain cannot receive email.",
                "Add at least one MX record."))
        return result

    raw_mx.sort(key=lambda x: x[0])
    result["records"] = [f"{p} {h}" for p, h in raw_mx]
    result["record_count"] = len(raw_mx)

    # Null MX check (RFC 7505)
    if len(raw_mx) == 1 and raw_mx[0][0] == 0 and raw_mx[0][1] in (".", ""):
        result["has_null_mx"] = True
        result["status"] = "info"
        result["issues"].append(_make_issue(
            "info", "Null MX record (RFC 7505)",
            "This domain explicitly declares it does not accept email.",
            "Senders get a clean rejection.", ""))
        return result

    # Any other shape that carries a "." exchange. RFC 7505 section 3: a
    # domain that publishes a null MX MUST NOT publish any other MX record,
    # and the null MX has preference 0. Either mistake used to fall into the
    # per-host path below and read as a dangling MX with a blank host name,
    # with advice to add addresses for it.
    null_entries = [(p, h) for p, h in raw_mx if h in (".", "")]
    if null_entries:
        result["null_mx_misconfigured"] = True
        result["null_mx_count"] = len(null_entries)
        raw_mx = [(p, h) for p, h in raw_mx if h not in (".", "")]
        if raw_mx:
            result["issues"].append(_make_issue(
                "error", "Null MX published next to other MX records",
                "A null MX (RFC 7505) is published next to other MX records. The null "
                "MX must be the only MX record: delete either the null MX or the others.",
                "Senders may treat the domain as refusing all mail, or ignore the null MX.",
                "Delete the null MX record (. ) if this domain receives mail, or delete the "
                "other MX records if it does not."))
        elif len(null_entries) > 1:
            # Two null MX records differ in preference (a DNS answer holds no
            # duplicate records), so "wrong preference" would name the wrong
            # problem when one of them is 0.
            _prefs = ", ".join(str(p) for p, _ in null_entries)
            result["issues"].append(_make_issue(
                "error", "More than one null MX record",
                f"This domain publishes {len(null_entries)} null MX records, at preferences "
                f"{_prefs}. A null MX must be the only MX record (RFC 7505 section 3), so "
                "this set is not a valid null MX.",
                "Senders may not recognize the declaration that this domain takes no mail.",
                "Keep one record, 0 . (preference 0, exchange a single dot), and delete the others."))
        else:
            _pref = null_entries[0][0]
            result["issues"].append(_make_issue(
                "error", f"Null MX at preference {_pref}",
                f"The null MX should use preference 0 (RFC 7505 section 3). This one uses "
                f"{_pref}, so it is not a valid null MX.",
                "Senders may not recognize the declaration that this domain takes no mail.",
                "Replace the record with 0 . (preference 0, exchange a single dot)."))

    # A and AAAA for every MX host at once. The lookups are independent, and
    # one after another they were most of this check's time.
    lookups = [(h, t) for _, h in raw_mx if not _is_ip_address(h) for t in ("A", "AAAA")]
    mapper = executor.map if executor is not None else map
    addresses = dict(zip(lookups, mapper(lambda ht: _resolve_host(*ht), lookups)))

    # Analyze each MX host
    seen_providers = set()
    priorities = [p for p, _ in raw_mx]

    for priority, hostname in raw_mx:
        mx_detail = {
            "priority": priority, "hostname": hostname,
            "provider": None, "resolved": False,
            "ips": [],
        }

        if _is_ip_address(hostname):
            mx_detail["ip_literal"] = True
            result["issues"].append(_make_issue(
                "error", f"MX points to IP address: {hostname}",
                "RFC 5321 requires MX to point to hostnames, not IPs.",
                "Some servers will refuse delivery.",
                "Create a hostname and point the MX there."))
            result["mx_details"].append(mx_detail)
            continue

        provider = _detect_provider(hostname)
        if provider:
            mx_detail["provider"] = provider
            if provider not in seen_providers:
                seen_providers.add(provider)
                result["providers"].append(provider)

        (_a, _a_alias), (_aaaa, _aaaa_alias) = addresses[(hostname, "A")], addresses[(hostname, "AAAA")]
        mx_detail["ips"] = (_a or []) + (_aaaa or [])
        mx_detail["resolved"] = bool(mx_detail["ips"])

        _alias = _a_alias or _aaaa_alias
        if _alias and mx_detail["resolved"]:
            # RFC 2181 section 10.3: the name in an MX record "must not be
            # an alias". RFC 5321 section 5.1 puts a CNAME answer for an MX
            # target outside the standard.
            mx_detail["cname"] = _alias
            result["issues"].append(_make_issue(
                "warning", f"MX host '{hostname}' is a CNAME",
                f"'{hostname}' is a CNAME to {_alias}. An MX record must name a host with "
                "its own A or AAAA records, not an alias (RFC 2181 section 10.3, RFC 5321 "
                "section 5.1). Most senders follow the alias, but they are not required to.",
                "Delivery through this MX depends on each sender tolerating the alias.",
                f"Point the MX record at {_alias} directly, or replace the CNAME at "
                f"'{hostname}' with A or AAAA records."))

        _unreachable = [ip for ip in mx_detail["ips"] if _is_unreachable_address(ip)]
        if _unreachable:
            mx_detail["unreachable_ips"] = _unreachable
            _all = len(_unreachable) == len(mx_detail["ips"]) and _a is not None and _aaaa is not None
            mx_detail["reachable"] = not _all
            _list = ", ".join(_unreachable)
            if _all:
                result["issues"].append(_make_issue(
                    "error", f"MX host '{hostname}' has no public address",
                    f"'{hostname}' resolves only to {_list}, a private, loopback, "
                    "multicast or otherwise unusable address. Senders on the internet cannot reach it, so "
                    "mail for this MX is not delivered.",
                    "Mail delivery will fail for this MX.",
                    f"Point '{hostname}' at the public address of the mail server, or "
                    "remove this MX record."))
            else:
                result["issues"].append(_make_issue(
                    "warning", f"MX host '{hostname}' lists a private address",
                    f"'{hostname}' also resolves to {_list}, a private, loopback, "
                    "multicast or otherwise unusable address that senders on the internet cannot reach. "
                    "A sender that tries it first waits for it to fail.",
                    "Slower or failed delivery attempts.",
                    f"Remove {_list} from the address records of '{hostname}'."))

        if not mx_detail["resolved"]:
            if _a is None or _aaaa is None:
                # A lookup did not complete: no claim that the host is
                # dangling, and certainly no advice to remove a mail route.
                mx_detail["resolved"] = None
                result["issues"].append(_make_issue(
                    "info", f"Could not resolve MX host '{hostname}'",
                    f"The address lookup for '{hostname}' did not complete, so this audit "
                    "could not confirm it has addresses.", "",
                    "Run the audit again. If this repeats, check the DNS for that host."))
            else:
                result["issues"].append(_dangling_mx_issue(domain, hostname))

        result["mx_details"].append(mx_detail)

    # Redundancy check.
    #
    # A single MX at a recognised provider is not a single point of failure:
    # the provider fans out behind the one hostname it gives you, and
    # Microsoft's own setup documentation requires exactly one MX record. The
    # card's explanation already said this ("handle redundancy internally...
    # does not indicate a single point of failure") while the status stayed
    # amber and the fix said to add a secondary, so the card argued with
    # itself and the advice broke the provider's supported configuration.
    #
    # Detected with _detect_provider, the same matcher the MX card's own
    # provider column uses, rather than a second list kept in step by hand.
    #
    # Hosts are counted, not records: one host listed at two preferences is
    # still one host. A host that cannot take mail at all (an IP literal, no
    # address, only private addresses) has its own error and is no failover.
    _distinct = list(dict.fromkeys(h.lower().rstrip(".") for _, h in raw_mx))
    result["host_count"] = len(_distinct)
    _usable = {
        d["hostname"].lower().rstrip("."): set(d["ips"])
        for d in result["mx_details"]
        if not d.get("ip_literal") and d["resolved"] is not False
        and d.get("reachable", True)
    }
    # Two names on one address are one server. Left alone when a lookup did
    # not complete or a provider runs the hosts.
    _all_ips = set().union(*_usable.values()) if _usable else set()
    _shared = (
        len(_usable) >= 2 and len(_all_ips) == 1 and not result["providers"]
        and all(d["resolved"] for d in result["mx_details"]
                if not d.get("ip_literal"))
    )
    result["redundant"] = len(_usable) >= 2 and not _shared
    _broken_only = not _usable
    if len(_distinct) == 1 and not _broken_only and not _detect_provider(raw_mx[0][1]):
        result["issues"].append(_make_issue(
            "warning", "Only one MX record (no redundancy)",
            "If this host becomes unavailable, inbound mail queues at the "
            "sending server and may eventually bounce.",
            "Single point of failure.",
            "Add a secondary MX record for failover."))
    elif _shared:
        _ip = next(iter(_all_ips))
        result["shared_address"] = _ip
        result["issues"].append(_make_issue(
            "warning", "MX hosts share one address (no redundancy)",
            f"{', '.join(_usable)} all resolve to {_ip}: one address under "
            f"{len(_usable)} names. If that address becomes unavailable, inbound mail "
            "queues at the sending server and may eventually bounce.",
            "No failover.",
            "Point a second MX record at a mail server on a different address."))

    # Duplicate priorities
    from collections import Counter
    dupes = {p: c for p, c in Counter(priorities).items() if c > 1}
    for p, count in dupes.items():
        hosts = [h for pri, h in raw_mx if pri == p]
        result["warnings"].append(
            f"Priority {p} shared by {count} hosts ({', '.join(hosts)}).")

    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"

    for issue in result["issues"]:
        fix = issue.get("fix")
        if fix and fix not in result["recommendations"]:
            result["recommendations"].append(fix)

    return result
