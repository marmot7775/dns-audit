"""
Hardened MTA-STS / TLS-RPT / BIMI Validators
DNS Security Auditor
"""

import ipaddress
import re
import socket
import defusedxml.ElementTree as ET
from defusedxml import DefusedXmlException, EntitiesForbidden
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

# RFC 8461 section 3.1: sts-id = %s"id=" 1*32(ALPHA / DIGIT)
_STS_ID_RE = re.compile(r"[A-Za-z0-9]{1,32}")

try:
    import requests
    import http_tls

    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


# Carrier-Grade NAT (RFC 6598). Not classified by ipaddress.is_private
# in Python 3.12, so check it explicitly. Drop once is_private covers it
# (Python 3.13+ via is_global, but requirements.txt targets 3.10+).
_CGNAT = ipaddress.ip_network('100.64.0.0/10')


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Reject anything that isn't a routable, non-special public address."""
    if (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return True
    return False


class HostResolutionError(ValueError):
    """The hostname did not resolve, as opposed to resolving somewhere blocked.

    A ValueError subclass so callers that only care that the fetch was
    refused keep working. Callers that report on the host need the
    difference: "does not resolve" and "resolves to a private address" are
    different findings with different fixes. ``transient`` is True when the
    resolver could not complete the lookup (EAI_AGAIN and the like), so
    nothing was learned about the name.
    """

    def __init__(self, message: str, transient: bool = False):
        super().__init__(message)
        self.transient = transient


# getaddrinfo codes that mean the name has no address. EAI_NODATA is not
# defined on every platform.
_GAI_NO_ADDRESS = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}


def _resolve_and_validate(hostname: str) -> str:
    """Resolve hostname to IP, reject private/internal addresses.
    Returns the first resolved IP (the one _safe_fetch will pin to).
    Raises ValueError if ANY resolved IP is blocked, and HostResolutionError
    (a ValueError) if resolution fails.

    Checking every result (not just results[0]) prevents DNS rebinding /
    multi-record SSRF: if a hostname resolves to both public and private
    addresses, the connection is refused outright."""
    try:
        results = socket.getaddrinfo(hostname, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise HostResolutionError(
            f"DNS resolution failed for {hostname}: {e}",
            transient=e.errno not in _GAI_NO_ADDRESS,
        )
    if not results:
        raise HostResolutionError(f"DNS resolution failed for {hostname}")
    for res in results:
        ip_str = res[4][0]
        if _is_blocked_ip(ipaddress.ip_address(ip_str)):
            raise ValueError(f"Resolved IP {ip_str} is not a public address")
    return str(results[0][4][0])


if REQUESTS_AVAILABLE:
    class _PinnedHostSSLAdapter(http_tls.SharedContextAdapter):
        """Use the Host header for SNI and TLS cert validation.

        Lets us connect to a DNS-pinned IP (SSRF protection) while still
        validating the certificate against the original hostname, as
        required by RFC 8461 §3.3 for MTA-STS. Pattern from
        requests-toolbelt's HostHeaderSSLAdapter.

        Uses the process-wide pinned SSLContext from http_tls. urllib3 sets
        check_hostname to False on that context and matches the certificate
        against assert_hostname itself, so every request through here must
        carry a Host header; without one there would be no hostname check.
        """

        context_name = "pinned"

        def send(self, request, **kwargs):
            host_header = None
            for header in request.headers:
                if header.lower() == "host":
                    host_header = request.headers[header]
                    break
            connection_pool_kw = self.poolmanager.connection_pool_kw
            if host_header:
                ssl_hostname = host_header.split(":", 1)[0]
                connection_pool_kw["assert_hostname"] = ssl_hostname
                connection_pool_kw["server_hostname"] = ssl_hostname
            else:
                raise ValueError("_PinnedHostSSLAdapter requires a Host header")
            return super().send(request, **kwargs)


def _safe_fetch(url: str, timeout: float = 10.0, **kwargs) -> "requests.Response":
    """Fetch a URL with SSRF protection. Resolves hostname once,
    validates the IP, then connects directly to the pinned IP.
    TLS certificate verification is preserved against the original
    hostname via SNI override.
    Raises ValueError if the target is a private/internal address."""
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"No hostname in URL: {url}")

    ip = _resolve_and_validate(hostname)

    # IPv6 literals need brackets in URL netloc
    ip_literal = f"[{ip}]" if ":" in ip else ip
    new_netloc = f"{ip_literal}:{parsed.port}" if parsed.port else ip_literal
    if parsed.username:
        userinfo = parsed.username
        if parsed.password:
            userinfo += f":{parsed.password}"
        new_netloc = f"{userinfo}@{new_netloc}"
    pinned_url = parsed._replace(netloc=new_netloc).geturl()

    headers = kwargs.pop("headers", None) or {}
    # Strip any caller-supplied Host header; we set it explicitly.
    headers = {k: v for k, v in headers.items() if k.lower() != "host"}
    headers["Host"] = hostname

    # Fresh session per call: urllib3 snapshots connection_pool_kw at pool
    # creation, so a shared session could reuse a stale pool with the wrong
    # SNI/assert_hostname for a different Host header. Only the SSLContext
    # underneath is shared (http_tls), so the CA bundle is not reparsed per call.
    session = http_tls.session(_PinnedHostSSLAdapter())

    return session.get(
        pinned_url,
        headers=headers,
        timeout=timeout,
        allow_redirects=False,
        **kwargs,
    )

try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

from dns_tools import (
    is_bimi_version_tag,
    is_dmarc_version_tag,
    is_mta_sts_version_tag,
    is_tls_rpt_version_tag,
    mta_sts_version_deviations,
    tls_rpt_version_deviations,
)




from dns_tools import get_resolver as _get_resolver, lookup_ttl as _lookup_ttl, make_issue as _make_issue


class LookupFailed(Exception):
    """The DNS query did not complete: SERVFAIL, REFUSED or a timeout.

    Distinct from an empty result, which means the record is genuinely absent.
    Collapsing the two made MTA-STS, TLS-RPT and BIMI report "not configured"
    off a query that never ran, with fix text telling the operator to publish a
    record they may already have.
    """


def _lookup_txt(name: str, raise_on_failure: bool = False) -> List[str]:
    """TXT records at name, each multi-string record joined with no separator.

    Differs from audit_engine._lookup_txt on failure and on escapes: with
    raise_on_failure a failed lookup raises this module's LookupFailed rather
    than the dnspython exception, and an escaped semicolon (backslash ;) is
    left as the resolver returned it rather than unescaped.
    """
    if not DNS_AVAILABLE:
        return []
    try:
        resolver = _get_resolver()
        answers = resolver.resolve(name, "TXT")
        records = []
        for rdata in answers:
            parts = []
            for part in rdata.strings:
                # errors="replace": a TXT record is bytes, not UTF-8 by
                # contract. UnicodeDecodeError is not a DNSException, so one
                # undecodable byte anywhere at _mta-sts, _smtp._tls or
                # default._bimi escaped every handler here and took the whole
                # check down with a server-error card. audit_engine._lookup_txt
                # was fixed for this; this copy was missed.
                parts.append(
                    part.decode("utf-8", errors="replace")
                    if isinstance(part, bytes) else str(part)
                )
            records.append("".join(parts))
        return records
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as e:
        # NoNameservers (SERVFAIL/REFUSED from every nameserver) and Timeout
        # land here. Nothing was learned.
        if raise_on_failure:
            raise LookupFailed(f"{name}: {type(e).__name__}") from e
        return []


def _lookup_records(name: str, rdtype: str, raise_on_failure: bool = False) -> List[str]:
    if not DNS_AVAILABLE:
        return []
    try:
        resolver = _get_resolver()
        answers = resolver.resolve(name, rdtype)
        return [str(rdata).rstrip(".") for rdata in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as e:
        if raise_on_failure:
            raise LookupFailed(f"{name}: {type(e).__name__}") from e
        return []


def _parses_as_url(url: str) -> bool:
    """urlparse raises ValueError on some input, "https://[bad" for one."""
    try:
        urlparse(url)
        return True
    except ValueError:
        return False


# ============================================================
# MTA-STS VALIDATOR (RFC 8461)
# ============================================================

def _validate_mta_sts_txt(record: str) -> Tuple[Dict[str, str], List[Dict]]:
    issues = []
    tags = {}
    parts = [p.strip() for p in record.split(";") if p.strip()]

    for part in parts:
        if "=" not in part:
            issues.append(_make_issue(
                "warning", f"Malformed MTA-STS tag: '{part}'",
                "MTA-STS tags must be in key=value format.",
                "Tag will be ignored.",
                f"Fix syntax: ensure '{part}' uses key=value format.",
            ))
            continue
        key, _, value = part.partition("=")
        _written = key.strip()
        _spaced = key != key.rstrip() or value != value.lstrip()
        key = _written.lower()
        value = value.strip()
        # RFC 8461 section 3.1: sts-id = %s"id=", with no room for whitespace
        # around the equals sign. A sender that follows the grammar finds no
        # id in "id = abc" and ignores the record, as with "ID=". The version
        # tag's spacing is settled before this runs.
        if _spaced and key != "v":
            issues.append(_make_issue(
                "warning", f"Space around the equals sign in the MTA-STS '{_written}' tag",
                f"The record writes '{part}'. RFC 8461 section 3.1 writes the tag as "
                f"'{_written}=' with nothing around the equals sign. Many senders accept "
                "the space, but one that follows the grammar exactly does not find the "
                "tag and ignores the record.",
                "A strict sender applies no MTA-STS policy for this domain.",
                f"Remove the spaces: {_written}={value}",
            ))
        # RFC 8461 section 3.1: sts-id = %s"id=", a case-sensitive string
        # (RFC 7405). The version tag's case is settled before this runs.
        if key == "id" and _written != "id":
            issues.append(_make_issue(
                "warning", f"MTA-STS tag '{_written}' should be written 'id'",
                f"The record writes the id tag as '{_written}'. RFC 8461 section 3.1 "
                "defines it as the lowercase 'id', case sensitive. Many senders accept "
                "either, but one that follows the grammar exactly finds no id and "
                "ignores the record.",
                "A strict sender applies no MTA-STS policy for this domain.",
                f"Write the tag in lowercase: id={value}",
            ))
        if key in tags:
            issues.append(_make_issue(
                "warning", f"Duplicate MTA-STS tag: '{key}'",
                f"The tag '{key}' appears more than once.",
                "Behavior is undefined for duplicate tags.",
                f"Remove the duplicate '{key}' tag.",
            ))
            continue
        tags[key] = value

    if "v" not in tags:
        issues.append(_make_issue(
            "error", "Missing required 'v' tag in MTA-STS TXT record",
            "The MTA-STS TXT record must contain 'v=STSv1'.",
            "Record will not be recognized as MTA-STS.",
            "Add 'v=STSv1' to the TXT record.",
        ))
    elif tags["v"].upper() != "STSV1":
        issues.append(_make_issue(
            "error", f"Invalid MTA-STS version: v={tags['v']}",
            f"MTA-STS version must be 'STSv1'. Found '{tags['v']}'.",
            "Record will not be processed.",
            "Change to 'v=STSv1'.",
        ))

    if "id" not in tags:
        issues.append(_make_issue(
            "error", "Missing required 'id' tag in MTA-STS TXT record",
            "The 'id' tag is required and must change whenever the policy is updated.",
            "Senders will not know when the policy changes.",
            "Add an 'id' value, e.g., id=20240101.",
        ))
    elif not tags["id"]:
        issues.append(_make_issue(
            "error", "Empty 'id' value in MTA-STS TXT record",
            "The id must be a non-empty string.",
            "Senders cannot track policy changes.",
            "Set id to a unique value like a timestamp: id=20240101T120000",
        ))
    elif not _STS_ID_RE.fullmatch(tags["id"]):
        _bad_id = tags["id"]
        issues.append(_make_issue(
            "error", f"Invalid 'id' value in MTA-STS TXT record: '{_bad_id}'",
            "RFC 8461 section 3.1 defines sts-id as 1*32(ALPHA / DIGIT): between "
            "1 and 32 letters and digits and nothing else. Punctuation such as "
            "the hyphens in id=2024-01-01, or a value longer than 32 characters, "
            "is outside the grammar.",
            "Senders that validate the record will not apply the policy.",
            "Use letters and digits only, e.g., id=20240101120000",
        ))

    valid_tags = {"v", "id"}
    for key in tags:
        if key not in valid_tags:
            issues.append(_make_issue(
                "info", f"Unknown MTA-STS TXT tag: '{key}'",
                f"'{key}' is not a tag defined in RFC 8461 section 3.1. The record "
                "format allows extension fields, so senders ignore it rather than "
                "reject the record.",
                "Senders that do not recognize this tag ignore it.",
                f"Remove '{key}' only if it was a typo for v or id.",
            ))

    return tags, issues


def _validate_mta_sts_policy(policy_text: str, domain: str) -> Tuple[Dict[str, Any], List[Dict]]:
    issues = []
    policy: Dict[str, Any] = {
        "version": None, "mode": None,
        "mx_patterns": [], "max_age": None, "raw": policy_text,
    }
    seen_keys = set()
    lines = policy_text.strip().splitlines()

    for line_num, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        if ":" not in line:
            issues.append(_make_issue(
                "warning", f"Malformed policy line {line_num}: '{line}'",
                "Policy lines must be in 'key: value' format.",
                "This line will be ignored.",
                f"Fix line {line_num} to use 'key: value' format.",
            ))
            continue

        key, _, value = line.partition(":")
        _written = key.strip()
        key = _written.lower()
        value = value.strip()

        # RFC 8461 section 3.2 writes the field names as case-sensitive
        # strings: %s"version", %s"mode", %s"mx", %s"max_age" (RFC 7405).
        if key in ("version", "mode", "mx", "max_age") and _written != key:
            issues.append(_make_issue(
                "warning", f"Policy field '{_written}' should be written '{key}'",
                f"The policy file writes the {key} field as '{_written}'. RFC 8461 "
                f"section 3.2 defines the name as the lowercase '{key}', case sensitive. "
                "Many senders accept either, but one that follows the grammar exactly "
                f"reads '{_written}' as an unknown field and ignores the line.",
                f"A strict sender reads the policy as having no {key} line.",
                f"Write the field name in lowercase: '{key}: {value}'.",
            ))

        # RFC 8461 section 3.2: for a duplicated field every entry after the
        # first SHALL be ignored, so the first value stays in force. mx is
        # the one field that repeats by design.
        if key != "mx" and key in seen_keys:
            issues.append(_make_issue(
                "warning", f"Duplicate policy field: '{key}'",
                "RFC 8461 section 3.2 has senders ignore every entry after the first.",
                f"The first '{key}' value is the one in force.",
                f"Remove the duplicate '{key}' line.",
            ))
            continue
        seen_keys.add(key)

        if key == "version":
            policy["version"] = value
            if value != "STSv1":
                issues.append(_make_issue(
                    "error", f"Invalid policy version: '{value}'",
                    "Policy file version must be 'STSv1'.",
                    "Policy will not be processed by senders.",
                    "Change to 'version: STSv1'.",
                ))
        elif key == "mode":
            policy["mode"] = value.lower()
            valid_modes = {"enforce", "testing", "none"}
            if value.lower() not in valid_modes:
                issues.append(_make_issue(
                    "error", f"Invalid MTA-STS mode: '{value}'",
                    "Valid modes are: enforce, testing, none.",
                    "Policy behavior is undefined.",
                    "Set mode to 'enforce', 'testing', or 'none'.",
                ))
            # The mode values are case-sensitive too: %s"testing" /
            # %s"enforce" / %s"none".
            if value.lower() in valid_modes and value != value.lower():
                issues.append(_make_issue(
                    "warning", f"MTA-STS mode '{value}' should be written '{value.lower()}'",
                    f"The policy file gives the mode as '{value}'. RFC 8461 section 3.2 "
                    f"defines the value as the lowercase '{value.lower()}', case "
                    "sensitive. Many senders accept either case, but one that follows the "
                    "grammar exactly finds no valid mode and does not apply the policy.",
                    "A strict sender applies no MTA-STS policy for this domain.",
                    f"Write the value in lowercase: 'mode: {value.lower()}'.",
                ))
            if value.lower() not in valid_modes:
                pass
            elif value.lower() == "none":
                issues.append(_make_issue(
                    "info", "MTA-STS mode is 'none' (disabled)",
                    "Mode 'none' tells senders the domain is not using MTA-STS.",
                    "No TLS enforcement on inbound mail.",
                    "Set mode to 'testing' to start monitoring, then 'enforce'.",
                ))
            elif value.lower() == "testing":
                issues.append(_make_issue(
                    "info", "MTA-STS mode is 'testing'",
                    "Senders will attempt TLS but not reject on failure.",
                    "TLS is preferred but not required.",
                    "Move to mode=enforce once TLS works reliably.",
                ))
        elif key == "mx":
            policy["mx_patterns"].append(value)
        elif key == "max_age":
            try:
                # RFC 8461 section 3.2: max_age is 1*10DIGIT. int() also
                # takes "-5", "+5" and "1_000_000", which the grammar does not.
                if not re.fullmatch(r"[0-9]{1,10}", value):
                    raise ValueError(value)
                max_age_val = int(value)
                policy["max_age"] = max_age_val
                if max_age_val < 86400:
                    issues.append(_make_issue(
                        "warning",
                        f"max_age is very short: {max_age_val} seconds",
                        "A very short max_age means frequent re-fetching.",
                        "Brief window of protection.",
                        "Set max_age to at least 86400 (1 day). Recommended: 604800 (1 week).",
                    ))
                elif max_age_val > 31557600:
                    issues.append(_make_issue(
                        "error",
                        f"max_age exceeds the RFC 8461 maximum: {max_age_val} seconds",
                        "RFC 8461 section 3.2 gives max_age a maximum of 31557600 "
                        "seconds (one year). This value is out of range, not merely "
                        "long.",
                        "The policy is invalid and senders may refuse to apply it.",
                        "Set max_age to 31557600 or less. Recommended: 604800 (1 week).",
                    ))
            except ValueError:
                policy["max_age"] = -1
                issues.append(_make_issue(
                    "error", f"max_age is not a number: '{value}'",
                    "max_age must be an integer (seconds).",
                    "Policy may not be processed correctly.",
                    "Set max_age to a number, e.g., max_age: 604800",
                ))
        else:
            # RFC 8461 section 3.2: unknown fields SHALL be ignored (the
            # grammar's sts-policy-extension), so this is information.
            issues.append(_make_issue(
                "info", f"Unknown policy field: '{key}'",
                "Senders ignore policy fields RFC 8461 does not define, so this one has no effect.",
                "",
                f"Remove '{key}' unless it is a deliberate extension.",
            ))

    if policy["version"] is None:
        issues.append(_make_issue("error", "Missing 'version' in policy file",
            "The policy file must contain 'version: STSv1'.", "", "Add 'version: STSv1'."))
    if policy["mode"] is None:
        issues.append(_make_issue("error", "Missing 'mode' in policy file",
            "The policy file must specify a mode.", "", "Add 'mode: enforce'."))
    # RFC 8461 section 3.2: mx is required "at least once, except when mode
    # is none". Section 8.3 recommends exactly that minimal none policy
    # (version, mode: none, a small max_age) to withdraw MTA-STS cleanly.
    if not policy["mx_patterns"] and policy["mode"] != "none":
        issues.append(_make_issue("error", "No 'mx' entries in policy file",
            "The policy file must list at least one MX hostname pattern.", "",
            f"Add mx lines, e.g., 'mx: mail.{domain}'."))
    if policy["max_age"] is None:
        issues.append(_make_issue("error", "Missing 'max_age' in policy file",
            "max_age is required.", "", "Add 'max_age: 604800'."))

    if policy["mx_patterns"]:
        actual_mx = _lookup_records(domain, "MX")
        actual_mx_hosts = []
        for mx_rec in actual_mx:
            parts = mx_rec.split(None, 1)
            if len(parts) == 2:
                actual_mx_hosts.append(parts[1].rstrip(".").lower())
        def _covers(pattern, mx_host):
            # RFC 8461 section 4.1: a leading "*." matches exactly one label.
            pattern = pattern.lower().rstrip(".")
            if pattern.startswith("*."):
                suffix = pattern[1:]  # e.g. ".example.com"
                return (mx_host.endswith(suffix)
                        and "." not in mx_host[:-len(suffix)]
                        and len(mx_host) > len(suffix.lstrip(".")))
            return mx_host == pattern

        patterns = policy["mx_patterns"]
        uncovered = [h for h in actual_mx_hosts
                     if not any(_covers(p, h) for p in patterns)]
        unused = [p for p in patterns
                  if not any(_covers(p, h) for h in actual_mx_hosts)]
        policy["mx_uncovered"] = uncovered
        policy["mx_covered"] = len(actual_mx_hosts) - len(uncovered)
        if uncovered and len(uncovered) == len(actual_mx_hosts) and policy["mode"] == "enforce":
            # RFC 8461 section 5: in enforce mode a sender "MUST NOT deliver
            # the message to hosts that fail MX matching". With no MX host
            # matched there is no host left to deliver to.
            hosts_str = ", ".join(uncovered)
            n = len(uncovered)
            issues.append(_make_issue(
                "error",
                "The MTA-STS policy is in enforce mode and matches none of this "
                "domain's MX hosts",
                f"No mx line in the policy matches {hosts_str}, and the policy is in "
                "enforce mode. Senders that honor MTA-STS, Gmail and Microsoft among "
                f"them, will not deliver to {'any of those hosts' if n > 1 else 'that host'}, "
                "so their mail to this domain is not delivered (RFC 8461 section 5).",
                "Inbound mail from senders that honor MTA-STS is refused.",
                f"Add an mx line for {hosts_str} to the policy file, or a wildcard line "
                f"that covers {'them' if n > 1 else 'it'}, and change the id in the "
                f"_mta-sts.{domain} TXT record so senders fetch the new policy.",
            ))
        elif uncovered:
            hosts_str = ", ".join(uncovered)
            n = len(uncovered)
            issues.append(_make_issue(
                "warning",
                f"MX host{'s' if n > 1 else ''} {hosts_str} {'are' if n > 1 else 'is'} "
                f"not covered by the MTA-STS policy",
                f"No mx line in the policy matches {hosts_str}. Senders that enforce "
                f"the policy will not deliver to {'those hosts' if n > 1 else 'that host'}.",
                "Mail can be deferred or bounced when the covered MX hosts are unavailable.",
                f"Add an mx line for {hosts_str}, or a wildcard line that covers "
                f"{'them' if n > 1 else 'it'}.",
            ))
        if unused and actual_mx_hosts:
            lines_str = ", ".join(f"'{p}'" for p in unused)
            n = len(unused)
            issues.append(_make_issue(
                "info",
                f"MTA-STS mx line{'s' if n > 1 else ''} {lines_str} "
                f"match{'' if n > 1 else 'es'} no current MX host",
                f"The policy line{'s' if n > 1 else ''} {lines_str} "
                f"match{'' if n > 1 else 'es'} no current MX host. This does no harm; "
                f"remove {'them' if n > 1 else 'it'} if no longer needed.",
            ))

    return policy, issues


# RFC 8461 section 3.3 suggests 64 KB as the most a sender should accept.
MTA_STS_POLICY_MAX_BYTES = 64 * 1024


def check_mta_sts(domain: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "check": "MTA-STS", "domain": domain,
        "txt_record": None, "txt_tags": {},
        "policy_url": None, "policy": None,
        "policy_mode": None, "policy_mx": [], "policy_max_age": None,
        "status": "ok", "issues": [], "warnings": [], "recommendations": [],
    }

    if not DNS_AVAILABLE:
        result["status"] = "error"
        result["issues"].append(_make_issue("error", "DNS library not available",
            "Cannot perform DNS lookups.", "", "pip install dnspython"))
        return result

    txt_name = f"_mta-sts.{domain}"
    # raise_on_failure: a SERVFAIL or a timeout is not "no record published".
    # Reporting "not configured" off a query that never completed hands the
    # operator a fix for a problem they may not have.
    try:
        all_txt = _lookup_txt(txt_name, raise_on_failure=True)
    except LookupFailed:
        result["status"] = "unavailable"
        result["unavailable_reason"] = "dns_lookup_failed"
        result["lookup_target"] = txt_name
        return result
    # RFC 8461 S3.1 writes sts-version = %s"v=STSv1". The %s prefix makes it
    # case sensitive per RFC 7405 S2, and the literal leaves no room for
    # whitespace around the equals sign. This used to lowercase, so a domain
    # publishing V=STSV1 got a clean pass while conforming senders ignored the
    # record and kept delivering without the policy.
    sts_records = [r for r in all_txt if is_mta_sts_version_tag(r)]

    if not sts_records:
        # A near miss is not the same as nothing published. Whoever wrote
        # V=STSV1 at _mta-sts meant to turn MTA-STS on, and "no record found"
        # sends them looking for a record that is already there.
        near_misses = [
            (r, d) for r in all_txt if (d := mta_sts_version_deviations(r))
        ]
        if near_misses:
            record, reasons = near_misses[0]
            result["status"] = "error"
            result["malformed_record"] = record
            result["issues"].append(_make_issue(
                "error", "MTA-STS TXT record is malformed and will be ignored",
                f"The TXT record at '_mta-sts.{domain}' is '{record}', but "
                + ", and ".join(reasons) + ". RFC 8461 section 3.1 has the record "
                "start with the version tag, case sensitive with no space around "
                "the equals sign, so senders discard this record.",
                "Senders ignore the record and deliver without the policy, "
                "exactly as if MTA-STS were not configured.",
                "Republish the record starting with exactly 'v=STSv1;'.",
            ))
            result["ttl"] = _lookup_ttl(txt_name)
            return result
        result["status"] = "warning"
        result["issues"].append(_make_issue(
            "warning", "No MTA-STS TXT record found",
            f"No TXT record found at '_mta-sts.{domain}'.",
            "Email may be transmitted without encryption.",
            f"Add a TXT record at '_mta-sts.{domain}' with value: v=STSv1; id=20240101",
        ))
        return result

    if len(sts_records) > 1:
        result["issues"].append(_make_issue(
            "error", f"Multiple MTA-STS TXT records found ({len(sts_records)})",
            f"{len(sts_records)} MTA-STS TXT records are published at _mta-sts.{domain}. "
            "RFC 8461 section 3.1 allows exactly one; with more, senders treat the "
            "domain as having no MTA-STS policy.", "",
            "Delete all but one MTA-STS TXT record.",
        ))

    sts_record = sts_records[0]
    result["txt_record"] = sts_record
    txt_tags, txt_issues = _validate_mta_sts_txt(sts_record)
    result["txt_tags"] = txt_tags
    result["issues"].extend(txt_issues)

    policy_url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    result["policy_url"] = policy_url

    if REQUESTS_AVAILABLE:
        try:
            try:
                resp = _safe_fetch(policy_url, timeout=10, stream=True)
            except HostResolutionError as e:
                if e.transient:
                    # The lookup did not complete, so this audit learned
                    # nothing about the host or the policy: Not checked,
                    # the same as a read timeout (_policy_not_checked).
                    _policy_not_checked(result, domain,
                                        f"the address lookup for mta-sts.{domain} did not complete")
                else:
                    # RFC 8461 section 3.3: senders fetch the policy over
                    # HTTPS from this host. With no address there is no
                    # policy, the same outcome as a 404.
                    result["issues"].append(_make_issue(
                        "error", f"mta-sts.{domain} does not resolve",
                        f"mta-sts.{domain} does not resolve, so senders cannot fetch the policy.",
                        "MTA-STS will not function.",
                        f"Publish an A or AAAA record for mta-sts.{domain} pointing at the "
                        "server that serves /.well-known/mta-sts.txt.",
                    ))
                resp = None
            except ValueError as e:
                result["issues"].append(_make_issue(
                    "warning", "MTA-STS host resolves to a private/reserved IP",
                    f"mta-sts.{domain}: {e}",
                    "Cannot verify MTA-STS policy.",
                    f"Ensure mta-sts.{domain} points to a public IP address.",
                ))
                result["status"] = "warning"
                return result
            if resp is None:
                pass
            elif resp.status_code == 200:
                content_type = resp.headers.get("Content-Type", "")
                if "text/plain" not in content_type and content_type:
                    result["issues"].append(_make_issue(
                        "warning",
                        f"Policy Content-Type is '{content_type}' (expected text/plain)",
                        "RFC 8461 specifies text/plain.", "",
                        "Serve the file as text/plain.",
                    ))
                # Streamed with a cap, the way the BIMI logo fetch is. resp.text
                # loaded and gunzipped the whole body, so a domain serving a
                # huge or gzip-bombed policy made every audit of it allocate
                # the lot. iter_content yields decoded bytes, so the cap counts
                # what lands in memory, not what crossed the wire.
                body = bytearray()
                too_large = False
                for chunk in resp.iter_content(chunk_size=8192):
                    body.extend(chunk)
                    if len(body) > MTA_STS_POLICY_MAX_BYTES:
                        too_large = True
                        break
                resp.close()
                if too_large:
                    result["issues"].append(_make_issue(
                        "error", "Policy file larger than 64 KB, not read",
                        "The policy file is over the 64 KB maximum RFC 8461 section 3.3 suggests, so this audit stopped reading it.",
                        "Senders that apply the same limit will not use this policy.",
                        "Reduce the policy file below 64 KB. A policy needs only the version, mode, mx and max_age lines.",
                    ))
                else:
                    # An unknown charset in the header (charset=binary) raises
                    # LookupError; RFC 8461 policies are ASCII, so fall back.
                    try:
                        policy_text = bytes(body).decode(
                            getattr(resp, "encoding", None) or "utf-8", errors="replace")
                    except (LookupError, TypeError):
                        policy_text = bytes(body).decode("utf-8", errors="replace")
                    policy_data, policy_issues = _validate_mta_sts_policy(policy_text, domain)
                    result["policy"] = policy_data
                    result["policy_mode"] = policy_data.get("mode")
                    result["policy_mx"] = policy_data.get("mx_patterns", [])
                    result["policy_max_age"] = policy_data.get("max_age")
                    result["policy_mx_uncovered"] = policy_data.get("mx_uncovered") or []
                    result["policy_mx_covered"] = policy_data.get("mx_covered")
                    result["issues"].extend(policy_issues)
            elif resp.status_code == 404:
                result["issues"].append(_make_issue(
                    "error", "MTA-STS policy file not found (HTTP 404)",
                    "DNS record exists but policy file is missing.",
                    "MTA-STS will not function.",
                    f"Create the policy file at {policy_url}",
                ))
            else:
                result["issues"].append(_make_issue(
                    "error", f"Policy file returned HTTP {resp.status_code}",
                    "The policy file returned an error.",
                    "MTA-STS will not function.",
                    f"Ensure {policy_url} returns HTTP 200.",
                ))
        except requests.exceptions.SSLError:
            result["issues"].append(_make_issue(
                "error", "TLS error fetching MTA-STS policy",
                f"HTTPS connection to mta-sts.{domain} failed.",
                "MTA-STS will not function.",
                f"Install a valid TLS certificate for mta-sts.{domain}.",
            ))
        except requests.exceptions.ConnectionError:
            result["issues"].append(_make_issue(
                "error", f"Cannot connect to mta-sts.{domain}",
                f"The host mta-sts.{domain} is not reachable.",
                "MTA-STS will not function.",
                f"Set up a web server at mta-sts.{domain} with HTTPS.",
            ))
        except requests.exceptions.Timeout:
            _policy_not_checked(result, domain,
                                f"the policy file at mta-sts.{domain} did not answer in time")
        except requests.exceptions.RequestException as e:
            result["issues"].append(_make_issue(
                "warning", f"Error fetching policy: {str(e)[:200]}",
                "Could not retrieve the MTA-STS policy file.", "",
                f"Verify {policy_url} is accessible.",
            ))

    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"
    elif result.get("policy_not_checked"):
        # The record was read and is fine, but the policy, which decides
        # what senders do, was not: Not checked, not "Could be stronger".
        # A problem found in the record itself still grades above.
        result["status"] = "unavailable"
        result["unavailable_reason"] = "policy_fetch_incomplete"
        result["lookup_target"] = f"mta-sts.{domain}"

    for issue in result["issues"]:
        fix = issue.get("fix")
        if fix and fix not in result["recommendations"]:
            result["recommendations"].append(fix)

    result["ttl"] = _lookup_ttl(f"_mta-sts.{domain}")
    return result


def _policy_not_checked(result: Dict[str, Any], domain: str, why: str) -> None:
    """Record that the MTA-STS policy fetch did not complete.

    Info, not a warning: nothing was learned about the policy, so it is not
    a finding (CLAUDE.md, unavailable: "the lookup did not complete").
    check_mta_sts turns the card Not checked when nothing else is wrong.
    """
    result["policy_not_checked"] = True
    result["policy_not_checked_reason"] = why
    result["issues"].append(_make_issue(
        "info", "MTA-STS policy not checked",
        f"The record was found, but {why}, so this audit did not read the policy.", "",
        f"Run the audit again. If this repeats, check that https://mta-sts.{domain}"
        "/.well-known/mta-sts.txt answers.",
    ))


# ============================================================
# TLS-RPT VALIDATOR (RFC 8460)
# ============================================================

_TLSRPT_VALID_TAGS = {"v", "rua"}

# draft-svg-tiny-ps-abrotman: a BIMI logo "SHOULD NOT exceed 32 kilobytes".
BIMI_LOGO_MAX_BYTES = 32 * 1024


def _tls_rpt_uri_problem(uri: str) -> Optional[Tuple[str, str, str]]:
    """Why one rua URI cannot take a report, as (issue, explanation, fix),
    or None when it can. The card counts only the URIs this passes."""
    uri_lower = uri.lower()
    if uri_lower.startswith("mailto:"):
        email = uri[7:].split("?", 1)[0]
        local, _, host = email.partition("@")
        if (not local or not host or "@" in host
                # An address with a space or an empty label (a..b, a leading
                # or trailing dot) is not one mail can be delivered to.
                or any(c.isspace() for c in email)
                or any(not label for label in host.split("."))):
            return (f"Invalid email in rua: '{uri}'",
                    "Must contain a valid email.", "Fix the email format.")
        return None
    if uri_lower.startswith("https:"):
        # urlparse raises ValueError on input like "https://[bad",
        # which used to escape the check as an Error card.
        if not _parses_as_url(uri) or not urlparse(uri).netloc or any(c.isspace() for c in uri):
            return (f"Invalid HTTPS URI: '{uri}'",
                    "Must be a valid URL.", "Fix the URL format.")
        return None
    return (f"Invalid rua URI scheme: '{uri}'",
            "Must use mailto: or https:.", "Use mailto: or https:// format.")


def _validate_tls_rpt_record(record: str, domain: str = "") -> Tuple[Dict[str, str], List[Dict]]:
    issues = []
    tags = {}
    _dom = domain
    parts = [p.strip() for p in record.split(";") if p.strip()]

    for part in parts:
        if "=" not in part:
            issues.append(_make_issue("warning", f"Malformed TLS-RPT tag: '{part}'",
                "Tags must be in key=value format.", "", f"Fix the syntax of '{part}'."))
            continue
        key, _, value = part.partition("=")
        _spaced = key != key.rstrip() or value != value.lstrip()
        key = key.strip().lower()
        value = value.strip()
        # RFC 8460 section 3: tlsrpt-rua = %s"rua=", with no room for
        # whitespace around the equals sign, so a sender that follows the
        # grammar finds no rua in "rua = mailto:..." and sends no report.
        if _spaced and key != "v":
            issues.append(_make_issue("warning",
                f"Space around the equals sign in the TLS-RPT '{key}' tag",
                f"The record writes '{part}'. RFC 8460 section 3 writes the tag as "
                f"'{key}=' with nothing around the equals sign. Many senders accept the "
                "space, but one that follows the grammar exactly does not find the tag "
                "and sends no report.", "",
                f"Remove the spaces: {key}={value}"))
        if key in tags:
            issues.append(_make_issue("warning", f"Duplicate TLS-RPT tag: '{key}'",
                f"'{key}' appears more than once.", "", "Remove the duplicate."))
            continue
        if key not in _TLSRPT_VALID_TAGS:
            # RFC 8460 section 3: parsers accept a superset of the spec and
            # ignore unknown fields, so this is information.
            issues.append(_make_issue("info", f"Unknown TLS-RPT tag: '{key}'",
                "Receivers ignore TLS-RPT tags RFC 8460 does not define, so this one has no effect.",
                "", f"Remove '{key}' unless it is a deliberate extension."))
        tags[key] = value

    if "v" not in tags:
        issues.append(_make_issue("error", "Missing required 'v' tag",
            "TLS-RPT record must start with 'v=TLSRPTv1'.", "", "Add 'v=TLSRPTv1'."))
    elif tags["v"].upper() != "TLSRPTV1":
        issues.append(_make_issue("error", f"Invalid TLS-RPT version: v={tags['v']}",
            "Version must be 'TLSRPTv1'.", "", "Change to 'v=TLSRPTv1'."))

    if "rua" not in tags:
        issues.append(_make_issue("error", "Missing required 'rua' tag",
            "TLS-RPT must specify where to send reports.", "",
            f"Add rua=mailto:tls-reports@{_dom}"))
    else:
        uris = [u.strip() for u in tags["rua"].split(",") if u.strip()]
        if not uris:
            # RFC 8460 section 3: tlsrpt-rua = "rua=" tlsrpt-uri *("," tlsrpt-uri),
            # so at least one URI. An empty value can deliver no report.
            issues.append(_make_issue("error", "rua lists no destination",
                "The rua tag is empty. RFC 8460 section 3 requires at least one "
                "mailto: or https: address in it, so no report can be sent.", "",
                f"Add a destination: rua=mailto:tls-reports@{_dom}"))
        for uri in uris:
            problem = _tls_rpt_uri_problem(uri)
            if problem:
                issues.append(_make_issue("error", problem[0], problem[1], "", problem[2]))

    return tags, issues


def check_tls_rpt(domain: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "check": "TLS-RPT", "domain": domain,
        "record": None, "records_found": 0, "tags": {},
        "report_destinations": [],
        "status": "ok", "issues": [], "warnings": [], "recommendations": [],
    }

    if not DNS_AVAILABLE:
        result["status"] = "error"
        result["issues"].append(_make_issue("error", "DNS library not available",
            "Cannot perform DNS lookups.", "", "pip install dnspython"))
        return result

    txt_name = f"_smtp._tls.{domain}"
    # raise_on_failure: a SERVFAIL or a timeout is not "no record published".
    # Reporting "not configured" off a query that never completed hands the
    # operator a fix for a problem they may not have.
    try:
        all_txt = _lookup_txt(txt_name, raise_on_failure=True)
    except LookupFailed:
        result["status"] = "unavailable"
        result["unavailable_reason"] = "dns_lookup_failed"
        result["lookup_target"] = txt_name
        return result
    # RFC 8460 S3 writes tlsrpt-version = %s"v=TLSRPTv1". The %s prefix makes
    # it case sensitive per RFC 7405 S2, and the literal leaves no room for
    # whitespace around the equals sign. This used to lowercase, so V=TLSRPTV1
    # earned a green card while conforming receivers discarded the record and
    # sent no reports. The operator's only symptom is reports that never
    # arrive, which looks exactly like having nothing to report.
    rpt_records = [r for r in all_txt if is_tls_rpt_version_tag(r)]

    if not rpt_records:
        # A near miss is not the same as nothing published. Say why it is
        # inert rather than reporting an absence the operator can see is wrong.
        near_misses = [
            (r, d) for r in all_txt if (d := tls_rpt_version_deviations(r))
        ]
        if near_misses:
            record, reasons = near_misses[0]
            result["status"] = "error"
            result["malformed_record"] = record
            result["issues"].append(_make_issue(
                "error", "TLS-RPT record is malformed and will be ignored",
                f"The TXT record at '_smtp._tls.{domain}' is '{record}', but "
                + ", and ".join(reasons) + ". RFC 8460 section 3 has the record "
                "start with the version tag, case sensitive with no space around "
                "the equals sign, so sending mail servers discard this record and "
                "never generate a report.",
                "No TLS reports are sent, and the silence is indistinguishable "
                "from having nothing to report.",
                "Republish the record starting with exactly 'v=TLSRPTv1;'.",
            ))
            result["ttl"] = _lookup_ttl(txt_name)
            return result
        result["status"] = "warning"
        result["issues"].append(_make_issue(
            "warning", "No TLS-RPT record found",
            f"No TXT record at '_smtp._tls.{domain}'.",
            "No visibility into encryption issues.",
            f"Add TXT at _smtp._tls.{domain}: v=TLSRPTv1; rua=mailto:tls-reports@{domain}",
        ))
        return result

    result["records_found"] = len(rpt_records)
    if len(rpt_records) > 1:
        result["issues"].append(_make_issue("error",
            f"Multiple TLS-RPT records ({len(rpt_records)})",
            f"{len(rpt_records)} TLS-RPT records are published at _smtp._tls.{domain}. "
            "RFC 8460 section 3 allows exactly one; with more, senders treat the "
            "domain as having no TLS-RPT and send no reports.",
            "", "Delete all but one TLS-RPT record, keeping every rua address you "
            "want in that one record."))

    record = rpt_records[0]
    result["record"] = record
    if len(rpt_records) > 1:
        # Every record, for change tracking: which one answers first varies.
        result["multiple_records"] = list(rpt_records)
    tags, tag_issues = _validate_tls_rpt_record(record, domain)
    result["tags"] = tags
    result["issues"].extend(tag_issues)

    if "rua" in tags:
        # Only the destinations a report can reach: one the validation above
        # rejected is not somewhere reports go.
        _uris = [u.strip() for u in tags["rua"].split(",") if u.strip()]
        result["report_destinations"] = [u for u in _uris if not _tls_rpt_uri_problem(u)]
        result["invalid_destinations"] = [u for u in _uris if _tls_rpt_uri_problem(u)]

    # MTA-STS synergy check
    mta_sts_txt = _lookup_txt(f"_mta-sts.{domain}")
    has_mta_sts = any(is_mta_sts_version_tag(r) for r in mta_sts_txt)
    if not has_mta_sts:
        result["issues"].append(_make_issue(
            "info", "TLS-RPT configured but MTA-STS is not",
            "TLS-RPT works best alongside MTA-STS.",
            "Limited value without MTA-STS or DANE.",
            "Consider implementing MTA-STS alongside TLS-RPT.",
        ))

    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"

    for issue in result["issues"]:
        fix = issue.get("fix")
        if fix and fix not in result["recommendations"]:
            result["recommendations"].append(fix)

    result["ttl"] = _lookup_ttl(f"_smtp._tls.{domain}")
    return result


# ============================================================
# BIMI VALIDATOR
# ============================================================

def _validate_bimi_record(record: str) -> Tuple[Dict[str, str], List[Dict]]:
    issues = []
    tags = {}
    parts = [p.strip() for p in record.split(";") if p.strip()]

    for part in parts:
        if "=" not in part:
            issues.append(_make_issue("warning", f"Malformed BIMI tag: '{part}'",
                "BIMI tags must be in key=value format.", "", f"Fix '{part}'."))
            continue
        key, _, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key in tags:
            issues.append(_make_issue("warning", f"Duplicate BIMI tag: '{key}'",
                f"'{key}' appears more than once.", "", "Remove duplicate."))
            continue
        tags[key] = value

    valid_tags = {"v", "l", "a", "lps", "avp"}
    for key in tags:
        if key not in valid_tags:
            issues.append(_make_issue("info", f"Unknown BIMI tag: '{key}'",
                "Valid BIMI tags are: v, l, a, lps, avp. Receivers ignore unrecognized tags per spec.", "", ""))

    if "v" not in tags:
        issues.append(_make_issue("error", "Missing 'v' tag",
            "BIMI record must have 'v=BIMI1'.", "", "Add 'v=BIMI1'."))
    elif tags["v"].upper() != "BIMI1":
        issues.append(_make_issue("error", f"Invalid version: v={tags['v']}",
            "Must be 'BIMI1'.", "", "Change to 'v=BIMI1'."))

    if not tags.get("l"):
        # "l" absent and "l=" (present but empty) are the same assertion:
        # the domain declines to publish a logo indicator at this selector.
        # Both must get the same status, not a warning for one spelling
        # and an info note for the other.
        issues.append(_make_issue("info", "No logo published ('l' tag absent or empty)",
            "No logo at this selector.", "", ""))
    else:
        logo_url = tags["l"]
        parsed = None
        if not _parses_as_url(logo_url):
            issues.append(_make_issue("error", f"Logo URL is not a valid URI: '{logo_url}'",
                "The l= value cannot be parsed as a URL, so no receiver can fetch the logo.",
                "", "Publish a valid https:// URL to the SVG logo."))
        else:
            parsed = urlparse(logo_url)
        if parsed is not None and parsed.scheme.lower() != "https":
            issues.append(_make_issue("error", "Logo URL is not HTTPS",
                "Must use HTTPS.", "", "Change to HTTPS."))
        if parsed is not None and not parsed.path.lower().endswith(".svg"):
            issues.append(_make_issue("warning", "Logo URL does not end in .svg",
                "BIMI logos must be SVG Tiny PS format.", "", "Use an SVG file with baseProfile='tiny-ps'."))

    if "a" in tags and tags["a"]:
        vmc_url = tags["a"]
        if not _parses_as_url(vmc_url):
            issues.append(_make_issue("error", f"VMC URL is not a valid URI: '{vmc_url}'",
                "The a= value cannot be parsed as a URL.", "",
                "Publish a valid https:// URL to the VMC."))
        elif urlparse(vmc_url).scheme.lower() != "https":
            issues.append(_make_issue("error", "VMC URL is not HTTPS",
                "Must use HTTPS.", "", "Change to HTTPS."))
    elif "a" not in tags:
        # No issue here: the BIMI card states the Gmail certificate requirement
        # once, in its explanation, and this detail repeated it wrongly
        # ("requires a VMC"; a CMC is accepted too).
        pass

    return tags, issues


def _parse_dmarc_tag(record: str, tag: str) -> Optional[str]:
    """Parse a single tag's value out of a DMARC record.

    Unlike a substring search (e.g. "p=reject" in record), this will not
    false-positive on sp=reject when checking the p= tag.
    """
    for part in record.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        key, _, value = part.partition("=")
        if key.strip().lower() == tag:
            return value.strip().lower()
    return None


def check_bimi(domain: str, dmarc_enforcing_override: Optional[bool] = None,
                dmarc_found_override: Optional[bool] = None,
                dmarc_pct_override: Optional[int] = None,
                dmarc_policy_override: Optional[str] = None,
                org_domain: Optional[str] = None,
                dmarc_blockers_override: Optional[List[Tuple[str, str, str]]] = None,
                ) -> Dict[str, Any]:
    """org_domain: the organizational domain, queried for a record when the
    domain itself publishes none (BIMI draft section 7.2 step 6).
    dmarc_blockers_override: (record owner, tag, value) for each DMARC tag on
    the author or organizational domain record that rules BIMI out under
    section 7.1 steps 7 to 9 and that the other overrides do not carry."""
    result: Dict[str, Any] = {
        "check": "BIMI", "domain": domain,
        "record": None, "records_found": 0, "tags": {},
        "logo_url": None, "vmc_url": None, "selector": "default",
        "status": "ok", "issues": [], "warnings": [], "recommendations": [],
    }

    if not DNS_AVAILABLE:
        result["status"] = "error"
        result["issues"].append(_make_issue("error", "DNS library not available",
            "Cannot perform DNS lookups.", "", "pip install dnspython"))
        return result

    bimi_name = f"default._bimi.{domain}"
    # raise_on_failure: a SERVFAIL or a timeout is not "no record published".
    # Reporting "not configured" off a query that never completed hands the
    # operator a fix for a problem they may not have.
    try:
        all_txt = _lookup_txt(bimi_name, raise_on_failure=True)
    except LookupFailed:
        result["status"] = "unavailable"
        result["unavailable_reason"] = "dns_lookup_failed"
        result["lookup_target"] = bimi_name
        return result
    # The BIMI draft S4.2 writes bimi-version = "v" *WSP "=" *WSP "BIMI1", so
    # whitespace around the equals sign is permitted, as it also is by the
    # RFC 6376 S3.2 tag-spec the draft adopts. This used to require the equals
    # sign to be tight against both sides, so a record written v = BIMI1 was
    # not assessed at all. The literal carries no %s prefix, so unlike DMARC,
    # MTA-STS and TLS-RPT the value stays case insensitive per RFC 7405 S2.
    bimi_records = [r for r in all_txt if is_bimi_version_tag(r)]

    # BIMI draft section 7.2 step 6: with no record at the author domain the
    # client queries the same selector at the organizational domain.
    _org = (org_domain or "").lower().rstrip(".")
    if not bimi_records and _org and _org != domain.lower().rstrip("."):
        org_name = f"default._bimi.{_org}"
        try:
            org_txt = _lookup_txt(org_name, raise_on_failure=True)
        except LookupFailed:
            result["status"] = "unavailable"
            result["unavailable_reason"] = "dns_lookup_failed"
            result["lookup_target"] = org_name
            return result
        bimi_records = [r for r in org_txt if is_bimi_version_tag(r)]
        if bimi_records:
            result["inherited_from"] = _org
            result["issues"].append(_make_issue(
                "info", f"BIMI record inherited from {_org}",
                f"No BIMI record at default._bimi.{domain}, so receivers use the one at "
                f"{org_name}, the organizational domain.", "", ""))

    if not bimi_records:
        result["status"] = "info"
        result["records_found"] = 0
        # Names the selector queried. A domain may publish under any selector,
        # named per message by the BIMI-Selector header field, and only the
        # default is discoverable from DNS. See GitHub issue 26.
        result["issues"].append(_make_issue(
            "info", "No BIMI record at the default selector",
            f"No BIMI TXT record at 'default._bimi.{domain}'. A custom selector "
            f"cannot be discovered from DNS.",
            "No brand logo in recipients' inboxes, unless a custom selector is in use.",
            f"Add TXT at 'default._bimi.{domain}': v=BIMI1; l=https://{domain}/logo.svg;",
        ))
        return result

    result["records_found"] = len(bimi_records)
    if len(bimi_records) > 1:
        result["issues"].append(_make_issue("error",
            f"Multiple BIMI records ({len(bimi_records)})",
            f"{len(bimi_records)} BIMI records are published at this selector. "
            "There should be exactly one.", "", "Delete all but one BIMI record."))

    record = bimi_records[0]
    result["record"] = record
    tags, tag_issues = _validate_bimi_record(record)
    result["tags"] = tags
    result["issues"].extend(tag_issues)
    result["logo_url"] = tags.get("l") or None
    result["vmc_url"] = tags.get("a") or None

    # DMARC prerequisite check
    # Use overrides from audit orchestrator (accounts for inherited policies).
    # DMARC presence and enforcement are passed separately: the orchestrator
    # always supplies a bool for enforcement, so a None-check on the
    # enforcement value alone can never distinguish "no DMARC record" from
    # "DMARC found but not enforcing".
    dmarc_policy = None
    if dmarc_found_override is not None:
        dmarc_found = dmarc_found_override
        dmarc_enforcing = bool(dmarc_enforcing_override)
        dmarc_pct = dmarc_pct_override if dmarc_pct_override is not None else 100
        dmarc_policy = dmarc_policy_override
    else:
        dmarc_records = _lookup_txt(f"_dmarc.{domain}")
        dmarc_found = False
        dmarc_enforcing = False
        dmarc_pct = 100
        for rec in dmarc_records:
            # The same matcher audit_engine uses at the apex and per
            # subdomain. This is BIMI's own fallback, reached only when the
            # orchestrator passes no overrides, and it held the third opinion
            # in this codebase about what a DMARC record is: it lowercased, so
            # it counted a v=dmarc1 record the DMARC card calls a syntax
            # error, and it had no whitespace tolerance, so it missed the
            # v = DMARC1 that RFC 9989 S5.4 permits.
            if is_dmarc_version_tag(rec):
                dmarc_found = True
                dmarc_policy = _parse_dmarc_tag(rec, "p")
                dmarc_enforcing = dmarc_policy in ("quarantine", "reject")
                pct_raw = _parse_dmarc_tag(rec, "pct")
                if pct_raw is not None:
                    try:
                        dmarc_pct = int(pct_raw)
                    except (ValueError, TypeError):
                        dmarc_pct = 100
                break

    # BIMI draft sections 4.3.1 and 7.5: a record with an empty l= and a= is
    # an explicit refusal to take part. It asks for no logo, so no DMARC
    # policy is a prerequisite for it.
    result["declined"] = not result["logo_url"] and not result["vmc_url"]

    if result["declined"]:
        pass
    elif not dmarc_found:
        result["issues"].append(_make_issue(
            "error", "BIMI requires DMARC, but no DMARC record found",
            "Email clients require DMARC enforcement before displaying BIMI logos.",
            "BIMI logos will not be displayed.",
            "Implement DMARC first, then set up BIMI.",
        ))
    elif not dmarc_enforcing:
        # The audit read this record; say what it found rather than guessing
        # at the common case. dmarc_policy is None only when the override
        # path was used without one, e.g. an inherited policy this check
        # was not given a name for.
        policy_desc = f"'{dmarc_policy}'" if dmarc_policy else "not enforcing"
        result["issues"].append(_make_issue(
            "warning", "DMARC not at enforcement (BIMI requires p=quarantine or p=reject)",
            f"Your DMARC policy is {policy_desc}.",
            "Most clients won't display BIMI logos.",
            "Move DMARC to p=quarantine or p=reject.",
        ))
    elif dmarc_pct is not None and dmarc_pct < 100:
        result["issues"].append(_make_issue(
            "warning", f"DMARC pct={dmarc_pct} disqualifies BIMI",
            "BIMI requires the DMARC policy at full enforcement: pct absent or pct=100.",
            "Most mailbox providers won't display your logo while pct is below 100.",
            "Remove the pct tag or set pct=100.",
        ))

    # BIMI draft section 7.1 steps 7 to 9 read two records, the author
    # domain's and the organizational domain's: p=none or sp=none on either,
    # or a pct below 100, and no receiver may show the logo.
    if dmarc_found and not result["declined"]:
        for owner, tag, value in dmarc_blockers_override or []:
            shown = f"{tag}={value}"
            if tag == "pct":
                why = ("BIMI requires the policy applied to all mail: pct absent or pct=100 "
                       "(BIMI draft section 7.1).")
                fix = f"Remove the pct tag from the DMARC record at _dmarc.{owner}, or set pct=100."
            elif tag == "sp":
                why = ("A subdomain policy of none on the domain's own DMARC record or its "
                       "organizational domain's rules BIMI out (BIMI draft section 7.1).")
                fix = (f"Set sp=quarantine or sp=reject in the DMARC record at _dmarc.{owner}, "
                       "or remove the sp tag so subdomains follow p.")
            else:
                why = ("BIMI requires p=quarantine or p=reject on both the domain's own DMARC "
                       "record and its organizational domain's (BIMI draft section 7.1).")
                fix = f"Move the DMARC record at _dmarc.{owner} to p=quarantine or p=reject."
            result["issues"].append(_make_issue(
                "warning", f"DMARC {shown} at {owner} disqualifies BIMI",
                f"The DMARC record at _dmarc.{owner} has {shown}. {why}",
                "Mailbox providers that follow the BIMI draft will not display the logo.",
                fix,
            ))

    # Logo accessibility and SVG validation
    result["svg_validated"] = None
    result["svg_profile"] = None

    if REQUESTS_AVAILABLE and result["logo_url"] and _parses_as_url(result["logo_url"]):
        try:
            try:
                resp = _safe_fetch(
                    result["logo_url"], timeout=10,
                    stream=True,
                    headers={"Accept": "image/svg+xml, */*"},
                )
            except HostResolutionError as e:
                # The host has no address (or the lookup did not finish), which
                # is not the private-address case below. Either way the logo
                # cannot be fetched: the same grade as an HTTP error.
                host = urlparse(result["logo_url"]).hostname or result["logo_url"]
                if e.transient:
                    # Nothing was learned about the logo, so this is not a
                    # finding: info, and the card is graded on the record.
                    result["logo_not_checked"] = True
                    result["issues"].append(_make_issue(
                        "info", f"Logo not checked: the address lookup for {host} did not complete",
                        f"The address lookup for {host} did not complete, so the logo was not checked.",
                        "", "Run the audit again. If this repeats, check the DNS for the logo host.",
                    ))
                else:
                    result["issues"].append(_make_issue(
                        "warning", f"Logo host {host} does not resolve",
                        f"{host} has no address, so mailbox providers cannot fetch the logo.",
                        "Logo is not accessible.",
                        f"Publish an A or AAAA record for {host}, or point l= at a host that serves the logo.",
                    ))
                resp = None
            except ValueError as e:
                result["issues"].append(_make_issue(
                    "warning", "BIMI logo URL resolves to a private/reserved IP",
                    f"The logo URL points to a non-public address: {e}", "",
                    "Ensure the logo URL points to a public server.",
                ))
                resp = None

            if resp is not None:
                if resp.status_code != 200:
                    result["issues"].append(_make_issue(
                        "warning", f"Logo URL returned HTTP {resp.status_code}",
                        "Logo is not accessible.", "",
                        "Ensure the logo URL returns HTTP 200.",
                    ))
                else:
                    ct = resp.headers.get("Content-Type", "")
                    if "svg" not in ct.lower() and "xml" not in ct.lower():
                        result["issues"].append(_make_issue(
                            "warning", f"Logo Content-Type is '{ct}' (expected image/svg+xml)",
                            "Should be served as image/svg+xml.", "",
                            "Configure server to serve .svg as image/svg+xml.",
                        ))

                    # Read up to 1MB for SVG validation
                    svg_bytes = bytearray()
                    truncated = False
                    for chunk in resp.iter_content(chunk_size=8192):
                        svg_bytes.extend(chunk)
                        if len(svg_bytes) > 1_048_576:
                            truncated = True
                            result["issues"].append(_make_issue(
                                "warning", "BIMI logo exceeds 1MB",
                                "The SVG file is larger than 1MB, so this audit stopped "
                                "reading it and did not check its contents.",
                                "Mailbox providers will not fetch a logo this large, so it will not display.",
                                "Reduce the SVG below 32 KB. Removing embedded raster images and unused paths usually does it.",
                            ))
                            break
                    resp.close()
                    result["logo_bytes"] = None if truncated else len(svg_bytes)
                    # draft-svg-tiny-ps-abrotman: the file "SHOULD NOT exceed
                    # 32 kilobytes", and mailbox providers apply that limit.
                    if not truncated and len(svg_bytes) > BIMI_LOGO_MAX_BYTES:
                        result["issues"].append(_make_issue(
                            "warning", "BIMI logo is larger than 32 KB",
                            f"The SVG file is {len(svg_bytes) // 1024} KB. The SVG Tiny PS "
                            "profile says a BIMI logo should not exceed 32 KB, and mailbox "
                            "providers apply that limit.",
                            "Mailbox providers may refuse the logo, so it may not display.",
                            "Reduce the SVG below 32 KB. Removing embedded raster images, "
                            "comments, metadata and unused paths usually does it.",
                        ))

                    # Parse and validate SVG. Not when the read was cut
                    # short: the parser would judge bytes this audit stopped
                    # at, and a well-formed file read as invalid XML.
                    if svg_bytes and not truncated:
                        try:
                            svg_text = svg_bytes.decode("utf-8", errors="replace")
                            root = ET.fromstring(svg_text)
                            svg_ns = "http://www.w3.org/2000/svg"
                            tag_local = root.tag.split("}")[-1] if "}" in root.tag else root.tag

                            if tag_local.lower() != "svg":
                                result["issues"].append(_make_issue(
                                    "error", "BIMI logo is not a valid SVG (root element is not <svg>)",
                                    "The file does not appear to be an SVG image.",
                                    "BIMI logos must be SVG format.",
                                    "Replace with a valid SVG file.",
                                ))
                                result["svg_validated"] = False
                            else:
                                result["svg_validated"] = True

                                # Check baseProfile
                                base_profile = root.get("baseProfile", "").lower()
                                result["svg_profile"] = base_profile or None
                                if base_profile == "tiny-ps":
                                    result["issues"].append(_make_issue(
                                        "good", f"SVG baseProfile is '{root.get('baseProfile')}'",
                                        "The SVG declares the correct profile for BIMI.",
                                        "", "",
                                    ))
                                else:
                                    result["issues"].append(_make_issue(
                                        "warning",
                                        f"SVG baseProfile is '{root.get('baseProfile') or 'missing'}' (expected 'tiny-ps')",
                                        "Gmail requires SVG Tiny PS profile. Without the correct baseProfile, "
                                        "the logo may not display in email clients.",
                                        "Logo may be rejected by Gmail and other strict BIMI implementations.",
                                        "Set baseProfile=\"tiny-ps\" on the root &lt;svg&gt; element.",
                                    ))

                                # Check viewBox
                                if not root.get("viewBox"):
                                    result["issues"].append(_make_issue(
                                        "warning", "SVG missing viewBox attribute",
                                        "The viewBox attribute is needed for proper scaling.",
                                        "Logo may not render correctly at different sizes.",
                                        "Add a viewBox attribute to the root &lt;svg&gt; element.",
                                    ))

                                # Gmail/Google Workspace compatibility: fixed pixel dimensions
                                raw_w = root.get("width")
                                raw_h = root.get("height")
                                relative_units = ("%", "em", "rem", "vw", "vh")

                                def _is_relative(val):
                                    if not val:
                                        return True
                                    v = val.strip().lower()
                                    return any(u in v for u in relative_units)

                                if _is_relative(raw_w) or _is_relative(raw_h):
                                    result["issues"].append(_make_issue(
                                        "warning",
                                        "SVG uses relative or missing dimensions (Gmail compatibility)",
                                        (f"The root svg element has width='{raw_w}' height='{raw_h}'. "
                                         if raw_w and raw_h else
                                         "The root svg element has no fixed width and height. ")
                                        + "Gmail expects fixed pixel values (for example width='96' height='96'), "
                                        "so the logo may not display even though the SVG is valid.",
                                        "Logo may silently fail to display in Gmail.",
                                        "Set fixed pixel dimensions on the root &lt;svg&gt; element, for example width=\"96\" height=\"96\".",
                                    ))

                                # Gmail/Google Workspace compatibility: minimum 96x96 pixels
                                def _parse_px(val):
                                    if not val:
                                        return None
                                    v = val.strip().lower().replace("px", "")
                                    if any(u in v for u in relative_units):
                                        return None
                                    try:
                                        return float(v)
                                    except ValueError:
                                        return None

                                explicit_w = _parse_px(raw_w)
                                explicit_h = _parse_px(raw_h)

                                viewbox_w = None
                                viewbox_h = None
                                vb = root.get("viewBox")
                                if vb:
                                    try:
                                        parts = vb.replace(",", " ").split()
                                        if len(parts) == 4:
                                            viewbox_w = float(parts[2])
                                            viewbox_h = float(parts[3])
                                    except ValueError:
                                        pass

                                check_w = explicit_w if explicit_w is not None else viewbox_w
                                check_h = explicit_h if explicit_h is not None else viewbox_h
                                from_viewbox_only = (
                                    explicit_w is None and explicit_h is None
                                    and viewbox_w is not None and viewbox_h is not None
                                )

                                if check_w is not None and check_h is not None:
                                    if check_w < 96 or check_h < 96:
                                        size_desc = f"{check_w:g}x{check_h:g}"
                                        source_note = " (from viewBox)" if from_viewbox_only else ""
                                        result["issues"].append(_make_issue(
                                            "warning",
                                            "SVG dimensions below Google's 96x96 minimum (Gmail compatibility)",
                                            f"SVG dimensions {size_desc}{source_note} are below Google's minimum "
                                            "96x96 pixel requirement. Logo may not display in Gmail even though "
                                            "the SVG is technically valid.",
                                            "Logo may silently fail to display in Gmail.",
                                            "Resize the SVG so both width and height are at least 96 pixels.",
                                        ))

                                # Check for <script> elements (security risk)
                                script_tags = root.iter(f"{{{svg_ns}}}script")
                                script_tags_no_ns = root.iter("script")
                                has_script = False
                                for _ in script_tags:
                                    has_script = True
                                    break
                                if not has_script:
                                    for _ in script_tags_no_ns:
                                        has_script = True
                                        break
                                if has_script:
                                    result["issues"].append(_make_issue(
                                        "error", "SVG contains <script> elements",
                                        "BIMI SVGs must not contain scripts. Email clients will reject this.",
                                        "Logo will be rejected by all BIMI implementations.",
                                        "Remove all <script> elements from the SVG.",
                                    ))
                                    result["svg_validated"] = False

                                # Check for external references
                                has_external_ref = False
                                for elem in root.iter():
                                    for attr in ("href", "{http://www.w3.org/1999/xlink}href"):
                                        val = elem.get(attr, "")
                                        if val and (val.startswith("http://") or val.startswith("https://")):
                                            has_external_ref = True
                                            break
                                    if has_external_ref:
                                        break
                                if has_external_ref:
                                    result["issues"].append(_make_issue(
                                        "warning", "SVG contains external href references",
                                        "External references in BIMI SVGs may cause the logo to be rejected.",
                                        "Email clients may block external resource loading.",
                                        "Embed all resources directly in the SVG (inline images, fonts, etc.).",
                                    ))

                        except ET.ParseError:
                            result["issues"].append(_make_issue(
                                "warning", "BIMI logo is not valid XML",
                                "The SVG file could not be parsed as XML.",
                                "Logo will not display in email clients.",
                                "Fix XML syntax errors in the SVG file.",
                            ))
                            result["svg_validated"] = False
                        except DefusedXmlException as exc:
                            # defusedxml refuses entity declarations and
                            # external references with a ValueError, not a
                            # ParseError, so an Illustrator export used to
                            # escape this handler and leave BIMI "Not checked".
                            if isinstance(exc, EntitiesForbidden):
                                _title = "Logo declares XML entities, which SVG Tiny PS forbids"
                            else:
                                _title = "Logo references external XML resources, which SVG Tiny PS forbids"
                            result["issues"].append(_make_issue(
                                "warning", _title,
                                "The SVG carries a DOCTYPE with entity declarations or external "
                                "references. BIMI logos must be SVG Tiny PS, which permits neither.",
                                "Logo will not display in email clients.",
                                "Re-export the SVG without a DOCTYPE, as SVG Tiny PS.",
                            ))
                            result["svg_validated"] = False
        except (requests.exceptions.RequestException, OSError):
            result["issues"].append(_make_issue(
                "info", "Could not verify BIMI logo URL",
                "Logo URL could not be reached.", "",
                "Verify the logo URL is publicly accessible.",
            ))

    severities = [i["severity"] for i in result["issues"]]
    if "error" in severities:
        result["status"] = "error"
    elif "warning" in severities:
        result["status"] = "warning"
    elif any(s == "info" for s in severities) and result["records_found"] > 0:
        result["status"] = "ok"

    for issue in result["issues"]:
        fix = issue.get("fix")
        if fix and fix not in result["recommendations"]:
            result["recommendations"].append(fix)

    result["ttl"] = _lookup_ttl(f"default._bimi.{domain}")
    return result
