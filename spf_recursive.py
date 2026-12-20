"""
Recursive SPF Lookup Counter
=============================
Follows every include:, redirect=, a, mx, exists, and ptr mechanism
through the full SPF chain to return the TRUE DNS lookup count.

RFC 7208 Section 4.6.4: SPF implementations MUST limit the number
of mechanisms and modifiers that cause DNS lookups to at most 10.

Usage:
    from spf_recursive import count_spf_lookups
    result = count_spf_lookups("example.com")
    print(result["total_lookups"])  # e.g. 13
    print(result["over_limit"])     # True
    print(result["chain"])          # full lookup tree
"""

import spf_syntax
import dns.resolver
import dns.exception
import ipaddress
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from dns_tools import is_spf_record


def repair_spf_missing_spaces(record: str) -> Tuple[str, bool]:
    """Detect and fix missing spaces between SPF mechanisms.

    Some domains (e.g. GitHub) store each SPF mechanism as a separate
    TXT string without embedded boundary spaces.  After RFC-correct
    concatenation (no separator), mechanisms are jammed together like
    ``v=spf1ip4:1.2.3.0/22include:example.com~all``.

    This function inserts spaces before known mechanism/modifier
    prefixes when they appear immediately after other text, then
    returns (repaired_record, was_malformed).

    It intentionally does NOT touch arbitrary tokens like bare ``a``,
    ``mx``, or ``ptr`` because those are too short and would cause
    false splits inside domain names.
    """
    # Longer prefixes first to avoid partial matches.
    SPLIT_BEFORE = [
        r'redirect=',
        r'include:',
        r'exists:',
        r'ip4:',
        r'ip6:',
        r'exp=',
        # Qualified all (e.g. ~all, ?all, +all) jammed onto prior text.
        # None of those three qualifiers can appear inside a domain name or
        # an IP address, so finding one mid token is unambiguous.
        r'[~?+]all(?=\s|$)',
        # '-all' is the ambiguous case: '-' is a legal hostname character, so
        # "include:mail-all" is an ordinary target and not a jammed record.
        # Only split when the character before the qualifier could not be the
        # end of a label, which is what makes it a real token boundary.
        r'(?<![A-Za-z0-9])-all(?=\s|$)',
    ]

    # Split only when the preceding character could end a mechanism token.
    # A qualifier (+, -, ~, ?) cannot, so "+include:example.com" is one token
    # with an explicit qualifier and not a jammed record. A hostname label
    # cannot end in a hyphen and an IP or CIDR cannot end in any of the four,
    # so no genuine boundary is lost by excluding them.
    pattern = r'(?<=[^\s+~?-])(' + '|'.join(SPLIT_BEFORE) + ')'
    repaired = re.sub(pattern, r' \1', record, flags=re.IGNORECASE)

    # Handle v=spf1 not followed by a space (e.g. "v=spf1ip4:...")
    repaired = re.sub(r'(v=spf1)(?=\S)', r'\1 ', repaired, flags=re.IGNORECASE)

    is_malformed = repaired != record
    return repaired, is_malformed


from dns_tools import get_resolver as _get_resolver


# Outcome of a single SPF TXT lookup.
SPF_FOUND = "found"
# The name resolves but publishes no SPF record. RFC 7208 section 5.2: a
# recursive check_host() that returns "none" makes the include a permerror.
SPF_NO_RECORD = "no_record"
# The name does not exist. RFC 7208 section 4.6.4 counts this as a void lookup.
SPF_NXDOMAIN = "nxdomain"
# SERVFAIL, timeout, no reachable nameserver. We do not know what is
# published, so we must neither advise on it nor call the record clean.
SPF_INDETERMINATE = "indeterminate"


# RFC 7208 section 4.6.4 caps the terms that cause a DNS query at 10.
SPF_LOOKUP_LIMIT = 10

# The shortest prefix an ip4: or ip6: term may have before the SPF card calls
# it overly broad. The card and the misconfiguration list used to disagree
# (<= 48 and < 48 for IPv6), and both called posteo.de's /47 and /48 very
# broad. A /48 is the standard assignment to one site and a /47 is two; a
# /32 is a whole provider allocation, the IPv6 counterpart of an IPv4 /16
# (65,536 addresses). Big senders publish nothing shorter than /36.
BROAD_IP4_PREFIX = 16
BROAD_IP6_PREFIX = 32


def is_broad_range(family: str, prefix: int) -> bool:
    """True when an ip4: or ip6: range of this prefix is overly broad. /0 is
    left to the +all checks."""
    limit = BROAD_IP4_PREFIX if family == "ip4" else BROAD_IP6_PREFIX
    return 0 < prefix <= limit

# DNS queries one count_spf_lookups walk may send. Receivers stop at 10
# lookups; this walk keeps going so it can report the true total, and
# without a cap a record tree the audited domain controls decides how much
# DNS one audit sends. Three levels of 30 includes each cost 27,931 queries,
# and the thread kept running long after the audit's timeout gave up on it.
# Every query past the root's own costs a counted lookup, so a walk that
# spends the budget has already counted 99 or more: the over-limit verdict
# stands, and the total is reported as a floor.
SPF_WALK_QUERY_BUDGET = 100


def spf_lookup_band(lookups, indeterminate: Optional[bool] = False) -> str:
    """The one rule for judging an SPF lookup count. Every surface that
    speaks about the count (card, plan, deliverability summary, optimization
    list, PDF, lookup budget bar) reads this band rather than its own number,
    so the page cannot say "well within" and "high priority" about one record.

    "ok"      0 to 8: headroom left, nothing to report.
    "near"    9 or 10: still passes, but one more include, a, or mx
              mechanism takes it past the limit.
    "over"    above 10: receivers return PermError.
    "unknown" a lookup in the chain never answered and the count seen is 8
              or fewer. The count is only a floor, so it is not banded ok.
    """
    try:
        n = int(lookups or 0)
    except (TypeError, ValueError):
        n = 0
    if n > SPF_LOOKUP_LIMIT:
        return "over"
    if n >= SPF_LOOKUP_LIMIT - 1:
        return "near"
    if indeterminate:
        return "unknown"
    return "ok"


def lookup_count_text(lookups, truncated: Optional[bool] = False) -> str:
    """The lookup count as words: "at least N" when the walk spent its
    query budget (SPF_WALK_QUERY_BUDGET), so N is a floor."""
    return f"at least {lookups}" if truncated else str(lookups)


def lookup_ratio_text(lookups, truncated: Optional[bool] = False) -> str:
    """The lookup count against the limit, "N/10", or "N+/10" for a floor."""
    return f"{lookups}{'+' if truncated else ''}/{SPF_LOOKUP_LIMIT}"


# More than one v=spf1 record is published at the name. RFC 7208 section 4.5
# makes that a PermError for the whole evaluation, not just for that name.
SPF_MULTIPLE = "multiple"
# The name is already on the include or redirect path that led here. A real
# evaluator follows the loop until it passes the 10 lookup limit (RFC 7208
# section 4.6.4) and returns PermError, so this is a broken record.
SPF_LOOP = "loop"


def _lookup_spf(domain: str) -> Dict[str, Any]:
    """Fetch a domain's SPF TXT record and classify the DNS outcome.

    Returns {"record": Optional[str], "status": SPF_*, "error": Optional[str]}.

    A transient failure is not the same answer as "no record": collapsing the
    two makes the tool advise removing a live include on the strength of one
    SERVFAIL, and silently drops that subtree's lookups from the count.
    """
    try:
        resolver = _get_resolver()
        answers = resolver.resolve(domain, "TXT")
    except dns.resolver.NXDOMAIN:
        return {"record": None, "status": SPF_NXDOMAIN,
                "error": f"{domain} does not exist (NXDOMAIN)"}
    except dns.resolver.NoAnswer:
        return {"record": None, "status": SPF_NO_RECORD, "error": None}
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as e:
        return {"record": None, "status": SPF_INDETERMINATE,
                "error": (f"DNS lookup for {domain} did not complete "
                          f"({type(e).__name__})")}
    except Exception as e:
        return {"record": None, "status": SPF_INDETERMINATE,
                "error": (f"DNS lookup for {domain} did not complete "
                          f"({type(e).__name__})")}

    # Every v=spf1 record at the name, not just the first. RFC 7208 section
    # 4.5: if more than one is published, check_host() returns permerror, so
    # stopping at the first one hides a record that fails at every receiver.
    records = []
    jammed = None
    for rdata in answers:
        txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
        if is_spf_record(txt):
            repaired, was_jammed = repair_spf_missing_spaces(txt.strip())
            records.append(repaired)
            if was_jammed:
                jammed = txt.strip()

    if len(records) > 1:
        return {"record": None, "status": SPF_MULTIPLE,
                "error": (f"{domain} publishes {len(records)} SPF records "
                          f"(RFC 7208 section 4.5 requires exactly one)")}
    if records:
        # The walk reads the repaired text; jammed keeps what is published,
        # which a receiver rejects as a syntax error.
        return {"record": records[0], "status": SPF_FOUND, "error": None,
                "jammed": jammed}

    return {"record": None, "status": SPF_NO_RECORD, "error": None}


# RFC 7208 section 4.6.4: an mx mechanism may not look up the addresses of
# more than 10 MX hosts. A target with more MX records than that makes the
# mechanism a PermError.
SPF_MX_HOST_LIMIT = 10
MX_OVER_LIMIT = "too_many_mx"


def _query_answer_status(domain: str, rdtype: str) -> str:
    """Resolve one name and report "ok", "void" or "error", or
    MX_OVER_LIMIT for an MX query with more than SPF_MX_HOST_LIMIT answers.

    RFC 7208 section 4.6.4 defines a void lookup as a query that returns
    NXDOMAIN or zero answer records.
    """
    try:
        resolver = _get_resolver()
        answers = resolver.resolve(domain, rdtype)
        if rdtype == "MX" and len(answers) > SPF_MX_HOST_LIMIT:
            return MX_OVER_LIMIT
        return "ok" if len(answers) > 0 else "void"
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "void"
    except Exception:
        return "error"


def _mechanism_target(mech: Dict[str, str], current_domain: str) -> str:
    """The name a lookup mechanism queries, with any dual-cidr suffix removed."""
    value = (mech.get("value") or "").strip()
    if value:
        value = value.split("/", 1)[0]
    return value or current_domain


# The walk's query budget ran out before a host could be resolved.
QUERY_BUDGET_SPENT = "budget_spent"


def _address_status(host: str, spend: Optional[Callable[[], bool]] = None,
                    a_paid: bool = False) -> str:
    """Resolve a host's A, then AAAA. An AAAA-only host is not a void lookup.

    spend is charged before each query, so the AAAA fallback costs one too.
    a_paid means the caller already charged the A query. Returns
    QUERY_BUDGET_SPENT when a query cannot be paid for.
    """
    if spend is not None and not a_paid and not spend():
        return QUERY_BUDGET_SPENT
    status = _query_answer_status(host, "A")
    if status == "void":
        if spend is not None and not spend():
            return QUERY_BUDGET_SPENT
        status6 = _query_answer_status(host, "AAAA")
        return "ok" if status6 == "ok" else status6
    return status


def _mx_answer(target: str):
    """One MX query for a target: its status as _query_answer_status reports
    it, and the exchange names without the null MX "."."""
    try:
        answers = _get_resolver().resolve(target, "MX")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "void", []
    except Exception:
        return "error", []
    if len(answers) > SPF_MX_HOST_LIMIT:
        return MX_OVER_LIMIT, []
    if len(answers) == 0:
        return "void", []
    hosts = []
    for rdata in answers:
        host = str(rdata.exchange).rstrip(".").lower()
        if host and host not in hosts:
            hosts.append(host)
    return "ok", hosts


def _mechanism_lookup_status(mtype: str, target: str,
                             spend: Optional[Callable[[], bool]] = None,
                             void_hosts: Optional[List[str]] = None,
                             failed_names: Optional[List[str]] = None) -> str:
    """Resolve an a:/mx:/exists: target. Returns "ok", "void", "error",
    MX_OVER_LIMIT, or QUERY_BUDGET_SPENT when the budget ran out first.

    The caller has already paid for the target's first query. For mx, each
    MX host's addresses are resolved too, the queries a receiver makes (RFC
    7208 section 5.4). A host with no address is a void lookup of its own
    (section 4.6.4), appended to void_hosts. spend is the walk's query
    budget, charged per query; once it runs out the remaining hosts are not
    resolved and the result is QUERY_BUDGET_SPENT.

    A query that did not complete (SERVFAIL, timeout) is "error", for the
    target or for any MX host's address: RFC 7208 sections 5.3 and 5.4 make
    that a temperror, never a pass. The names that failed go to failed_names.
    """
    def _failed(name: str) -> None:
        if failed_names is not None and name not in failed_names:
            failed_names.append(name)

    if not target or "%" in target:
        # A macro-expanded target depends on the connecting client, so it
        # cannot be evaluated from the record alone.
        return "ok"
    if mtype == "mx":
        status, hosts = _mx_answer(target)
        if status == "error":
            _failed(target)
        if status == "ok" and void_hosts is not None:
            errored = False
            for host in hosts:
                host_status = _address_status(host, spend)
                if host_status == QUERY_BUDGET_SPENT:
                    return QUERY_BUDGET_SPENT
                if host_status == "void":
                    void_hosts.append(host)
                elif host_status == "error":
                    # Was dropped: the card passed with an exact count (#345).
                    errored = True
                    _failed(host)
            if errored:
                return "error"
        return status
    if mtype == "exists":
        # RFC 7208 section 5.7: exists: always issues an A query.
        status = _query_answer_status(target, "A")
    else:
        status = _address_status(target, spend, a_paid=True)
    if status == "error":
        _failed(target)
    return status


# Mechanisms that consume a DNS lookup per RFC 7208
LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists", "redirect"}


def effective_all(tree: Dict[str, Any]):
    """The all mechanism that ends evaluation, following redirect= (RFC 7208
    section 6.1: the target's result is the result). Returns (all, domain):
    all is "-all", "~all", "?all" or "+all", "" when evaluation runs off the
    end of a record with neither all nor redirect, and None when the redirect
    target could not be read (reported elsewhere)."""
    node = tree
    for _ in range(12):
        mechanisms = node.get("mechanisms") or []
        for mech in mechanisms:
            if mechanism_is_all(mech):
                raw = (mech.get("raw") or "all").lower()
                return (raw if raw[0] in "+-~?" else "+" + raw), node.get("domain")
        target = next((m.get("value") for m in mechanisms if m.get("type") == "redirect"), None)
        if target is None:
            return ("" if node.get("record") else None), node.get("domain")
        child = next((c for c in node.get("children", [])
                      if (c.get("domain") or "").lower().rstrip(".") == target.lower().rstrip(".")),
                     None)
        if child is None or not child.get("record"):
            return None, target
        node = child
    return None, node.get("domain")


def record_has_all(mechanisms: List[Dict[str, str]]) -> bool:
    """True when an 'all' mechanism appears anywhere in the record."""
    return any(
        m.get("type") == "no_lookup" and (m.get("value") or "").lower() == "all"
        for m in mechanisms
    )


def mechanism_is_all(mech: Dict[str, str]) -> bool:
    """True for the 'all' mechanism, whatever qualifier it carries."""
    return (mech.get("type") == "no_lookup"
            and (mech.get("value") or "").lower() == "all")


def mechanism_is_macro(mech: Dict[str, str]) -> bool:
    """True when the target is macro expanded at evaluation time.

    A macro expanded target depends on the connecting client, so it cannot be
    resolved from the record alone.
    """
    return "%" in (mech.get("value") or "")


def mechanism_recurses(mech: Dict[str, str], has_all: bool) -> bool:
    """True when this mechanism causes the counter to fetch a target's SPF.

    The trace and the tree visualization pair child nodes to mechanisms, so
    they have to agree with the counter on which mechanisms produced one.
    """
    mtype = mech.get("type")
    if mtype == "redirect" and has_all:
        # RFC 7208 section 6.1: redirect is ignored when 'all' is present.
        return False
    if mtype not in ("include", "redirect"):
        return False
    return not mechanism_is_macro(mech)


# Prefix lengths at or below which a range is reported as very wide: an IPv4
# /8 is 16.7 million addresses, an IPv6 /16 is 1/65536 of the space.
WIDE_IP4_PREFIX = 8
WIDE_IP6_PREFIX = 16

_CIDR_HOST_TERM_RE = re.compile(
    r"^(?P<mech>a|mx)(?::[^/]*)?(?:/(?P<v4>\d{1,3}))?(?://(?P<v6>\d{1,3}))?$")


def term_breadth(term: str) -> Optional[str]:
    """How much of the address space one SPF term authorizes.

    "all" when the term passes every IPv4 or every IPv6 sender: +all or a
    bare all, ip4:x/0, ip6:x/0, a/0, mx/0, a//0, mx//0. "wide" when it
    passes an IPv4 /8 or wider or an IPv6 /16 or wider. None otherwise,
    including for any term whose qualifier is not "+" (RFC 7208 section
    4.6.2: only a pass qualifier authorizes). Modifiers and include are None:
    an include authorizes what its target does, which the walk reads there.
    """
    raw = (term or "").strip()
    qualifier = "+"
    if raw[:1] in "+-~?" and raw:
        qualifier, raw = raw[0], raw[1:]
    if qualifier != "+":
        return None
    low = raw.lower()
    if low == "all":
        return "all"
    v4: Optional[int] = None
    v6: Optional[int] = None
    if low.startswith("ip4:") and "/" in low:
        try:
            v4 = int(low.rsplit("/", 1)[1])
        except ValueError:
            return None
    elif low.startswith("ip6:") and "/" in low:
        try:
            v6 = int(low.rsplit("/", 1)[1])
        except ValueError:
            return None
    else:
        m = _CIDR_HOST_TERM_RE.match(low)
        if not m:
            return None
        v4 = int(m.group("v4")) if m.group("v4") is not None else None
        v6 = int(m.group("v6")) if m.group("v6") is not None else None
    if v4 == 0 or v6 == 0:
        return "all"
    if (v4 is not None and v4 <= WIDE_IP4_PREFIX) or (v6 is not None and v6 <= WIDE_IP6_PREFIX):
        return "wide"
    return None


def terms_after_all(record: str) -> List[str]:
    """Mechanisms that follow the first "all" term, which RFC 7208 section
    5.1 says are never evaluated. Modifiers (name=value) are not mechanisms
    and are left out; redirect= beside all has its own finding."""
    out: List[str] = []
    seen_all = False
    for part in (record or "").split()[1:]:
        body = part.lstrip("+-~?")
        eq, colon = body.find("="), body.find(":")
        if eq != -1 and (colon == -1 or eq < colon):
            continue
        if seen_all:
            out.append(part)
        elif body.lower() == "all":
            seen_all = True
    return out


def open_authorizations(tree: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every term in the walked chain that authorizes very many senders.

    Walks the tree _count_recursive built, in evaluation order, through
    records reached by a pass-qualified include or by redirect (a record
    under -include:, ~include: or ?include: is not authorizing, RFC 7208
    section 5.2), and stops in each record at its first "all" (section 5.1).
    Each entry is {"domain", "term", "breadth", "path", "lookups"}: path is
    the chain of domains from the audited one down to the record holding the
    term, so the card can name the include that opens the domain. lookups is
    how many DNS lookup terms (section 4.6.4) a receiver evaluates to reach
    the term for a sender no earlier term matched, the term itself included.
    Past 10, a receiver that enforces the limit returns permerror first.
    narrowed is True when a -, ~ or ? term is evaluated before it on the way
    down, so a sender that term matches does not get a pass from this one.
    """
    found: List[Dict[str, Any]] = []

    def _walk(node: Dict[str, Any], path: List[str], base: int,
              narrowed: bool = False) -> None:
        if not node or not node.get("record") or not node.get("authorizing", True):
            return
        here = path + [node.get("domain", "")]
        children = node.get("children", [])
        by_pos = {c.get("mech_pos"): c for c in children}
        spent = base
        entry: Dict[Any, int] = {}
        narrow_at: Dict[Any, bool] = {}
        for pos, mech in enumerate(node.get("mechanisms", [])):
            raw = mech.get("raw") or ""
            mtype = mech.get("type")
            # Modifiers run after every mechanism (section 6.1).
            cost = 1 if mtype in ("a", "mx", "ptr", "exists", "include") else 0
            breadth = term_breadth(raw)
            net = _pass_ip_network(raw)
            if net is not None:
                ranges.append({"net": net, "domain": node.get("domain", ""),
                               "term": raw, "path": here,
                               "lookups": spent + cost, "narrowed": narrowed})
            if breadth and not mech.get("void"):
                found.append({"domain": node.get("domain", ""), "term": raw,
                              "breadth": breadth, "path": here,
                              "lookups": spent + cost, "narrowed": narrowed})
            spent += cost
            child = by_pos.get(pos)
            if child is not None and mtype == "include":
                entry[pos] = spent
                narrow_at[pos] = narrowed
                spent += child.get("total", 0) or 0
            if mtype != "redirect" and raw[:1] in ("-", "~", "?"):
                narrowed = True
            if mechanism_is_all(mech):
                break
        for child in children:
            pos = child.get("mech_pos")
            _walk(child, here, entry.get(pos, spent + 1), narrow_at.get(pos, narrowed))

    ranges: List[Dict[str, Any]] = []
    _walk(tree, [], 0)
    found.extend(_union_openings(ranges))
    return found


def _pass_ip_network(term: str):
    """The network a pass-qualified ip4: or ip6: term authorizes, else None."""
    raw = (term or "").strip()
    if raw[:1] in "-~?":
        return None
    low = raw.lstrip("+").lower()
    if not low.startswith(("ip4:", "ip6:")):
        return None
    try:
        net = ipaddress.ip_network(low[4:], strict=False)
    except ValueError:
        return None
    if (net.version == 4) != low.startswith("ip4:"):
        return None
    return net


def _union_openings(ranges: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ranges that together cover every IPv4 or every IPv6 address.

    term_breadth judges one term at a time, so ip4:0.0.0.0/1 ip4:128.0.0.0/1
    read as two wide ranges. Together they pass every sender, the same
    outcome as ip4:0.0.0.0/0. One entry per address family whose union of
    pass-qualified ranges, merged with ipaddress.collapse_addresses, is the
    whole space, unless a single term already opens that family.
    """
    out: List[Dict[str, Any]] = []
    for version, whole in ((4, ipaddress.ip_network("0.0.0.0/0")),
                           (6, ipaddress.ip_network("::/0"))):
        fam = [r for r in ranges if r["net"].version == version]
        if not fam or any(r["net"].prefixlen == 0 for r in fam):
            continue
        if list(ipaddress.collapse_addresses(r["net"] for r in fam)) != [whole]:
            continue
        paths = {tuple(r["path"]) for r in fam}
        path = list(paths.pop()) if len(paths) == 1 else fam[0]["path"][:1]
        domains = {r["domain"] for r in fam}
        out.append({
            "domain": domains.pop() if len(domains) == 1 else path[0],
            "term": " ".join(r["term"] for r in fam),
            "breadth": "all", "path": path,
            "lookups": max(r["lookups"] for r in fam),
            "narrowed": any(r["narrowed"] for r in fam),
            "union": True,
        })
    return out


def _parse_spf_mechanisms(spf_record: str) -> List[Dict[str, Any]]:
    """Parse an SPF record into its mechanisms with types and values."""
    mechanisms: List[Dict[str, Any]] = []
    parts = spf_record.split()

    for part in parts:
        if part.lower().startswith("v=spf1"):
            continue

        clean = part.lstrip("+-~?")

        if clean.lower().startswith("redirect="):
            value = clean.split("=", 1)[1]
            mechanisms.append({"type": "redirect", "value": value, "raw": part})
            continue

        if clean.lower().startswith("include:"):
            value = clean.split(":", 1)[1]
            mechanisms.append({"type": "include", "value": value, "raw": part})
            continue

        if clean.lower() == "a" or clean.lower().startswith("a:") or clean.lower().startswith("a/"):
            value = clean.split(":", 1)[1] if ":" in clean else ""
            mechanisms.append({"type": "a", "value": value, "raw": part})
            continue

        if clean.lower() == "mx" or clean.lower().startswith("mx:") or clean.lower().startswith("mx/"):
            value = clean.split(":", 1)[1] if ":" in clean else ""
            mechanisms.append({"type": "mx", "value": value, "raw": part})
            continue

        if clean.lower() == "ptr" or clean.lower().startswith("ptr:"):
            value = clean.split(":", 1)[1] if ":" in clean else ""
            mechanisms.append({"type": "ptr", "value": value, "raw": part})
            continue

        if clean.lower().startswith("exists:"):
            value = clean.split(":", 1)[1]
            mechanisms.append({"type": "exists", "value": value, "raw": part})
            continue

        if clean.lower().startswith(("ip4:", "ip6:", "all")):
            mechanisms.append({"type": "no_lookup", "value": clean, "raw": part})
            continue

        mechanisms.append({"type": "unknown", "value": clean, "raw": part})

    return mechanisms


def _count_recursive(domain: str, visited: Set[str], depth: int = 0,
                     max_depth: int = 10,
                     budget: Optional[List[int]] = None,
                     authorizing: bool = True) -> Dict[str, Any]:
    """
    Recursively count DNS lookups in an SPF record chain.

    budget is a one-element list of queries left, shared by the whole walk.
    Once it runs out, lookup terms are still counted but not resolved.

    authorizing is False for a record reached through a "-include:",
    "~include:" or "?include:" term, at any depth below it. RFC 7208 section
    5.2: a match on an include takes the term's qualifier, so a negative one
    rejects the senders the included record lists instead of authorizing
    them. The record is still walked, because evaluating it costs lookups.
    """
    if budget is None:
        budget = [SPF_WALK_QUERY_BUDGET]

    def _spend() -> bool:
        if budget[0] <= 0:
            return False
        budget[0] -= 1
        return True

    node: Dict[str, Any] = {
        "domain": domain,
        "record": None,
        "lookups_here": 0,
        "mechanisms": [],
        "children": [],
        "total": 0,
        "error": None,
        "depth": depth,
        "lookup_status": None,
        "void_lookups": 0,
        "indeterminate": False,
        "macro_targets": [],
        "truncated": False,
        "mx_over_limit": [],
        "authorizing": authorizing,
        # a:, mx: and exists: terms whose query did not complete.
        "failed_lookups": [],
        # (term, problem) for each term a receiver cannot parse.
        "syntax_errors": [],
    }

    domain_lower = domain.lower().rstrip(".")
    if domain_lower in visited:
        node["error"] = f"Circular reference: {domain} already visited"
        node["lookup_status"] = SPF_LOOP
        return node
    visited.add(domain_lower)

    if depth > max_depth:
        node["error"] = f"Max recursion depth ({max_depth}) exceeded"
        return node

    _spend()
    lookup = _lookup_spf(domain)
    spf_record = lookup.get("record")
    node["lookup_status"] = lookup.get("status") or (
        SPF_FOUND if spf_record else SPF_NO_RECORD
    )
    if not spf_record:
        if node["lookup_status"] == SPF_INDETERMINATE:
            node["indeterminate"] = True
            node["error"] = lookup.get("error") or (
                f"DNS lookup for {domain} did not complete"
            )
        elif node["lookup_status"] == SPF_NXDOMAIN:
            node["error"] = f"{domain} does not exist (NXDOMAIN)"
        elif node["lookup_status"] == SPF_MULTIPLE:
            node["error"] = lookup.get("error") or (
                f"{domain} publishes more than one SPF record"
            )
        else:
            node["error"] = f"No SPF record found for {domain}"
        return node

    node["record"] = spf_record
    if lookup.get("jammed"):
        node["jammed"] = lookup["jammed"]
    # The audited record's own terms are checked by the engine, in its own
    # words. A record reached through include or redirect was never checked
    # at all (#340), and RFC 7208 sections 5.2 and 6.1 make its permerror the
    # including record's result.
    if depth > 0:
        node["syntax_errors"] = spf_syntax.record_errors(spf_record)
        if lookup.get("jammed"):
            node["syntax_errors"].insert(
                0, (lookup["jammed"], "two terms are joined with no space between them"))
    mechanisms = _parse_spf_mechanisms(spf_record)
    node["mechanisms"] = mechanisms

    # RFC 7208 §6.1: a redirect modifier MUST be ignored if an 'all'
    # mechanism appears anywhere in the record, since 'all' always
    # matches and redirect is only reached when nothing else matched.
    has_all = record_has_all(mechanisms)

    local_lookups = 0
    local_voids = 0
    local_macros = []

    for mech_pos, mech in enumerate(mechanisms):
        mtype = mech["type"]

        # RFC 7208 §5.1: terms after 'all' are never evaluated.
        if mechanism_is_all(mech):
            break

        if mtype in ("a", "mx", "ptr", "exists"):
            local_lookups += 1
            # RFC 7208 section 4.6.4: a void lookup is a query that returns
            # NXDOMAIN or an empty answer, so the target has to actually be
            # resolved. Counting the mechanism without querying it reports a
            # record full of dead a:/mx:/exists: targets as clean while
            # enforcing receivers return a PermError.
            #
            # ptr: is deliberately excluded: its query is a PTR of the
            # connecting client's IP, which cannot be evaluated from the
            # record alone.
            if mtype != "ptr" and not _spend():
                node["truncated"] = True
            elif mtype != "ptr":
                void_hosts: List[str] = []
                failed_names: List[str] = []
                mech_status = _mechanism_lookup_status(
                    mtype, _mechanism_target(mech, domain), _spend, void_hosts,
                    failed_names
                )
                if void_hosts:
                    local_voids += len(void_hosts)
                    mech["void_hosts"] = void_hosts
                if mech_status == "void":
                    local_voids += 1
                    mech["void"] = True
                elif mech_status == "error":
                    node["indeterminate"] = True
                    node["failed_lookups"].append({
                        "term": mech.get("raw") or mtype,
                        "names": failed_names or [_mechanism_target(mech, domain)],
                    })
                elif mech_status == MX_OVER_LIMIT:
                    node["mx_over_limit"].append(mech.get("raw") or "mx")
                elif mech_status == QUERY_BUDGET_SPENT:
                    node["truncated"] = True

        elif mtype in ("include", "redirect"):
            # RFC 7208 §6.1: a redirect with 'all' present is never reached,
            # so it costs nothing and resolves nothing.
            if mtype == "redirect" and has_all:
                continue

            local_lookups += 1

            # A macro expanded target is built from the connecting client's
            # address and identity, so there is no name here to resolve. The
            # lookup still happens at evaluation time and is counted, but
            # recursing into the literal text queries a name nobody publishes
            # and books the NXDOMAIN as a void lookup, which turns a working
            # macro record into a false PermError.
            if mechanism_is_macro(mech):
                mech["macro"] = True
                local_macros.append(mech.get("raw") or mech["value"])
                continue

            if budget[0] <= 0:
                node["truncated"] = True
                continue

            # "include:" with nothing after it is a syntax error the engine
            # reports by its term. Walking it queried the empty name and
            # added "Remove the include for ." (#348).
            if not (mech.get("value") or "").strip().strip("."):
                continue

            child = _count_recursive(
                mech["value"], set(visited), depth + 1, max_depth, budget,
                authorizing=authorizing and (mech.get("raw") or "")[:1] not in ("-", "~", "?"))
            # How this record was reached, so a broken redirect is not
            # called an include.
            child["via"] = mtype
            # Which term of this record leads to the child, so a walk can
            # count the lookups spent before the child is evaluated.
            child["mech_pos"] = mech_pos
            node["children"].append(child)
            if child.get("lookup_status") == SPF_NXDOMAIN:
                local_voids += 1

    node["lookups_here"] = local_lookups
    node["void_lookups"] = local_voids
    node["macro_targets"] = local_macros
    child_total = sum(c["total"] for c in node["children"])
    node["total"] = local_lookups + child_total
    # A subtree the budget cut short leaves every node above it incomplete.
    if any(c.get("truncated") for c in node["children"]):
        node["truncated"] = True

    return node


def _flatten_chain(node: Dict, chain: Optional[List[Dict]] = None, indent: int = 0) -> List[Dict]:
    """Flatten the recursive tree into a readable chain."""
    if chain is None:
        chain = []

    entry = {
        "domain": node["domain"],
        "record": node["record"],
        "lookups": node["lookups_here"],
        "depth": indent,
        "error": node.get("error"),
        "lookup_status": node.get("lookup_status"),
        "void_lookups": node.get("void_lookups", 0),
        "indeterminate": bool(node.get("indeterminate")),
        "macro_targets": list(node.get("macro_targets") or []),
        "truncated": bool(node.get("truncated")),
        "mx_over_limit": list(node.get("mx_over_limit") or []),
        # False below a negatively qualified include (RFC 7208 section 5.2).
        "authorizing": bool(node.get("authorizing", True)),
        "via": node.get("via"),
        "failed_lookups": list(node.get("failed_lookups") or []),
        "syntax_errors": [list(e) for e in node.get("syntax_errors") or []],
    }

    lookup_details = []
    lookup_types = []
    for mech in node.get("mechanisms", []):
        if mech["type"] in LOOKUP_MECHANISMS:
            lookup_details.append(mech["raw"])
            lookup_types.append(mech["type"])
    entry["lookup_mechanisms"] = lookup_details
    entry["lookup_mechanism_types"] = lookup_types
    entry["mx_void_hosts"] = [
        {"term": mech.get("raw") or "mx", "hosts": list(mech["void_hosts"])}
        for mech in node.get("mechanisms", []) if mech.get("void_hosts")
    ]

    chain.append(entry)

    for child in node.get("children", []):
        _flatten_chain(child, chain, indent + 1)

    return chain


def count_spf_lookups(domain: str) -> Dict[str, Any]:
    """
    Main entry point. Returns complete recursive SPF lookup analysis.

    Returns:
        {
            "domain": "example.com",
            "total_lookups": 13,
            "limit": 10,
            "over_limit": True,
            "over_by": 3,
            "status": "fail" | "warn" | "pass",
            "record": "v=spf1 ...",
            "chain": [ ... ],
            "tree": { ... },
            "summary": "13 DNS lookups found (limit: 10). Over by 3.",
            "issues": [ ... ]
        }
    """
    visited: Set[str] = set()
    tree = _count_recursive(domain, visited)
    chain = _flatten_chain(tree)
    total = tree["total"]
    limit = SPF_LOOKUP_LIMIT
    # The walk spent its query budget, so total is a floor. An include walk
    # that runs out has counted 99 or more, but mx host address queries are
    # not lookup terms, so a few mx terms with many hosts can spend it while
    # the count stays at 10 or under. That count is incomplete, not a pass.
    truncated = any(e.get("truncated") for e in chain)
    incomplete = truncated and total <= limit

    # RFC 7208 section 4.6.4 void lookups: NXDOMAIN or empty-answer results
    # from a:, mx:, exists: targets and from include/redirect targets that do
    # not exist. Counted where they happen, in _count_recursive.
    void_lookups = sum(e.get("void_lookups", 0) for e in chain)
    indeterminate_domains = [e["domain"] for e in chain if e.get("indeterminate")]
    # chain[0] is the audited domain itself: it having no SPF record is
    # "no SPF", not an include permerror.
    permerror_domains = [
        e["domain"] for e in chain[1:] if e.get("lookup_status") == SPF_NO_RECORD
    ]
    nxdomain_domains = [
        e["domain"] for e in chain[1:] if e.get("lookup_status") == SPF_NXDOMAIN
    ]
    # RFC 7208 section 4.5 makes more than one SPF record at a name a
    # permerror for the whole evaluation, wherever in the chain it sits, so
    # the audited domain is included here rather than skipped.
    multiple_spf_domains = [
        e["domain"] for e in chain if e.get("lookup_status") == SPF_MULTIPLE
    ]
    # visited is per path, so a hit is a real loop, not two includes that
    # share a target.
    loop_domains = [
        e["domain"] for e in chain if e.get("lookup_status") == SPF_LOOP
    ]
    # (domain, term) for every mx mechanism whose target has more than 10 MX
    # hosts, a PermError wherever in the chain it sits.
    mx_over_limit = [(e["domain"], t) for e in chain
                     for t in e.get("mx_over_limit", [])]
    # (domain, term) for every include or redirect whose target is macro
    # expanded. Deduplicated, since the same term can appear more than once.
    macro_terms = []
    for entry in chain:
        for term in entry.get("macro_targets", []):
            pair = (entry["domain"], term)
            if pair not in macro_terms:
                macro_terms.append(pair)

    result = {
        "domain": domain,
        "total_lookups": total,
        "limit": limit,
        "over_limit": total > limit,
        "over_by": max(0, total - limit),
        "status": "pass",
        "record": tree.get("record"),
        # What is published. "record" is the repaired text the walk read
        # when two terms were run together.
        "published_record": tree.get("jammed") or tree.get("record"),
        "chain": chain,
        "tree": tree,
        "summary": "",
        "issues": [],
        "void_lookups": void_lookups,
        "indeterminate": bool(indeterminate_domains),
        "indeterminate_domains": indeterminate_domains,
        "band": spf_lookup_band(total, bool(indeterminate_domains) or incomplete),
        # An include of a name that does not exist evaluates to "none" (RFC
        # 7208 section 4.3), so it is the same 5.2 permerror as no record.
        "permerror_domains": permerror_domains + nxdomain_domains,
        "multiple_spf_domains": multiple_spf_domains,
        "loop_domains": loop_domains,
        "macro_terms": [{"domain": d, "term": t} for d, t in macro_terms],
        "truncated": truncated,
        "incomplete": incomplete,
        "mx_over_limit": [{"domain": d, "term": t} for d, t in mx_over_limit],
    }

    if total > limit:
        at_least = "at least " if truncated else ""
        result["status"] = "fail"
        result["summary"] = (
            f"{'At least ' if truncated else ''}{total} DNS lookups found "
            f"(limit: 10). "
            f"Over by {at_least}{total - limit}. "
            f"Receivers must return PermError."
        )
        result["issues"].append({
            "severity": "error",
            "kind": "lookup_limit",
            "issue": f"SPF exceeds 10-lookup limit ({at_least}{total} lookups)",
            "plain_english": (
                f"Your SPF record requires {at_least}{total} DNS lookups when fully resolved. "
                f"Past 10 lookups, receivers must return PermError (RFC 7208 section 4.6.4). PermError is not a pass, so SPF cannot satisfy DMARC for any message from this domain."
            ),
            "impact": "SPF cannot satisfy DMARC for any message from this domain.",
            "fix": (
                f"Reduce lookups by {at_least}{total - limit}. Audit your includes: "
                "remove services you no longer use and consolidate senders where possible."
            ),
        })
    elif total == limit:
        result["status"] = "warn"
        result["summary"] = (
            f"{total} DNS lookups (exactly at the 10-lookup limit). "
            f"Any additions will break SPF."
        )
        result["issues"].append({
            "severity": "warning",
            "kind": "lookup_limit",
            "issue": "SPF at exactly 10-lookup limit",
            "plain_english": (
                "You are using exactly 10 DNS lookups. Adding any new email "
                "service will push you over the limit and break SPF entirely."
            ),
            "impact": "No room for new services. Any addition will break SPF.",
            "fix": "Audit your includes and remove any services you no longer use to free up lookup slots.",
        })
    elif spf_lookup_band(total) == "near":
        result["status"] = "warn"
        result["summary"] = (
            f"{total} DNS lookups (approaching the 10-lookup limit)."
        )
        result["issues"].append({
            "severity": "warning",
            "kind": "lookup_limit",
            "issue": f"SPF approaching lookup limit ({total}/10)",
            "plain_english": (
                f"You are using {total} of 10 allowed DNS lookups. "
                + ("Only 1 slot remains." if 10 - total == 1
                   else f"Only {10 - total} slots remain.")
            ),
            "impact": "Limited room for adding new email services.",
            "fix": "Monitor lookup count when adding new services.",
        })
    else:
        result["status"] = "pass"
        result["summary"] = (
            f"{total} DNS lookup{'s' if total != 1 else ''} "
            "(well within the 10-lookup limit)."
        )

    if incomplete:
        if result["status"] == "pass":
            result["status"] = "warn"
        result["summary"] = (
            f"At least {total} DNS lookup{'s' if total != 1 else ''}. The check "
            f"stopped at its {SPF_WALK_QUERY_BUDGET} query cap, so some hosts "
            f"were not checked."
        )
        result["issues"].append({
            "severity": "warning",
            # lookup_limit, so the card shows this in place of its own
            # lookup count line rather than beside it.
            "kind": "lookup_limit",
            "issue": "SPF check incomplete: stopped at the DNS query cap",
            "plain_english": (
                f"The audit stopped after {SPF_WALK_QUERY_BUDGET} DNS queries "
                f"while resolving this SPF record, so some hosts were not "
                f"checked. It counted at least {total} lookup"
                f"{'s' if total != 1 else ''}, but cannot say whether the "
                f"record passes: unchecked mx hosts may have no address, and "
                f"each one is a void lookup (RFC 7208 section 4.6.4)."
            ),
            "impact": "Lookup count and void lookups for the unchecked hosts are unknown.",
            "fix": (
                "Check that every host named by the mx mechanisms in this "
                "record resolves to an address, and remove mx mechanisms for "
                "domains that do not send mail."
            ),
        })

    # A DNS failure we could not resolve one way or the other. Say so, and do
    # not hand out removal advice or a clean bill of health on the strength of
    # a SERVFAIL or a timeout.
    if indeterminate_domains:
        if result["status"] == "pass":
            result["status"] = "warn"
        result["summary"] += (
            " Some lookups did not complete, so this count may be incomplete."
        )
    # A term whose own query failed is named by that term and the name that
    # did not answer. It used to be reported as the record owner's lookup
    # failing, with advice about an include that was not there (#345).
    for entry in chain:
        for failed in entry.get("failed_lookups", []):
            names = " and ".join(failed["names"])
            result["issues"].append({
                "severity": "warning",
                "issue": f"SPF lookup for {names} did not complete",
                "plain_english": (
                    f"The term {failed['term']} in {entry['domain']}'s SPF record "
                    f"needs the address of {names}, and that DNS query failed to "
                    f"answer (SERVFAIL, timeout, or no reachable nameserver). "
                    f"This audit cannot say whether the term works, and the "
                    f"lookup count above is a floor."
                ),
                "impact": "Whether this term authorizes any server is unknown.",
                "fix": (
                    f"Re-run the audit. If {names} keeps failing to answer, raise "
                    f"it with whoever runs its DNS. Do not remove {failed['term']} "
                    f"on the strength of a transient DNS failure."
                ),
            })

    # (domain, term, problem) for records below the audited one.
    for entry in chain[1:]:
        for term, problem in entry.get("syntax_errors", []):
            result["issues"].append({
                "severity": "error",
                "issue": f"Broken include: {entry['domain']}'s SPF record has a syntax error",
                "plain_english": (
                    f"Your SPF chain reaches {entry['domain']}, whose record has a "
                    f"term receivers cannot parse: '{term}' ({problem}). RFC 7208 "
                    f"section 4.6 makes any syntax error a PermError, and sections "
                    f"5.2 and 6.1 pass that result up to your record. SPF fails "
                    f"entirely."
                ),
                "impact": "SPF returns PermError. Authentication fails for every message.",
                "fix": (
                    f"Correct '{term}' in the SPF record at {entry['domain']}, or "
                    f"stop pointing at {entry['domain']}."
                ),
            })

    for target in [e["domain"] for e in chain
                   if e.get("lookup_status") == SPF_INDETERMINATE]:
        result["issues"].append({
            "severity": "warning",
            "issue": f"SPF lookup for {target} did not complete",
            "plain_english": (
                f"The DNS query for {target} failed to answer (SERVFAIL, "
                f"timeout, or no reachable nameserver) rather than telling us "
                f"there is no record. This audit cannot say whether {target} "
                f"is healthy, and cannot count the lookups inside it, so the "
                f"totals above may be under-counted."
            ),
            "impact": "Lookup count and include health for this branch are unknown.",
            "fix": (
                f"Re-run the audit. If {target} keeps failing to answer, raise "
                f"it with whoever operates that domain. Do not remove the "
                f"include on the strength of a transient DNS failure."
            ),
        })

    # RFC 7208 section 5.2: when the recursive check_host() of an include
    # target returns "none" -- the name resolves and publishes no SPF record
    # -- the include produces a permerror. That is immediate and has nothing
    # to do with the two-void-lookup budget.
    _via = {e["domain"]: e.get("via") for e in chain[1:]}
    for target in [t for t in permerror_domains + nxdomain_domains
                   if _via.get(t) == "redirect"]:
        missing = ("does not exist (NXDOMAIN)" if target in nxdomain_domains
                   else "resolves and publishes no SPF record")
        result["issues"].append({
            "severity": "error",
            "issue": (f"Broken redirect: {target} "
                      + ("does not exist" if target in nxdomain_domains
                         else "publishes no SPF record")),
            "plain_english": (
                f"Your SPF record hands evaluation to {target} with redirect=, "
                f"but {target} {missing}. RFC 7208 section 6.1 makes that a "
                f"PermError: the redirect target's result is the result. SPF "
                f"fails entirely."
            ),
            "impact": "SPF returns PermError. Authentication fails for every message.",
            "fix": (
                f"Point redirect= at a name that publishes an SPF record, or "
                f"have {target} publish one."
            ),
        })
    permerror_domains = [t for t in permerror_domains if _via.get(t) != "redirect"]
    nxdomain_domains = [t for t in nxdomain_domains if _via.get(t) != "redirect"]

    for target in permerror_domains:
        result["issues"].append({
            "severity": "error",
            "issue": f"Broken include: {target} publishes no SPF record",
            "plain_english": (
                f"Your SPF chain includes {target}, but {target} resolves and "
                f"publishes no SPF record. RFC 7208 section 5.2 makes that an "
                f"immediate PermError for the including record, not a 'void "
                f"lookup' you are allowed two of. SPF fails entirely."
            ),
            "impact": "SPF returns PermError. Authentication fails for every message.",
            "fix": (
                f"Remove the include for {target}, or have {target} publish an "
                f"SPF record."
            ),
        })

    for target in nxdomain_domains:
        result["issues"].append({
            "severity": "error",
            "issue": f"Broken include: {target} does not exist",
            "plain_english": (
                f"Your SPF chain includes {target}, but that name does not "
                f"exist (NXDOMAIN). RFC 7208 sections 4.3 and 5.2 make that an "
                f"immediate PermError for the including record, not a 'void "
                f"lookup' you are allowed two of. SPF fails entirely."
            ),
            "impact": "SPF returns PermError. Authentication fails for every message.",
            "fix": f"Remove the include for {target}.",
        })

    for target in loop_domains:
        result["status"] = "fail"
        result["issues"].append({
            "severity": "error",
            "issue": f"SPF include loop: {target} includes itself",
            "plain_english": (
                f"The SPF chain reaches {target} again through its own includes "
                f"or redirect. Receivers follow the loop until they pass the "
                f"10 lookup limit and return PermError (RFC 7208 section "
                f"4.6.4), so SPF fails for every message."
            ),
            "impact": "SPF returns PermError. Authentication fails for every message.",
            "fix": (
                f"Remove the include or redirect that points back to {target}."
            ),
        })

    # RFC 7208 section 4.5: exactly one SPF record per name. Two of them at
    # any name in the chain is a permerror for the whole evaluation, so an
    # include target with duplicates breaks the including domain too.
    for target in multiple_spf_domains:
        result["issues"].append({
            "severity": "error",
            "issue": f"Multiple SPF records at {target}",
            "plain_english": (
                f"{target} publishes more than one v=spf1 record. RFC 7208 "
                f"section 4.5 requires exactly one, and receivers return a "
                f"PermError for the entire evaluation when they find two. "
                f"That failure applies to this whole SPF chain, not only to "
                f"mail sent from {target}."
            ),
            "impact": "SPF returns PermError. Authentication fails for every message.",
            "fix": (
                f"Merge the SPF records at {target} into a single v=spf1 "
                f"record. If {target} is not yours, raise it with whoever "
                f"operates it."
            ),
        })

    for owner, term in mx_over_limit:
        result["status"] = "fail"
        result["issues"].append({
            "severity": "error",
            "issue": f"SPF mx mechanism has more than 10 MX hosts: {term}",
            "plain_english": (
                f"The term {term} in the SPF record for {owner} points at a "
                f"name with more than 10 MX records. RFC 7208 section 4.6.4 "
                f"lets an mx mechanism look up at most 10 MX hosts, so "
                f"receivers return PermError and SPF fails for every message."
            ),
            "impact": "SPF returns PermError. Authentication fails for every message.",
            "fix": (
                f"Replace {term} with ip4: and ip6: ranges for the hosts that "
                f"actually send mail, or an include from your provider."
            ),
        })

    # MX hosts with no address. Each is a void lookup, which is how they
    # reach the two-void limit; named here so the operator can find them.
    for entry in chain:
        for item in entry.get("mx_void_hosts", []):
            hosts = ", ".join(item["hosts"])
            result["issues"].append({
                "severity": "info",
                "issue": f"MX host with no address in {item['term']}: {hosts}",
                "plain_english": (
                    f"The term {item['term']} in the SPF record for "
                    f"{entry['domain']} names MX hosts that have no A or AAAA "
                    f"record: {hosts}. A receiver looks each one up, and each "
                    f"empty answer counts toward the limit of two void "
                    f"lookups (RFC 7208 section 4.6.4)."
                ),
                "impact": "Each host counts as one void lookup.",
                "fix": (
                    "Give each MX host an address, or remove the MX record "
                    "that names it."
                ),
            })

    # Macro expanded include and redirect targets. Reported so the lookup they
    # cost is explained, not so the operator removes a working mechanism.
    for owner, term in macro_terms:
        result["issues"].append({
            "severity": "info",
            "issue": f"Macro expanded target not evaluated: {term}",
            "plain_english": (
                f"The term {term} in the SPF record for {owner} builds its "
                f"target from macros at evaluation time, using the connecting "
                f"client's address and identity. The target cannot be "
                f"resolved from the record alone, so this audit counts the "
                f"DNS lookup it costs and makes no claim about what the "
                f"target publishes."
            ),
            "impact": "One lookup counted. This branch is not checked further.",
            "fix": (
                "No change needed if the macro is intentional. Confirm the "
                "expansion with whoever operates the macro zone if you are "
                "not sure it still resolves."
            ),
        })

    # Check for deprecated ptr mechanism
    for entry in chain:
        # Match the parsed mechanism type, not the raw text: a substring test
        # flags include:spf.mailptr.com as a ptr mechanism.
        for mech_type in entry.get("lookup_mechanism_types", []):
            if mech_type == "ptr":
                result["issues"].append({
                    "severity": "warning",
                    "kind": "ptr",
                    "issue": "Deprecated 'ptr' mechanism found",
                    "plain_english": (
                        "The ptr mechanism is discouraged by RFC 7208 because it is slow and "
                        "places a burden on reverse DNS infrastructure."
                    ),
                    "impact": "Slow SPF evaluation, unreliable in practice.",
                    "fix": "Replace ptr with explicit ip4/ip6 or a mechanisms.",
                })
                break

    return result


def cli_verdict(result: Dict[str, Any]) -> str:
    """One word for the command line, agreeing with the web card.

    count_spf_lookups sets its status from the lookup count, and the card
    adds the rest (no record, two records, a broken include, void lookups,
    syntax, an open record). The command line printed "Status: PASS" above
    its own [ERROR] lines (#346).
    """
    chain = result.get("chain") or []
    root = chain[0] if chain else {}
    if root.get("lookup_status") == SPF_MULTIPLE:
        return "FAIL (more than one SPF record)"
    if not result.get("record"):
        if root.get("lookup_status") == SPF_INDETERMINATE:
            return "UNKNOWN (the lookup did not complete)"
        return "NO SPF RECORD"
    if (result.get("tree") or {}).get("jammed"):
        return "FAIL (two terms are joined with no space between them)"
    if result.get("status") == "fail":
        return "FAIL"
    if any(i.get("severity") == "error" for i in result.get("issues", [])):
        return "FAIL"
    if result.get("void_lookups", 0) > 2:
        return "FAIL (more than 2 void lookups)"
    if spf_syntax.record_errors(result["record"]):
        return "FAIL (syntax error)"
    if any(o.get("breadth") == "all" for o in open_authorizations(result.get("tree") or {})):
        return "FAIL (authorizes every server)"
    # The card's amber cases: weak but working.
    tree = result.get("tree") or {}
    ending, _ = effective_all(tree)
    if ending == "?all":
        return "WARN (?all tells receivers nothing)"
    if ending == "":
        return "WARN (no all mechanism, so unlisted servers get neutral)"
    if terms_after_all(result["record"]):
        return "WARN (terms after all are never evaluated)"
    if any(o.get("breadth") == "wide" for o in open_authorizations(tree)):
        return "WARN (authorizes a very wide range of addresses)"
    return str(result.get("status") or "").upper()


if __name__ == "__main__":
    import sys
    domain = sys.argv[1] if len(sys.argv) > 1 else "netflix.com"
    result = count_spf_lookups(domain)

    print(f"\n{'='*60}")
    print(f"SPF Recursive Lookup Analysis: {domain}")
    print(f"{'='*60}")
    print(f"\nRecord: {result.get('published_record') or result['record']}")
    print(f"\nTotal lookups: {result['total_lookups']} / {result['limit']}")
    print(f"Status: {cli_verdict(result)}")
    print(f"Summary: {result['summary']}")

    print("\nLookup Chain:")
    for entry in result["chain"]:
        indent = "  " * entry["depth"]
        domain_str = entry["domain"]
        lookups = entry["lookups"]
        mechs = ", ".join(entry.get("lookup_mechanisms", []))
        error = f" [ERROR: {entry['error']}]" if entry.get("error") else ""
        print(f"{indent}{domain_str}: {lookups} lookups ({mechs}){error}")

    for term, problem in spf_syntax.record_errors(result["record"] or ""):
        print(f"\n  [ERROR] Syntax error in '{term}': {problem}")

    if result["issues"]:
        print("\nIssues:")
        for issue in result["issues"]:
            print(f"  [{issue['severity'].upper()}] {issue['issue']}")
            print(f"    Fix: {issue['fix']}")
