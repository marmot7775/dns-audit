"""Syntax of one SPF term, per the RFC 7208 grammar (sections 5, 6, 7.1, 12).

RFC 7208 section 4.6: a syntax error anywhere in a record makes check_host()
return permerror, so a term a receiver cannot parse breaks the whole record.
The card used to accept anything that started with a known mechanism name
(a/33, all:foo, ip4:192.0.2.0/255.255.255.0, exists:%{z}.example.com).

term_error(term) returns None for a valid term, or one sentence saying what
is wrong with it. It reads text only and makes no DNS query, so the same
function checks the audited record and every record the walk reaches.

Not enforced, on purpose: the toplabel rule of domain-end (a:mail with a
single label). Receivers differ on it and a wrong red card costs more than
a missed nit.
"""
import ipaddress
import re
from typing import Optional

_QUALIFIERS = "+-~?"
_MACRO_LETTERS = "slodiphcrtv"
_MACRO_DELIMS = ".-+,/_="
# ip4-cidr-length = "/" ("0" / %x31-39 0*1DIGIT); ip6 allows one more digit.
_CIDR4 = r"/(0|[1-9][0-9]?)"
_CIDR6 = r"/(0|[1-9][0-9]{0,2})"
_DUAL_CIDR_RE = re.compile(rf"^(?:{_CIDR4})?(?:/{_CIDR6})?$")
# Anything that looks like a prefix length at the end of a domain-spec.
_TRAILING_CIDR_RE = re.compile(r"(/[0-9]*)?(//[0-9]*)?$")
_QNUM = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])"
_IP4_RE = re.compile(rf"^{_QNUM}(?:\.{_QNUM}){{3}}$")
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")


# RFC 7208 section 7.1: "c", "r" and "t" are allowed only in exp text, the
# TXT record exp= points at. Every term in the record is outside it.
_EXP_ONLY_LETTERS = "crt"


def macro_string_error(text: str, exp_text: bool = False) -> Optional[str]:
    """What is wrong with a macro-string (RFC 7208 section 7.1), or None.

    exp_text is True only for the explanation string exp= points at, the one
    place the c, r and t macros may appear.
    """
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch != "%":
            if not ("\x21" <= ch <= "\x7e"):
                return f"it contains a character SPF does not allow ({ch!r})"
            i += 1
            continue
        nxt = text[i + 1] if i + 1 < n else ""
        if nxt in ("%", "_", "-"):
            i += 2
            continue
        if nxt != "{":
            return ("a % must be followed by {, %, - or _ "
                    "(RFC 7208 section 7.1)")
        end = text.find("}", i + 2)
        if end == -1:
            return "a macro that opens with %{ is never closed with }"
        body = text[i + 2:end]
        if not body or body[0].lower() not in _MACRO_LETTERS:
            return (f"%{{{body}}} is not a macro: the letter must be one of "
                    "s, l, o, d, i, p, h, c, r, t or v")
        if not exp_text and body[0].lower() in _EXP_ONLY_LETTERS:
            return (f"%{{{body}}} uses the {body[0].lower()} macro, which RFC 7208 "
                    "section 7.1 allows only in the explanation text exp= points at")
        rest = body[1:]
        m = re.match(r"^[0-9]*[rR]?", rest)
        tail = rest[m.end():] if m else rest
        if any(c not in _MACRO_DELIMS for c in tail):
            return f"%{{{body}}} is not a valid macro"
        i = end + 1
    return None


def _domain_spec_error(value: str) -> Optional[str]:
    if not value:
        return "it has no domain"
    # domain-end needs a toplabel (RFC 7208 section 7.1), so "." or ".." is
    # no domain, and neither is a name with an empty label. One trailing dot
    # is allowed.
    name = value[:-1] if value.endswith(".") else value
    if not name.strip("."):
        return f"{value} is not a domain name"
    if name.startswith(".") or ".." in name:
        return f"{value} has an empty label, so it is not a domain name"
    return macro_string_error(value)


def _cidr_value_error(prefix: str, limit: int) -> Optional[str]:
    """prefix is the digits after one slash."""
    if not prefix.isdigit() or (len(prefix) > 1 and prefix[0] == "0"):
        return (f"the prefix length /{prefix} is not a plain number "
                "(no leading zero, no dotted mask)")
    if int(prefix) > limit:
        return f"the prefix length /{prefix} is above {limit}"
    return None


def _dual_cidr_error(suffix: str) -> Optional[str]:
    """suffix is "", "/n", "//m" or "/n//m" as written."""
    if not suffix or _DUAL_CIDR_RE.match(suffix):
        four, _, six = suffix.partition("//")
        for digits, limit in ((four.lstrip("/"), 32), (six, 128)):
            if digits:
                err = _cidr_value_error(digits, limit)
                if err:
                    return err
        return None
    four, sep, six = suffix.partition("//")
    four = four.lstrip("/")
    if four or not sep:
        err = _cidr_value_error(four, 32)
        if err:
            return err
    if sep:
        err = _cidr_value_error(six, 128)
        if err:
            return err
    return f"the prefix length {suffix} is not valid"


def _host_and_cidr_error(arg: Optional[str], rest: str) -> Optional[str]:
    """a and mx: an optional ":domain-spec", then an optional dual CIDR."""
    if arg is None:
        return _dual_cidr_error(rest)
    m = _TRAILING_CIDR_RE.search(arg)
    suffix = m.group(0) if m else ""
    host = arg[:len(arg) - len(suffix)] if suffix else arg
    return _domain_spec_error(host) or _dual_cidr_error(suffix)


def _ip_error(kind: str, value: str) -> Optional[str]:
    if not value:
        return "it has no address"
    addr, slash, prefix = value.partition("/")
    if slash:
        err = _cidr_value_error(prefix, 32 if kind == "ip4" else 128)
        if err:
            return err
    if kind == "ip4":
        if not _IP4_RE.match(addr):
            return f"{addr} is not an IPv4 address"
        return None
    if "%" in addr:
        return f"{addr} carries a zone id, which SPF does not allow"
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return f"{addr} is not an IPv6 address"
    return None


def term_error(term: str) -> Optional[str]:
    """One sentence fragment on why `term` is a syntax error, or None.

    The version tag (v=spf1) is not a term and returns None.
    """
    if not term or term.lower() == "v=spf1":
        return None
    raw = term[1:] if term[0] in _QUALIFIERS else term
    qualified = raw is not term
    eq, colon, slash = raw.find("="), raw.find(":"), raw.find("/")
    cut = min([p for p in (colon, slash) if p != -1], default=-1)

    # A modifier's name runs up to "="; "=" inside a mechanism's value is a
    # macro delimiter (exists:%{l=}.example.com).
    if eq != -1 and (cut == -1 or eq < cut):
        name, value = raw[:eq], raw[eq + 1:]
        if qualified or not _NAME_RE.match(name):
            return "it is not a valid modifier"
        if name.lower() in ("redirect", "exp"):
            return _domain_spec_error(value)
        return macro_string_error(value)

    name = (raw if cut == -1 else raw[:cut]).lower()
    rest = "" if cut == -1 else raw[cut:]
    arg = rest[1:] if rest.startswith(":") else None

    if name == "all":
        return "all takes no value" if rest else None
    if name in ("include", "exists"):
        if arg is None:
            return f"{name} needs a domain after a colon"
        return _domain_spec_error(arg)
    if name in ("a", "mx"):
        return _host_and_cidr_error(arg, rest)
    if name == "ptr":
        if arg is None:
            return "ptr takes no prefix length" if rest else None
        return _domain_spec_error(arg)
    if name in ("ip4", "ip6"):
        if arg is None:
            return f"{name} needs an address after a colon"
        return _ip_error(name, arg)
    return f"'{name}' is not an SPF mechanism"


def record_errors(record: str) -> list:
    """(term, problem) for every term of `record` that is a syntax error."""
    out = []
    seen = {}
    for term in (record or "").split():
        problem = term_error(term)
        if problem:
            out.append((term, problem))
            continue
        # RFC 7208 section 6: redirect and exp MUST NOT appear more than
        # once. Other (unknown) modifiers may repeat.
        name, eq, _ = term.partition("=")
        name = name.lower()
        if eq and name in ("redirect", "exp"):
            seen[name] = seen.get(name, 0) + 1
            if seen[name] > 1:
                out.append((term, f"{name}= appears more than once"))
    return out
